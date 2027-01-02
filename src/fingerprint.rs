//! Native, bounded TCP service and application fingerprinting.
//!
//! This module deliberately uses ordinary TCP connections and small,
//! protocol-specific, read-only requests. It does not attempt authentication,
//! exploitation, or configuration changes. OS labels are application-layer
//! inferences, not raw TCP/IP stack fingerprints.

use crate::{discovery::Device, scanner};
use ipnet::Ipv4Net;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::mpsc::Sender,
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::timeout,
};

pub enum FingerprintEvent {
    Progress { completed: usize, total: usize },
    Finished(Result<Vec<Device>, String>),
}

const MAX_TARGETS: usize = 1_024;
const HOST_CONCURRENCY: usize = 48;
const PORT_CONCURRENCY: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(350);
const IO_TIMEOUT: Duration = Duration::from_millis(650);
const MAX_RESPONSE: usize = 4_096;

// A conservative, curated set of common TCP services. This is intentionally
// explicit rather than claiming to reproduce Nmap's continually updated
// nmap-services frequency database.
const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 179, 199, 389, 427, 443, 445, 465, 513, 514,
    515, 543, 548, 554, 587, 631, 636, 873, 902, 990, 993, 995, 1025, 1026, 1027, 1028, 1110, 1433,
    1521, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2222, 2375, 2376, 2483, 2484, 3000, 3128,
    3268, 3269, 3306, 3389, 3690, 4000, 4443, 4567, 5000, 5001, 5060, 5061, 5222, 5432, 5555, 5601,
    5672, 5900, 5985, 5986, 6000, 6379, 6443, 6667, 7001, 7002, 7443, 8000, 8008, 8080, 8081, 8088,
    8443, 8888, 9000, 9001, 9042, 9090, 9091, 9200, 9300, 9418, 9443, 10000, 11211, 27017,
];

pub fn start_scan(networks: Vec<Ipv4Net>, sender: Sender<FingerprintEvent>) {
    thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                let _ = sender.send(FingerprintEvent::Finished(Err(format!(
                    "Could not start native fingerprinting: {error}"
                ))));
                return;
            }
        };

        runtime.block_on(async move {
            let mut unique_hosts = std::collections::BTreeSet::new();
            for network in &networks {
                if network.prefix_len() == 32 {
                    unique_hosts.insert(network.network());
                } else {
                    unique_hosts.extend(network.hosts());
                }
            }
            if unique_hosts.len() > MAX_TARGETS {
                let _ = sender.send(FingerprintEvent::Finished(Err(format!(
                    "Native service fingerprinting is limited to {MAX_TARGETS} target addresses per run. Narrow the target ranges."
                ))));
                return;
            }

            let total = unique_hosts.len();
            let _ = sender.send(FingerprintEvent::Progress {
                completed: 0,
                total,
            });
            let host_slots = std::sync::Arc::new(tokio::sync::Semaphore::new(HOST_CONCURRENCY));
            let netbios_slots = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
            let mut tasks = JoinSet::new();
            for ip in unique_hosts {
                let slots = host_slots.clone();
                let netbios = netbios_slots.clone();
                tasks.spawn(async move {
                    let _permit = slots.acquire_owned().await.ok()?;
                    fingerprint_host(ip, netbios).await
                });
            }

            let mut devices = Vec::new();
            let mut completed = 0usize;
            while let Some(result) = tasks.join_next().await {
                match result {
                    Ok(Some(device)) => devices.push(device),
                    Ok(None) => {}
                    Err(error) => {
                        let _ = sender.send(FingerprintEvent::Finished(Err(format!(
                            "A fingerprint worker failed: {error}"
                        ))));
                        return;
                    }
                }
                completed += 1;
                let _ = sender.send(FingerprintEvent::Progress { completed, total });
            }
            let neighbors = tokio::task::spawn_blocking(scanner::read_arp_cache)
                .await
                .unwrap_or_default();
            for device in &mut devices {
                if let Some(mac) = neighbors
                    .get(&device.ip)
                    .and_then(|value| scanner::normalize_mac_address(value))
                {
                    device.manufacturer = scanner::manufacturer_for_mac(&mac);
                    device.mac_address = Some(mac);
                    scanner::enrich_device_identity(device);
                }
            }
            devices.sort_by_key(|device| device.ip);
            let _ = sender.send(FingerprintEvent::Finished(Ok(devices)));
        });
    });
}

async fn fingerprint_host(
    ip: Ipv4Addr,
    netbios_slots: std::sync::Arc<tokio::sync::Semaphore>,
) -> Option<Device> {
    let mut tasks = JoinSet::new();
    let port_slots = std::sync::Arc::new(tokio::sync::Semaphore::new(PORT_CONCURRENCY));

    for &port in COMMON_PORTS {
        let slots = port_slots.clone();
        tasks.spawn(async move {
            let _permit = slots.acquire_owned().await.ok()?;
            let address = SocketAddr::new(IpAddr::V4(ip), port);
            timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
                .await
                .ok()?
                .ok()
                .map(|_| port)
        });
    }

    let mut open_ports = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Ok(Some(port)) = result {
            open_ports.push(port);
        }
    }
    open_ports.sort_unstable();
    open_ports.dedup();
    if open_ports.is_empty() {
        return None;
    }

    let mut services = Vec::new();
    let mut os_guess: Option<(String, u8)> = None;
    for &port in &open_ports {
        if let Some((service, candidate_os)) = probe_service(ip, port).await {
            if !services.contains(&service) {
                services.push(service);
            }
            if let Some(candidate) = candidate_os {
                if os_guess
                    .as_ref()
                    .is_none_or(|current| candidate.1 > current.1)
                {
                    os_guess = Some(candidate);
                }
            }
        } else if let Some(name) = service_name(port) {
            services.push(format!(
                "{port}/tcp: {name} (port-based identification only)"
            ));
        }
    }

    let (hostname, hostname_source) = scanner::resolve_hostname(ip, netbios_slots).await;
    let mut device = Device {
        ip,
        hostname,
        hostname_source,
        mac_address: None,
        manufacturer: None,
        open_ports,
        response_ms: None,
        icmp_response_ms: None,
        udp_responsive_ports: Vec::new(),
        os_fingerprint: os_guess.as_ref().map(|guess| guess.0.clone()),
        os_fingerprint_source: os_guess
            .as_ref()
            .map(|_| "Native application/service fingerprint".into()),
        os_accuracy: None,
        device_type: None,
        device_type_source: None,
        services,
    };
    scanner::enrich_device_identity(&mut device);
    Some(device)
}

async fn probe_service(ip: Ipv4Addr, port: u16) -> Option<(String, Option<(String, u8)>)> {
    let address = SocketAddr::new(IpAddr::V4(ip), port);
    let mut stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);

    let response = match port {
        80 | 8000 | 8008 | 8080 | 8081 | 8088 | 8888 | 9000 | 9090 | 9200 | 10000 => {
            let request = format!(
                "GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: WITN-Network-Discovery/1.0\r\nConnection: close\r\n\r\n"
            );
            let _ = timeout(IO_TIMEOUT, stream.write_all(request.as_bytes())).await;
            read_limited(&mut stream).await
        }
        445 => {
            let request = smb2_negotiate_request();
            let _ = timeout(IO_TIMEOUT, stream.write_all(&request)).await;
            read_limited(&mut stream).await
        }
        3389 => {
            let request = [
                0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08,
                0x00, 0x03, 0x00, 0x00, 0x00,
            ];
            let _ = timeout(IO_TIMEOUT, stream.write_all(&request)).await;
            read_limited(&mut stream).await
        }
        6379 => {
            let _ = timeout(IO_TIMEOUT, stream.write_all(b"INFO server\r\n")).await;
            read_limited(&mut stream).await
        }
        5432 => {
            // PostgreSQL SSLRequest: protocol code 80877103, length 8.
            let _ = timeout(IO_TIMEOUT, stream.write_all(&[0, 0, 0, 8, 4, 210, 22, 47])).await;
            read_limited(&mut stream).await
        }
        _ => read_limited(&mut stream).await,
    };

    let bytes = response?;
    if bytes.is_empty() {
        return Some((
            format!(
                "{port}/tcp: {} (open; service did not return a readable banner)",
                service_name(port).unwrap_or("unknown service")
            ),
            None,
        ));
    }

    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim_matches(|ch: char| ch.is_control() && ch != '\r' && ch != '\n');
    let lower = trimmed.to_ascii_lowercase();

    if port == 3389 && bytes.len() >= 7 && bytes[0] == 0x03 && bytes[5] == 0xd0 {
        return Some((
            "3389/tcp: Remote Desktop Protocol (RDP; X.224 response)".into(),
            None,
        ));
    }
    if port == 445 {
        if let Some(dialect) = smb2_dialect(&bytes) {
            return Some((format!("445/tcp: SMB2/SMB3 (dialect {dialect})"), None));
        }
        return Some((
            "445/tcp: SMB service (response received; dialect not identified)".into(),
            None,
        ));
    }
    if port == 5432 && matches!(bytes.first().copied(), Some(b'S' | b'N')) {
        let detail = if bytes[0] == b'S' {
            "TLS supported"
        } else {
            "TLS not supported"
        };
        return Some((
            format!("5432/tcp: PostgreSQL (SSL negotiation; {detail})"),
            None,
        ));
    }
    if port == 6379 && (lower.contains("redis_version:") || lower.starts_with("-noauth")) {
        let version = extract_line_value(trimmed, "redis_version:");
        let os = extract_line_value(trimmed, "os:");
        let detail = [version, os]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ");
        let candidate = os
            .as_deref()
            .and_then(os_from_banner)
            .map(|name| (name.to_string(), 82));
        return Some((
            if detail.is_empty() {
                "6379/tcp: Redis".into()
            } else {
                format!("6379/tcp: Redis ({detail})")
            },
            candidate,
        ));
    }

    if port == 3306 && bytes.len() > 5 && bytes[0] != 0 {
        let banner = mysql_version(&bytes).unwrap_or_else(|| "MySQL-compatible server".into());
        return Some((format!("3306/tcp: {banner}"), None));
    }

    if port == 5900 && trimmed.starts_with("RFB ") {
        return Some((format!("5900/tcp: VNC ({})", first_line(trimmed)), None));
    }

    if port == 80
        || matches!(
            port,
            8000 | 8008 | 8080 | 8081 | 8088 | 8888 | 9000 | 9090 | 9200 | 10000
        )
    {
        if lower.starts_with("http/") {
            let server = header_value(trimmed, "server");
            let powered = header_value(trimmed, "x-powered-by");
            let detail = [server, powered]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("; ");
            let os = detail_os_guess(&detail);
            let service = if detail.is_empty() {
                format!("{port}/tcp: HTTP")
            } else {
                format!("{port}/tcp: HTTP ({})", clean_detail(&detail))
            };
            return Some((service, os));
        }
        if lower.contains("<html") || lower.starts_with("<!doctype html") {
            return Some((format!("{port}/tcp: HTTP response"), None));
        }
    }

    let first = first_line(trimmed);
    let clean = clean_detail(first);
    if clean.is_empty() {
        return Some((
            format!(
                "{port}/tcp: {}",
                service_name(port).unwrap_or("unknown service")
            ),
            None,
        ));
    }

    let (name, os) = identify_banner(port, &lower, &clean);
    Some((format!("{port}/tcp: {name} ({clean})"), os))
}

async fn read_limited(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buffer = vec![0u8; MAX_RESPONSE];
    let count = timeout(IO_TIMEOUT, stream.read(&mut buffer))
        .await
        .ok()?
        .ok()?;
    buffer.truncate(count);
    Some(buffer)
}

fn identify_banner(port: u16, lower: &str, banner: &str) -> (&'static str, Option<(String, u8)>) {
    let service = match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 465 | 587 => "SMTP",
        110 => "POP3",
        143 => "IMAP",
        389 | 636 => "LDAP",
        554 => "RTSP",
        5900 => "VNC",
        3306 => "MySQL",
        _ => service_name(port).unwrap_or("TCP service"),
    };

    let os = if lower.contains("ubuntu") || lower.contains("debian") || lower.contains("alpine") {
        Some((
            "Linux (distribution identified by service banner)".into(),
            84,
        ))
    } else if lower.contains("freebsd") || lower.contains("openbsd") || lower.contains("netbsd") {
        Some(("BSD Unix (identified by service banner)".into(), 84))
    } else if lower.contains("microsoft") || lower.contains("windows") || lower.contains("iis") {
        Some((
            "Microsoft Windows (identified by service banner)".into(),
            84,
        ))
    } else if lower.contains("junos") || lower.contains("juniper") {
        Some(("Juniper Junos (identified by service banner)".into(), 90))
    } else if lower.contains("cisco ios") || lower.contains("cisco") {
        Some(("Cisco network operating system (service banner)".into(), 86))
    } else if lower.contains("routeros") || lower.contains("mikrotik") {
        Some(("MikroTik RouterOS (service banner)".into(), 90))
    } else if lower.contains("openssh") {
        Some(("Unix-like system candidate (OpenSSH banner)".into(), 62))
    } else {
        None
    };
    let _ = banner;
    (service, os)
}

fn detail_os_guess(detail: &str) -> Option<(String, u8)> {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("microsoft-iis") || lower.contains("microsoft-httpapi") {
        Some(("Microsoft Windows (HTTP server fingerprint)".into(), 84))
    } else if lower.contains("ubuntu") || lower.contains("debian") {
        Some(("Linux (HTTP server banner)".into(), 80))
    } else {
        None
    }
}

fn os_from_banner(value: &str) -> Option<&'static str> {
    let lower = value.to_ascii_lowercase();
    if lower.contains("ubuntu") || lower.contains("debian") || lower.contains("linux") {
        Some("Linux (Redis server information)")
    } else if lower.contains("freebsd") {
        Some("FreeBSD (Redis server information)")
    } else if lower.contains("windows") {
        Some("Microsoft Windows (Redis server information)")
    } else {
        None
    }
}

fn extract_line_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|line| line.strip_prefix(key))
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn header_value<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then_some(value.trim())
    })
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or("").trim()
}

fn clean_detail(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control())
        .take(180)
        .collect::<String>()
        .trim()
        .to_string()
}

fn mysql_version(bytes: &[u8]) -> Option<String> {
    let payload = bytes.get(5..)?;
    let end = payload.iter().position(|byte| *byte == 0)?;
    let version = std::str::from_utf8(&payload[..end]).ok()?;
    (!version.is_empty()).then(|| format!("MySQL-compatible server {version}"))
}

fn smb2_negotiate_request() -> Vec<u8> {
    let mut packet = vec![0u8, 0, 0, 106]; // NetBIOS session header, 106-byte payload.
    packet.extend_from_slice(&[
        0xfe, b'S', b'M', b'B', // Protocol ID
        64, 0, // Header structure size
        0, 0, // Credit charge
        0, 0, 0, 0, // Status
        0, 0, // Command: NEGOTIATE
        1, 0, // Credits requested
        0, 0, 0, 0, // Flags
        0, 0, 0, 0, // Next command
        0, 0, 0, 0, 0, 0, 0, 0, // Message ID
        0, 0, 0, 0, // Process ID
        0, 0, 0, 0, // Tree ID
        0, 0, 0, 0, 0, 0, 0, 0, // Session ID
    ]);
    packet.extend_from_slice(&[0u8; 16]); // Signature
    packet.extend_from_slice(&[
        36, 0, // Structure size
        3, 0, // Dialect count
        1, 0, // Signing enabled
        0, 0, // Reserved
        0, 0, 0, 0, // Capabilities
    ]);
    packet.extend_from_slice(&[0u8; 16]); // Client GUID
    packet.extend_from_slice(&[
        0, 0, 0, 0, // Negotiate context offset
        0, 0, // Context count
        0, 0, // Reserved
        0x02, 0x02, // SMB 2.0.2
        0x10, 0x02, // SMB 2.1
        0x00, 0x03, // SMB 3.0
    ]);
    packet
}

fn smb2_dialect(response: &[u8]) -> Option<String> {
    if response.len() < 74 || response.get(4..8)? != [0xfe, b'S', b'M', b'B'] {
        return None;
    }
    let dialect = u16::from_le_bytes([*response.get(72)?, *response.get(73)?]);
    let name = match dialect {
        0x0202 => "2.0.2",
        0x0210 => "2.1",
        0x0300 => "3.0",
        0x0302 => "3.0.2",
        0x0311 => "3.1.1",
        _ => return Some(format!("0x{dialect:04x}")),
    };
    Some(name.into())
}

fn service_name(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 465 | 587 => "SMTP",
        53 => "DNS",
        80 | 8000 | 8008 | 8080 | 8081 | 8088 | 8888 | 9000 | 9090 | 9200 | 10000 => "HTTP",
        110 => "POP3",
        111 => "rpcbind",
        135 => "MS RPC endpoint mapper",
        139 => "NetBIOS session service",
        143 => "IMAP",
        179 => "BGP",
        389 | 636 => "LDAP",
        443 | 8443 | 9443 => "HTTPS",
        445 => "SMB",
        515 => "LPD printing",
        5432 => "PostgreSQL",
        5900 => "VNC",
        3306 => "MySQL",
        3389 => "RDP",
        5985 | 5986 => "WinRM",
        6379 => "Redis",
        27017 => "MongoDB",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::{clean_detail, mysql_version, smb2_dialect};

    #[test]
    fn mysql_greeting_version_is_extracted() {
        let mut packet = vec![0, 0, 0, 10, 10];
        packet.extend_from_slice(b"8.0.36\0");
        assert_eq!(
            mysql_version(&packet).as_deref(),
            Some("MySQL-compatible server 8.0.36")
        );
    }

    #[test]
    fn smb2_dialect_is_decoded() {
        let mut packet = vec![0u8; 74];
        packet[4..8].copy_from_slice(&[0xfe, b'S', b'M', b'B']);
        packet[72..74].copy_from_slice(&0x0311u16.to_le_bytes());
        assert_eq!(smb2_dialect(&packet).as_deref(), Some("3.1.1"));
    }

    #[test]
    fn service_details_are_sanitized_and_bounded() {
        assert_eq!(clean_detail("OpenSSH\r\nbanner\u{1b}"), "OpenSSHbanner");
        assert_eq!(clean_detail(&"x".repeat(240)).len(), 180);
    }

    #[test]
    fn smb2_request_has_a_consistent_netbios_length() {
        let packet = super::smb2_negotiate_request();
        assert_eq!(&packet[..4], &[0, 0, 0, 106]);
        assert_eq!(packet.len(), 110);
        assert_eq!(&packet[4..8], &[0xfe, b'S', b'M', b'B']);
    }

    #[test]
    fn curated_common_port_set_contains_one_hundred_unique_ports() {
        assert_eq!(super::COMMON_PORTS.len(), 100);
        let unique: std::collections::BTreeSet<u16> = super::COMMON_PORTS.iter().copied().collect();
        assert_eq!(unique.len(), 100);
    }
}
