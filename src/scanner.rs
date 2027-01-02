pub use crate::discovery::{Device, ScanEvent};
use crate::discovery::{DiscoveryProvider, DiscoveryRequest};
use ipnet::Ipv4Net;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::mpsc::Sender,
    time::Duration,
};
use tokio::{net::TcpStream, process::Command, task::JoinSet, time::timeout};

pub const DEFAULT_TCP_PORTS: &[u16] = &[22, 53, 80, 135, 139, 443, 445, 3389];

/// Named, conservative TCP port profiles. These perform connection checks only;
/// they do not authenticate to or modify the target services.
pub fn tcp_ports_for_profile(profile: &str) -> Option<Vec<u16>> {
    let ports: &[u16] = match profile {
        "Common" => DEFAULT_TCP_PORTS,
        "Windows / SMB" => &[135, 139, 445, 3389, 5985, 5986],
        "Network infrastructure" => &[22, 80, 443, 830, 8080, 8443],
        "Web services" => &[80, 443, 8000, 8080, 8443, 8888],
        "Custom" => return None,
        _ => return None,
    };
    Some(ports.to_vec())
}
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_millis(450);
const NETBIOS_LOOKUP_TIMEOUT: Duration = Duration::from_millis(1_800);
const ICMP_TIMEOUT: Duration = Duration::from_millis(1_500);

/// Send one ICMP echo request using the platform ping utility. No raw-socket
/// privileges are required; lack of a reply is not evidence that a host is down.
async fn probe_icmp(ip: Ipv4Addr) -> Option<u128> {
    let started = std::time::Instant::now();
    let target = ip.to_string();
    let mut command = Command::new("ping");
    command.kill_on_drop(true);
    #[cfg(windows)]
    command.args(["-n", "1", "-w", "1000"]).arg(&target);
    #[cfg(not(windows))]
    command.args(["-c", "1", "-W", "1"]).arg(&target);
    let result = timeout(ICMP_TIMEOUT, command.output()).await.ok()?.ok()?;
    result
        .status
        .success()
        .then(|| started.elapsed().as_millis())
}

const UDP_RESPONSE_TIMEOUT: Duration = Duration::from_millis(700);

fn dns_probe_packet() -> Vec<u8> {
    let mut packet = vec![
        0x57, 0x49, // transaction ID
        0x01, 0x00, // standard query, recursion desired
        0x00, 0x01, // one question
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in ["witn-probe", "invalid"] {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]); // A, IN
    packet
}

fn is_dns_response(packet: &[u8]) -> bool {
    packet.len() >= 12
        && packet[0] == 0x57
        && packet[1] == 0x49
        && packet[2] & 0x80 != 0 // QR: response
        && u16::from_be_bytes([packet[4], packet[5]]) > 0
}

fn ntp_probe_packet() -> [u8; 48] {
    let mut packet = [0u8; 48];
    packet[0] = 0x23; // LI=0, VN=4, mode=3 (client)
                      // Populate the transmit timestamp as required by ordinary NTP clients.
    if let Ok(elapsed) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        let seconds = elapsed.as_secs().saturating_add(2_208_988_800) as u32;
        let fraction = ((u64::from(elapsed.subsec_nanos()) << 32) / 1_000_000_000) as u32;
        packet[40..44].copy_from_slice(&seconds.to_be_bytes());
        packet[44..48].copy_from_slice(&fraction.to_be_bytes());
    }
    packet
}

fn is_ntp_response(packet: &[u8], expected_originate_timestamp: &[u8]) -> bool {
    if packet.len() < 48 || expected_originate_timestamp.len() != 8 {
        return false;
    }
    let version = (packet[0] >> 3) & 0x07;
    let mode = packet[0] & 0x07;
    (3..=4).contains(&version)
        && matches!(mode, 4 | 5)
        && &packet[24..32] == expected_originate_timestamp
}

/// A UDP port is recorded only when a protocol-valid response comes back
/// from the requested endpoint. No response is classified as unknown, not closed.
async fn probe_udp_protocol(ip: Ipv4Addr, port: u16) -> bool {
    let Ok(socket) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
        return false;
    };
    let target = SocketAddr::new(IpAddr::V4(ip), port);
    let payload: Vec<u8> = match port {
        53 => dns_probe_packet(),
        123 => ntp_probe_packet().to_vec(),
        _ => return false,
    };
    if socket.send_to(&payload, target).await.is_err() {
        return false;
    }
    let mut buffer = [0u8; 1500];
    let Ok(Ok((length, source))) =
        timeout(UDP_RESPONSE_TIMEOUT, socket.recv_from(&mut buffer)).await
    else {
        return false;
    };
    if source.ip() != IpAddr::V4(ip) || source.port() != port {
        return false;
    }
    match port {
        53 => is_dns_response(&buffer[..length]),
        123 => is_ntp_response(&buffer[..length], &payload[40..48]),
        _ => false,
    }
}

async fn scan_udp_responsive_ports(ip: Ipv4Addr) -> Vec<u16> {
    let (dns, ntp) = tokio::join!(probe_udp_protocol(ip, 53), probe_udp_protocol(ip, 123));
    let mut ports = Vec::new();
    if dns {
        ports.push(53);
    }
    if ntp {
        ports.push(123);
    }
    ports
}

/// Performs TCP connect checks independently of target enumeration and
/// host enrichment. A successful connect is evidence that the port accepted
/// a TCP connection, not a definitive service or version identification.
async fn scan_tcp_ports(ip: Ipv4Addr, ports: &[u16], connect_timeout: Duration) -> Vec<u16> {
    let mut open_ports = Vec::new();
    for port in ports {
        let address = SocketAddr::new(IpAddr::V4(ip), *port);
        if timeout(connect_timeout, TcpStream::connect(address))
            .await
            .is_ok_and(|result| result.is_ok())
        {
            open_ports.push(*port);
        }
    }
    open_ports
}
/// Read the operating system's neighbor/ARP cache after probes have populated it.
/// MAC discovery is only expected for devices on the same local Layer-2 segment.
pub(crate) fn read_arp_cache() -> std::collections::HashMap<Ipv4Addr, String> {
    let output = std::process::Command::new("arp").arg("-a").output();

    let Ok(output) = output else {
        return std::collections::HashMap::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut entries = std::collections::HashMap::new();

    for line in text.lines() {
        let mut ip = None;
        let mut mac = None;
        for token in line.split_whitespace() {
            if ip.is_none() {
                ip = token.parse::<Ipv4Addr>().ok();
            }
            if mac.is_none() && is_mac_address(token) {
                mac = Some(token.replace('-', ":").to_ascii_lowercase());
            }
        }
        if let (Some(ip), Some(mac)) = (ip, mac) {
            entries.insert(ip, mac);
        }
    }
    entries
}

/// Extract a unicast workstation/server name from the standard nbtstat table.
fn parse_netbios_name(output: &str) -> Option<String> {
    let mut server_name = None;
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || !fields[1].starts_with("<") {
            continue;
        }
        let suffix = fields[1].trim_matches(|ch| ch == '<' || ch == '>');
        let kind = fields[2].to_ascii_uppercase();
        if kind != "UNIQUE" {
            continue;
        }
        let candidate = fields[0].trim();
        if candidate.is_empty() || candidate.eq_ignore_ascii_case("__MSBROWSE__") {
            continue;
        }
        if suffix == "00" {
            return Some(candidate.to_string());
        }
        if suffix == "20" && server_name.is_none() {
            server_name = Some(candidate.to_string());
        }
    }
    server_name
}

/// Reverse DNS is preferred. On Windows, use a bounded NetBIOS name-table
/// query only when no PTR record exists. This is best-effort and may be
/// unavailable when NetBIOS over TCP/IP is disabled or filtered.
pub(crate) async fn resolve_hostname(
    ip: Ipv4Addr,
    netbios_slots: std::sync::Arc<tokio::sync::Semaphore>,
) -> (Option<String>, Option<String>) {
    let reverse = timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || {
            dns_lookup::lookup_addr(&IpAddr::V4(ip))
                .ok()
                .filter(|name| !name.trim().is_empty())
        }),
    )
    .await
    .ok()
    .and_then(|result| result.ok())
    .flatten();
    if let Some(name) = reverse.as_deref().and_then(normalize_hostname) {
        return (Some(name), Some("Reverse DNS (PTR)".to_string()));
    }

    #[cfg(windows)]
    {
        let Ok(_permit) = netbios_slots.acquire().await else {
            return (None, None);
        };
        let output = tokio::time::timeout(
            NETBIOS_LOOKUP_TIMEOUT,
            tokio::process::Command::new("nbtstat")
                .args(["-A", &ip.to_string()])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        if let Ok(Ok(output)) = output {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(name) = parse_netbios_name(&text) {
                if let Some(name) = normalize_hostname(&name) {
                    return (Some(name), Some("NetBIOS".to_string()));
                }
            }
        }
    }

    #[cfg(not(windows))]
    let _ = netbios_slots;

    (None, None)
}

pub(crate) fn normalize_mac_address(value: &str) -> Option<String> {
    let normalized = value.trim().replace('-', ":").to_ascii_lowercase();
    let parts: Vec<&str> = normalized.split(':').collect();
    if parts.len() != 6
        || !parts
            .iter()
            .all(|part| part.len() == 2 && u8::from_str_radix(part, 16).is_ok())
    {
        return None;
    }
    let octets: Vec<u8> = parts
        .iter()
        .filter_map(|part| u8::from_str_radix(part, 16).ok())
        .collect();
    if octets.iter().all(|octet| *octet == 0)
        || octets.iter().all(|octet| *octet == 0xff)
        || octets[0] & 1 == 1
    {
        return None;
    }
    Some(
        octets
            .iter()
            .map(|octet| format!("{octet:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn is_mac_address(value: &str) -> bool {
    normalize_mac_address(value).is_some()
}

/// Offline OUI hints. This deliberately covers common enterprise and endpoint
/// vendors; it is not a complete IEEE registry and unknown prefixes stay unknown.
pub(crate) fn manufacturer_for_mac(mac: &str) -> Option<String> {
    let normalized = normalize_mac_address(mac)?;
    let prefix = normalized.get(..8)?.to_ascii_uppercase();
    if let Some((_, vendor)) = crate::oui::OUI_VENDORS
        .iter()
        .find(|(candidate, _)| *candidate == prefix)
    {
        return Some((*vendor).to_string());
    }
    let vendor = match prefix.as_str() {
        "00:1B:63" | "3C:22:FB" | "F0:18:98" | "A8:5C:2C" | "00:03:93" | "00:05:02"
        | "00:0A:27" | "00:0A:95" | "00:16:CB" | "00:26:BB" => "Apple",
        "00:1B:21" | "3C:97:0E" | "A4:4C:C8" | "00:02:B3" | "00:13:02" | "8C:EC:4B" => "Intel",
        "00:14:22" | "18:DB:F2" | "B8:CA:3A" | "F8:BC:12" => "Dell",
        "00:1E:0B" | "3C:D9:2B" | "9C:8E:99" | "00:21:5A" => "HP",
        "00:1A:11" | "F4:F5:D8" | "3C:5A:B4" | "94:EB:2C" => "Google",
        "78:1F:DB" | "8C:FA:BA" | "00:16:32" => "Samsung",
        "00:15:5D" => "Microsoft Hyper-V",
        "00:50:56" | "00:0C:29" => "VMware",
        "B8:27:EB" | "DC:A6:32" | "E4:5F:01" => "Raspberry Pi",
        "00:0B:86" | "24:DE:C6" | "6C:F3:7F" => "HPE Aruba",
        _ => return None,
    };
    Some(vendor.to_string())
}

pub(crate) fn normalize_hostname(value: &str) -> Option<String> {
    let name = value.trim().trim_end_matches('.').trim();
    if name.is_empty()
        || name.len() > 253
        || name.parse::<Ipv4Addr>().is_ok()
        || name.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        || name.eq_ignore_ascii_case("localhost")
    {
        return None;
    }
    Some(name.to_string())
}

/// Add evidence-based identity hints without converting guesses into confirmed
/// operating-system or hardware facts.
pub(crate) fn enrich_device_identity(device: &mut Device) {
    if let Some(mac) = device
        .mac_address
        .as_deref()
        .and_then(normalize_mac_address)
    {
        device.mac_address = Some(mac.clone());
        if device.manufacturer.is_none() {
            device.manufacturer = manufacturer_for_mac(&mac);
        }
    }

    if device.os_fingerprint.is_none()
        && device.device_type_source.as_deref() != Some("Nmap OS class")
        && (device.open_ports.contains(&3389)
            || (device.open_ports.contains(&445)
                && (device.open_ports.contains(&135) || device.open_ports.contains(&139))))
    {
        device.os_fingerprint = Some("Likely Microsoft Windows (TCP port heuristic)".into());
        device.os_fingerprint_source = Some("TCP port heuristic".into());
    }

    let os = device
        .os_fingerprint
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let vendor = device
        .manufacturer
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let hostname = device
        .hostname
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let services = device.services.join(" ").to_ascii_lowercase();
    let ports = &device.open_ports;
    let os_evidence_source = device
        .os_fingerprint_source
        .as_deref()
        .unwrap_or("OS fingerprint");

    let (kind, source) = if hostname_looks_like_router(&hostname) {
        (Some("Router candidate"), Some("Hostname"))
    } else if [
        "cisco",
        "juniper",
        "aruba",
        "fortinet",
        "ubiquiti",
        "mikrotik",
        "netgear",
        "zyxel",
        "sonicwall",
        "palo alto",
        "watchguard",
        "peplink",
        "ruckus",
        "extreme",
    ]
    .iter()
    .any(|name| vendor.contains(name))
    {
        (Some("Network infrastructure candidate"), Some("MAC vendor"))
    } else if ports.iter().any(|port| [515, 631, 9100].contains(port))
        || ["ipp", "printer", "jetdirect"]
            .iter()
            .any(|term| services.contains(term))
    {
        (Some("Printer candidate"), Some("TCP ports / services"))
    } else if os.contains("router") || os.contains("switch") || os.contains("firewall") {
        (Some("Network appliance"), Some(os_evidence_source))
    } else if os.contains("windows server") {
        (Some("Windows server"), Some(os_evidence_source))
    } else if os.contains("windows")
        && device.os_fingerprint_source.as_deref() == Some("TCP port heuristic")
    {
        (Some("Windows host candidate"), Some("TCP port heuristic"))
    } else if os.contains("windows") {
        (Some("Windows endpoint"), Some(os_evidence_source))
    } else if os.contains("linux") || os.contains("unix") || os.contains("freebsd") {
        (Some("Linux / Unix system"), Some(os_evidence_source))
    } else if os.contains("mac os") || os.contains("macos") {
        (Some("Apple system"), Some(os_evidence_source))
    } else if ports.contains(&830) {
        (
            Some("Network management endpoint candidate"),
            Some("TCP port heuristic"),
        )
    } else if ports
        .iter()
        .any(|port| [135, 139, 445, 3389, 5985, 5986].contains(port))
    {
        (
            Some("Windows / SMB host candidate"),
            Some("TCP port heuristic"),
        )
    } else {
        (None, None)
    };

    if device.device_type_source.as_deref() != Some("Nmap OS class") {
        device.device_type = kind.map(str::to_string);
        device.device_type_source = source.map(str::to_string);
    }
}

fn hostname_looks_like_router(hostname: &str) -> bool {
    let labels: Vec<&str> = hostname
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|label| !label.is_empty())
        .collect();
    labels.iter().any(|label| {
        matches!(
            *label,
            "router" | "gateway" | "firewall" | "edgerouter" | "pfsense" | "opnsense" | "firewalla"
        ) || label.starts_with("router")
            || label.starts_with("gateway")
    })
}

/// The workstation default gateway is routing-table evidence for any brand of
/// home or business router. Manufacturer is not required.
pub(crate) fn classify_default_gateway(device: &mut Device, gateway: Ipv4Addr) {
    if device.ip == gateway {
        device.device_type = Some("Router".into());
        device.device_type_source = Some("IPv4 routing table".into());
    }
}

const MAX_ADDRESSES_PER_RANGE: usize = 4_096;
const MAX_RANGES_PER_SCAN: usize = 64;
const MAX_ADDRESSES_PER_SCAN: usize = 16_384;

pub fn parse_network(input: &str) -> Result<Ipv4Net, String> {
    let trimmed = input.trim();
    let network = if trimmed.contains('/') {
        trimmed
            .parse::<Ipv4Net>()
            .map_err(|_| "Enter a valid IPv4 network, such as 192.168.1.0/24.".to_string())?
    } else {
        format!("{trimmed}/32")
            .parse::<Ipv4Net>()
            .map_err(|_| "Enter a valid IPv4 address or CIDR network.".to_string())?
    };

    let addresses = if network.prefix_len() == 32 {
        1
    } else {
        network.hosts().count()
    };
    if addresses > MAX_ADDRESSES_PER_RANGE {
        return Err(
            "Each range is limited to 4,096 scan targets. Use a narrower CIDR range.".into(),
        );
    }
    Ok(network)
}

/// Accept one target per line, comma, or semicolon. Duplicate and overlapping
/// ranges are collapsed later when the target IP set is built.
pub fn parse_networks(input: &str) -> Result<Vec<Ipv4Net>, String> {
    let entries: Vec<&str> = input
        .split(['\n', ',', ';'])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .collect();

    if entries.is_empty() {
        return Err("Enter at least one IPv4 address or CIDR range.".into());
    }
    if entries.len() > MAX_RANGES_PER_SCAN {
        return Err(format!(
            "A scan can contain at most {MAX_RANGES_PER_SCAN} target ranges."
        ));
    }

    let mut networks = Vec::new();
    for entry in entries {
        let network = parse_network(entry).map_err(|error| format!("{entry}: {error}"))?;
        if !networks.contains(&network) {
            networks.push(network);
        }
    }

    let total = target_count(&networks);
    if total > MAX_ADDRESSES_PER_SCAN {
        return Err(format!(
            "This target list contains {total} unique addresses. The current total scan limit is {MAX_ADDRESSES_PER_SCAN}."
        ));
    }
    Ok(networks)
}

/// Parse a comma/space separated TCP port list. Empty input selects the
/// conservative built-in common-port preset. Ranges are intentionally not
/// accepted so the scan plan stays explicit.
pub fn parse_tcp_ports(input: &str) -> Result<Vec<u16>, String> {
    if input.trim().is_empty() {
        return Ok(DEFAULT_TCP_PORTS.to_vec());
    }
    let mut ports = std::collections::BTreeSet::new();
    for token in input.split(|ch: char| ch == ',' || ch.is_whitespace() || ch == ';') {
        if token.is_empty() {
            continue;
        }
        let port = token
            .parse::<u16>()
            .map_err(|_| format!("'{token}' is not a valid TCP port (1-65535)."))?;
        if port == 0 {
            return Err("TCP port 0 is not valid. Use ports 1-65535.".into());
        }
        ports.insert(port);
        if ports.len() > 128 {
            return Err("A scan can include at most 128 custom TCP ports.".into());
        }
    }
    if ports.is_empty() {
        return Err("Enter at least one TCP port.".into());
    }
    Ok(ports.into_iter().collect())
}

pub fn target_count(networks: &[Ipv4Net]) -> usize {
    let mut targets = std::collections::BTreeSet::new();
    for network in networks {
        if network.prefix_len() == 32 {
            targets.insert(network.network());
        } else {
            targets.extend(network.hosts());
        }
    }
    targets.len()
}

pub struct TcpConnectProvider;

impl DiscoveryProvider for TcpConnectProvider {
    fn id(&self) -> &'static str {
        "tcp-connect"
    }

    fn display_name(&self) -> &'static str {
        "TCP connect discovery"
    }

    fn start(&self, request: DiscoveryRequest, sender: Sender<ScanEvent>) {
        let networks = request.networks;
        let ports = request.tcp_ports;
        let icmp_enabled = request.icmp_enabled;
        let udp_enabled = request.udp_enabled;
        let cancel = request.cancel;
        std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(4)
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = sender.send(ScanEvent::Failed(format!(
                        "Could not start scanner: {error}"
                    )));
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
            let hosts: Vec<Ipv4Addr> = unique_hosts.into_iter().collect();
            let total = hosts.len();
            if total > MAX_ADDRESSES_PER_SCAN {
                let _ = sender.send(ScanEvent::Failed(format!(
                    "This scan contains {total} unique addresses. The current total scan limit is {MAX_ADDRESSES_PER_SCAN}."
                )));
                return;
            }
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = sender.send(ScanEvent::Cancelled);
                return;
            }
            // Neighbor-cache observations are an independent discovery source.
            let neighbors_before = read_arp_cache();
            for (ip, mac) in neighbors_before.iter() {
                if networks.iter().any(|network| network.contains(ip)) {
                    let mut device = Device {
                        ip: *ip, hostname: None, hostname_source: None,
                        manufacturer: manufacturer_for_mac(mac), mac_address: normalize_mac_address(mac),
                        open_ports: Vec::new(), response_ms: None, icmp_response_ms: None, udp_responsive_ports: Vec::new(), os_fingerprint: None,
                        os_fingerprint_source: None,
                        os_accuracy: None,
                        device_type: None,
                        device_type_source: None, services: Vec::new(),
                    };
                    enrich_device_identity(&mut device);
                    let _ = sender.send(ScanEvent::DeviceUpdated(device));
                }
            }

            let mut tasks = JoinSet::new();
            let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(128));
            let netbios_slots = std::sync::Arc::new(tokio::sync::Semaphore::new(16));

            for ip in hosts {
                let permit_pool = semaphore.clone();
                if cancel.load(std::sync::atomic::Ordering::Relaxed) { break; }
                let netbios_pool = netbios_slots.clone();
                let selected_ports = ports.clone();
                let run_icmp = icmp_enabled;
                let run_udp = udp_enabled;
                let tx = sender.clone();
                tasks.spawn(async move {
                    let _permit = permit_pool.acquire_owned().await.ok();
                    let icmp_response_ms = if run_icmp { probe_icmp(ip).await } else { None };
                    let udp_responsive_ports = if run_udp { scan_udp_responsive_ports(ip).await } else { Vec::new() };
                    let tcp_started = std::time::Instant::now();
                    let open_ports = scan_tcp_ports(ip, &selected_ports, TCP_CONNECT_TIMEOUT).await;
                    let tcp_response_ms = if open_ports.is_empty() { None } else { Some(tcp_started.elapsed().as_millis()) };

                    if !open_ports.is_empty() || icmp_response_ms.is_some() || !udp_responsive_ports.is_empty() {
                        let (hostname, hostname_source) = resolve_hostname(ip, netbios_pool).await;

                        let mut device = Device {
                            ip,
                            hostname,
                            hostname_source,
                            mac_address: None,
                            manufacturer: None,
                            open_ports,
                            response_ms: tcp_response_ms,
                            icmp_response_ms,
                            udp_responsive_ports,
                            os_fingerprint: None,
                            os_fingerprint_source: None,
                            os_accuracy: None,
                            device_type: None,
                            device_type_source: None,
                            services: Vec::new(),
                        };
                        enrich_device_identity(&mut device);
                        let _ = tx.send(ScanEvent::DeviceFound(device));
                    }
                    let _ = tx.send(ScanEvent::Progress { checked: 1, total });
                });
            }

            let mut was_cancelled = false;
            loop {
                tokio::select! {
                    result = tasks.join_next() => {
                        if result.is_none() { break; }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {
                        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                            was_cancelled = true;
                            tasks.abort_all();
                            while tasks.join_next().await.is_some() {}
                            break;
                        }
                    }
                }
            }

            if cancel.load(std::sync::atomic::Ordering::Relaxed) { was_cancelled = true; }
            if was_cancelled || cancel.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = sender.send(ScanEvent::Cancelled);
                return;
            }

            // TCP probes often populate the local ARP/neighbor cache. Enrich
            // discovered hosts from that cache without sending separate probes.
            let neighbors = tokio::task::spawn_blocking(read_arp_cache)
                .await
                .unwrap_or_default();
            // The UI already received DeviceFound events, so emit updates for
            // matching IPs after the neighbor table has been read.
            for (ip, mac) in neighbors {
                if !networks.iter().any(|network| network.contains(&ip)) {
                    continue;
                }
                let mac_address = normalize_mac_address(&mac);
                let mut device = Device {
                    ip,
                    hostname: None,
                    hostname_source: None,
                    manufacturer: mac_address.as_deref().and_then(manufacturer_for_mac),
                    mac_address,
                    open_ports: Vec::new(),
                    response_ms: None,
                    icmp_response_ms: None,
                    udp_responsive_ports: Vec::new(),
                    os_fingerprint: None,
                    os_fingerprint_source: None,
                    os_accuracy: None,
                    device_type: None,
                    device_type_source: None,
                    services: Vec::new(),
                };
                enrich_device_identity(&mut device);
                let _ = sender.send(ScanEvent::DeviceUpdated(device));
            }
            let _ = sender.send(ScanEvent::Finished);
        });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_network, parse_tcp_ports, DEFAULT_TCP_PORTS};
    use std::net::Ipv4Addr;

    #[test]
    fn named_tcp_profiles_return_expected_port_sets() {
        assert_eq!(
            super::tcp_ports_for_profile("Common").unwrap(),
            DEFAULT_TCP_PORTS
        );
        assert_eq!(
            super::tcp_ports_for_profile("Windows / SMB").unwrap(),
            vec![135, 139, 445, 3389, 5985, 5986]
        );
        assert_eq!(
            super::tcp_ports_for_profile("Network infrastructure").unwrap(),
            vec![22, 80, 443, 830, 8080, 8443]
        );
        assert_eq!(
            super::tcp_ports_for_profile("Web services").unwrap(),
            vec![80, 443, 8000, 8080, 8443, 8888]
        );
        assert!(super::tcp_ports_for_profile("Custom").is_none());
        assert!(super::tcp_ports_for_profile("Unknown").is_none());
    }

    #[test]
    fn empty_tcp_port_list_uses_common_preset() {
        assert_eq!(parse_tcp_ports("").unwrap(), DEFAULT_TCP_PORTS);
    }

    #[test]
    fn parses_and_deduplicates_custom_tcp_ports() {
        assert_eq!(
            parse_tcp_ports("443, 80;443 22").unwrap(),
            vec![22, 80, 443]
        );
    }

    #[test]
    fn rejects_invalid_or_excessive_tcp_ports() {
        assert!(parse_tcp_ports("0").is_err());
        assert!(parse_tcp_ports("abc").is_err());
        let ports = (1..=129)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_tcp_ports(&ports).is_err());
    }

    #[test]
    fn accepts_ipv4_cidr() {
        let network = parse_network("192.168.10.0/24").expect("valid CIDR");
        assert_eq!(network.prefix_len(), 24);
    }

    #[test]
    fn accepts_single_ipv4_address() {
        let network = parse_network("192.168.10.25").expect("valid IPv4 address");
        assert_eq!(network.prefix_len(), 32);
        assert_eq!(network.network().to_string(), "192.168.10.25");
    }

    #[test]
    fn rejects_ranges_larger_than_initial_limit() {
        assert!(parse_network("10.0.0.0/16").is_err());
    }

    #[test]
    fn accepts_multiple_ranges_separated_by_lines_and_commas() {
        let networks = super::parse_networks("192.168.1.0/24\n192.168.2.0/24,192.168.1.0/24")
            .expect("valid target list");
        assert_eq!(networks.len(), 2);
        assert_eq!(super::target_count(&networks), 508);
    }

    #[test]
    fn rejects_empty_target_list() {
        assert!(super::parse_networks("  \n ; , ").is_err());
    }

    #[test]
    fn rejects_aggregate_scans_over_limit() {
        let error = super::parse_networks(
            "10.0.0.0/20\n10.0.16.0/20\n10.0.32.0/20\n10.0.48.0/20\n10.0.64.0/20",
        )
        .expect_err("aggregate target count exceeds scan limit");
        assert!(error.contains("20470 unique addresses"));
        assert!(error.contains("16384"));
    }

    #[test]
    fn parses_netbios_workstation_name_and_ignores_group_names() {
        let output = "Node IpAddress: [192.168.1.20] Scope Id: []\n\n    WLG-STAFF-PC   <00>  UNIQUE      Registered\n    WLG-STAFF      <00>  GROUP       Registered\n    WLG-STAFF-PC   <20>  UNIQUE      Registered";
        assert_eq!(
            super::parse_netbios_name(output).as_deref(),
            Some("WLG-STAFF-PC")
        );
    }

    #[test]
    fn does_not_treat_netbios_group_as_hostname() {
        let output = "    WLG-STAFF      <00>  GROUP       Registered";
        assert_eq!(super::parse_netbios_name(output), None);
    }

    #[test]
    fn recognizes_mac_address_formats() {
        assert!(super::is_mac_address("aa-bb-cc-dd-ee-ff"));
        assert!(super::is_mac_address("aa:bb:cc:dd:ee:ff"));
        assert!(!super::is_mac_address("aa:bb:cc"));
    }

    #[test]
    fn identifies_known_manufacturer_prefixes() {
        assert_eq!(
            super::manufacturer_for_mac("00:1B:63:12:34:56").as_deref(),
            Some("Apple")
        );
        assert_eq!(
            super::manufacturer_for_mac("00:26:BB:12:34:56").as_deref(),
            Some("Apple")
        );
        assert_eq!(
            super::manufacturer_for_mac("78:1F:DB:12:34:56").as_deref(),
            Some("Samsung")
        );
        assert_eq!(
            super::manufacturer_for_mac("00:50:56:12:34:56").as_deref(),
            Some("VMware")
        );
        assert_eq!(super::manufacturer_for_mac("AA:BB:CC:DD:EE:FF"), None);
    }

    #[test]
    fn derives_windows_os_hint_only_from_combined_port_evidence() {
        let mut item = crate::discovery::Device {
            ip: Ipv4Addr::new(192, 168, 1, 25),
            hostname: None,
            hostname_source: None,
            mac_address: None,
            manufacturer: None,
            open_ports: vec![135, 445],
            response_ms: None,
            icmp_response_ms: None,
            udp_responsive_ports: Vec::new(),
            os_fingerprint: None,
            os_fingerprint_source: None,
            os_accuracy: None,
            device_type: None,
            device_type_source: None,
            services: Vec::new(),
        };
        super::enrich_device_identity(&mut item);
        assert_eq!(
            item.os_fingerprint.as_deref(),
            Some("Likely Microsoft Windows (TCP port heuristic)")
        );
        assert_eq!(
            item.os_fingerprint_source.as_deref(),
            Some("TCP port heuristic")
        );
        assert_eq!(item.device_type.as_deref(), Some("Windows host candidate"));
    }

    #[test]
    fn classifies_network_equipment_from_vendor_and_printer_from_services() {
        let mut router = crate::discovery::Device {
            ip: Ipv4Addr::new(192, 168, 1, 1),
            hostname: None,
            hostname_source: None,
            mac_address: Some("00:05:85:11:22:33".into()),
            manufacturer: None,
            open_ports: vec![22, 443],
            response_ms: None,
            icmp_response_ms: None,
            udp_responsive_ports: Vec::new(),
            os_fingerprint: None,
            os_fingerprint_source: None,
            os_accuracy: None,
            device_type: None,
            device_type_source: None,
            services: Vec::new(),
        };
        super::enrich_device_identity(&mut router);
        assert_eq!(router.manufacturer.as_deref(), Some("Juniper Networks"));
        assert_eq!(
            router.device_type.as_deref(),
            Some("Network infrastructure candidate")
        );
        assert_eq!(router.device_type_source.as_deref(), Some("MAC vendor"));

        let mut printer = router.clone();
        printer.manufacturer = None;
        printer.mac_address = None;
        printer.open_ports = vec![9100];
        printer.device_type = None;
        printer.device_type_source = None;
        super::enrich_device_identity(&mut printer);
        assert_eq!(printer.device_type.as_deref(), Some("Printer candidate"));
    }

    #[test]
    fn labels_the_default_gateway_from_the_routing_table() {
        let mut gateway = crate::discovery::Device {
            ip: Ipv4Addr::new(10, 10, 1, 1),
            hostname: None,
            hostname_source: None,
            mac_address: Some("24:5a:4c:11:22:33".into()),
            manufacturer: None,
            open_ports: vec![22, 443],
            response_ms: None,
            icmp_response_ms: None,
            udp_responsive_ports: Vec::new(),
            os_fingerprint: None,
            os_fingerprint_source: None,
            os_accuracy: None,
            device_type: None,
            device_type_source: None,
            services: Vec::new(),
        };
        super::enrich_device_identity(&mut gateway);
        super::classify_default_gateway(&mut gateway, Ipv4Addr::new(10, 10, 1, 1));
        assert_eq!(gateway.manufacturer.as_deref(), Some("Ubiquiti"));
        assert_eq!(gateway.device_type.as_deref(), Some("Router"));
        assert_eq!(
            gateway.device_type_source.as_deref(),
            Some("IPv4 routing table")
        );

        let mut generic = gateway.clone();
        generic.mac_address = Some("00:11:22:33:44:55".into());
        generic.manufacturer = None;
        generic.device_type = None;
        generic.device_type_source = None;
        super::enrich_device_identity(&mut generic);
        super::classify_default_gateway(&mut generic, Ipv4Addr::new(10, 10, 1, 1));
        assert_eq!(generic.manufacturer, None);
        assert_eq!(generic.device_type.as_deref(), Some("Router"));
        assert_eq!(
            generic.device_type_source.as_deref(),
            Some("IPv4 routing table")
        );
    }

    #[test]
    fn labels_router_candidates_from_hostname_without_a_vendor_match() {
        let mut device = crate::discovery::Device {
            ip: Ipv4Addr::new(192, 168, 50, 1),
            hostname: Some("office-gateway.local".into()),
            hostname_source: Some("Reverse DNS (PTR)".into()),
            mac_address: None,
            manufacturer: None,
            open_ports: vec![443],
            response_ms: None,
            icmp_response_ms: None,
            udp_responsive_ports: Vec::new(),
            os_fingerprint: None,
            os_fingerprint_source: None,
            os_accuracy: None,
            device_type: None,
            device_type_source: None,
            services: Vec::new(),
        };
        super::enrich_device_identity(&mut device);
        assert_eq!(device.device_type.as_deref(), Some("Router candidate"));
        assert_eq!(device.device_type_source.as_deref(), Some("Hostname"));
    }

    #[test]
    fn normalizes_and_rejects_invalid_mac_addresses() {
        assert_eq!(
            super::normalize_mac_address("AA-BB-CC-DD-EE-FF").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(super::normalize_mac_address("00:00:00:00:00:00"), None);
        assert_eq!(super::normalize_mac_address("ff:ff:ff:ff:ff:ff"), None);
        assert_eq!(super::normalize_mac_address("01:00:5e:00:00:01"), None);
    }

    #[test]
    fn identifies_additional_enterprise_mac_vendors() {
        assert_eq!(
            super::manufacturer_for_mac("00:05:85:11:22:33").as_deref(),
            Some("Juniper Networks")
        );
        assert_eq!(
            super::manufacturer_for_mac("00:09:0f:11:22:33").as_deref(),
            Some("Fortinet")
        );
        assert_eq!(
            super::manufacturer_for_mac("00:0b:86:11:22:33").as_deref(),
            Some("HPE Aruba")
        );
        assert_eq!(
            super::manufacturer_for_mac("24:5a:4c:11:22:33").as_deref(),
            Some("Ubiquiti")
        );
        assert_eq!(
            super::manufacturer_for_mac("50:c7:bf:11:22:33").as_deref(),
            Some("TP-Link")
        );
    }

    #[test]
    fn hostname_normalization_rejects_placeholders_and_trailing_dot() {
        assert_eq!(
            super::normalize_hostname(" server.example.local. ").as_deref(),
            Some("server.example.local")
        );
        assert_eq!(super::normalize_hostname("localhost"), None);
        assert_eq!(super::normalize_hostname("192.168.1.1"), None);
    }

    #[test]
    fn validates_dns_and_ntp_protocol_responses() {
        let mut dns = super::dns_probe_packet();
        dns[2] = 0x81; // QR response
        dns[3] = 0x80;
        dns[5] = 1;
        assert!(super::is_dns_response(&dns));
        dns[0] ^= 0xff;
        assert!(!super::is_dns_response(&dns));

        let mut ntp = [0u8; 48];
        ntp[0] = 0x24; // VN=4, server mode
        let expected = [1, 2, 3, 4, 5, 6, 7, 8];
        ntp[24..32].copy_from_slice(&expected);
        assert!(super::is_ntp_response(&ntp, &expected));
        ntp[0] = 0x23; // client mode is not a server response
        assert!(!super::is_ntp_response(&ntp, &expected));
        ntp[0] = 0x24;
        ntp[24] = 9; // mismatched originate timestamp is not our response
        assert!(!super::is_ntp_response(&ntp, &expected));
        assert!(!super::is_ntp_response(&ntp[..20], &expected));
    }

    #[test]
    fn rejects_invalid_input() {
        assert!(parse_network("not-an-address").is_err());
    }
}
