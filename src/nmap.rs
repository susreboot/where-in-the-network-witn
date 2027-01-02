use crate::{discovery::Device, scanner};
use ipnet::Ipv4Net;
use std::{
    io::Read,
    net::Ipv4Addr,
    process::{Command, Stdio},
    sync::mpsc::Sender,
    thread,
    time::{Duration, Instant},
};

const NMAP_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_NMAP_TARGETS: usize = 1_024;

pub fn start_scan(networks: Vec<Ipv4Net>, sender: Sender<Result<Vec<Device>, String>>) {
    thread::spawn(move || {
        let target_count: usize = networks
            .iter()
            .map(|network| {
                if network.prefix_len() == 32 {
                    1
                } else {
                    network.hosts().count()
                }
            })
            .sum();
        if target_count > MAX_NMAP_TARGETS {
            let _ = sender.send(Err(format!("Nmap enrichment is limited to {MAX_NMAP_TARGETS} target addresses per run. Narrow the target ranges before running Nmap.")));
            return;
        }
        let mut command = Command::new("nmap");
        command.args([
            "-sT",
            "-sV",
            "--version-light",
            "--top-ports",
            "100",
            "-O",
            "--osscan-limit",
            "-T3",
            "-oX",
            "-",
        ]);
        for network in &networks {
            command.arg(network.to_string());
        }
        command.stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let _ = sender.send(Err(format!("Nmap could not be started. Install Nmap and ensure nmap.exe is on PATH. Details: {error}")));
                return;
            }
        };
        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = sender.send(Err("Could not capture Nmap XML output.".into()));
            return;
        };
        let reader = thread::spawn(move || {
            let mut xml = Vec::new();
            stdout.read_to_end(&mut xml).map(|_| xml)
        });
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if started.elapsed() < NMAP_TIMEOUT => {
                    thread::sleep(Duration::from_millis(250))
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    let _ = sender.send(Err(
                        "Nmap scan exceeded the five-minute safety timeout and was stopped.".into(),
                    ));
                    return;
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    let _ = sender.send(Err(format!("Could not monitor Nmap: {error}")));
                    return;
                }
            }
        }
        let status = match child.wait() {
            Ok(status) => status,
            Err(error) => {
                let _ = reader.join();
                let _ = sender.send(Err(format!("Could not collect Nmap exit status: {error}")));
                return;
            }
        };
        if !status.success() {
            let _ = reader.join();
            let _ = sender.send(Err(format!("Nmap exited with status {status}. Check Nmap installation, permissions, and packet-capture support.")));
            return;
        }
        match reader.join() {
            Ok(Ok(xml)) => {
                let xml = String::from_utf8_lossy(&xml);
                let _ = sender.send(parse_xml(&xml));
            }
            Ok(Err(error)) => {
                let _ = sender.send(Err(format!("Could not read Nmap XML output: {error}")));
            }
            Err(_) => {
                let _ = sender.send(Err("Nmap XML reader stopped unexpectedly.".into()));
            }
        }
    });
}

pub fn parse_xml(xml: &str) -> Result<Vec<Device>, String> {
    let document = roxmltree::Document::parse(xml)
        .map_err(|error| format!("Nmap returned invalid XML: {error}"))?;
    let mut devices = Vec::new();
    for host in document
        .descendants()
        .filter(|node| node.has_tag_name("host"))
    {
        if host
            .descendants()
            .any(|node| node.has_tag_name("status") && node.attribute("state") == Some("down"))
        {
            continue;
        }
        let ip = host
            .descendants()
            .filter(|node| {
                node.has_tag_name("address") && node.attribute("addrtype") == Some("ipv4")
            })
            .find_map(|node| {
                node.attribute("addr")
                    .and_then(|value| value.parse::<Ipv4Addr>().ok())
            });
        let Some(ip) = ip else { continue };
        let hostname = host
            .descendants()
            .find(|node| node.has_tag_name("hostname"))
            .and_then(|node| node.attribute("name"))
            .and_then(scanner::normalize_hostname);
        let mac_node = host
            .descendants()
            .find(|node| node.has_tag_name("address") && node.attribute("addrtype") == Some("mac"));
        let mac_address = mac_node
            .as_ref()
            .and_then(|node| node.attribute("addr"))
            .and_then(scanner::normalize_mac_address);
        let manufacturer = mac_node
            .as_ref()
            .and_then(|node| node.attribute("vendor"))
            .map(str::trim)
            .filter(|vendor| !vendor.is_empty())
            .map(str::to_string)
            .or_else(|| {
                mac_address
                    .as_deref()
                    .and_then(scanner::manufacturer_for_mac)
            });
        let mut open_ports = Vec::new();
        let mut services = Vec::new();
        for port in host.descendants().filter(|node| node.has_tag_name("port")) {
            if !port
                .children()
                .any(|node| node.has_tag_name("state") && node.attribute("state") == Some("open"))
            {
                continue;
            }
            if let Some(number) = port
                .attribute("portid")
                .and_then(|value| value.parse::<u16>().ok())
            {
                open_ports.push(number);
                if let Some(service) = port.children().find(|node| node.has_tag_name("service")) {
                    let name = service.attribute("name").unwrap_or("unknown");
                    let detail = ["product", "version", "extrainfo"]
                        .iter()
                        .filter_map(|key| service.attribute(*key))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let protocol = port.attribute("protocol").unwrap_or("tcp");
                    services.push(if detail.is_empty() {
                        format!("{number}/{protocol}: {name}")
                    } else {
                        format!("{number}/{protocol}: {name} ({detail})")
                    });
                }
            }
        }
        open_ports.sort_unstable();
        open_ports.dedup();
        let os_match = host.descendants().find(|node| node.has_tag_name("osmatch"));
        let os_class_node = host.descendants().find(|node| node.has_tag_name("osclass"));
        let os_fingerprint = os_match
            .as_ref()
            .and_then(|node| node.attribute("name"))
            .map(str::to_string)
            .or_else(|| {
                let parts = ["vendor", "osfamily", "osgen"]
                    .iter()
                    .filter_map(|key| os_class_node.as_ref().and_then(|node| node.attribute(*key)))
                    .filter(|value| !value.trim().is_empty())
                    .collect::<Vec<_>>();
                if parts.is_empty() {
                    None
                } else {
                    Some(parts.join(" "))
                }
            });
        let os_accuracy = os_match
            .as_ref()
            .and_then(|node| node.attribute("accuracy"))
            .or_else(|| {
                os_class_node
                    .as_ref()
                    .and_then(|node| node.attribute("accuracy"))
            })
            .and_then(|value| value.parse::<u8>().ok());
        let os_fingerprint_source = if os_match.is_some() {
            Some("Nmap OS detection".into())
        } else if os_fingerprint.is_some() {
            Some("Nmap OS class".into())
        } else {
            None
        };
        let os_class = os_class_node
            .as_ref()
            .and_then(|node| node.attribute("type"));
        let mut device = Device {
            ip,
            hostname: hostname.clone(),
            hostname_source: hostname.as_ref().map(|_| "Nmap hostname".into()),
            mac_address,
            manufacturer,
            open_ports,
            response_ms: None,
            icmp_response_ms: None,
            udp_responsive_ports: Vec::new(),
            os_fingerprint,
            os_fingerprint_source,
            os_accuracy,
            device_type: None,
            device_type_source: None,
            services,
        };
        if let Some(kind) = os_class {
            let normalized = match kind.to_ascii_lowercase().as_str() {
                "router" | "switch" | "firewall" | "wap" | "bridge" => Some("Network appliance"),
                "printer" => Some("Printer"),
                "specialized" => Some("Specialized device"),
                _ => None,
            };
            if let Some(kind) = normalized {
                device.device_type = Some(kind.into());
                device.device_type_source = Some("Nmap OS class".into());
            }
        }
        scanner::enrich_device_identity(&mut device);
        devices.push(device);
    }
    Ok(devices)
}

#[cfg(test)]
mod tests {
    use super::parse_xml;
    #[test]
    fn parses_nmap_fingerprint() {
        let xml = r#"<nmaprun><host><status state="up"/><address addr="192.168.1.20" addrtype="ipv4"/><address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/><hostnames><hostname name="fileserver.local"/></hostnames><ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Windows" version="10"/></port></ports><os><osmatch name="Microsoft Windows 10" accuracy="96"/></os></host></nmaprun>"#;
        let devices = parse_xml(xml).expect("valid XML");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].hostname.as_deref(), Some("fileserver.local"));
        assert_eq!(devices[0].open_ports, vec![445]);
        assert_eq!(
            devices[0].os_fingerprint.as_deref(),
            Some("Microsoft Windows 10")
        );
        assert_eq!(devices[0].os_accuracy, Some(96));
        assert!(devices[0].services[0].contains("Windows 10"));
    }
    #[test]
    fn parses_nmap_os_class_and_identity_sources() {
        let xml = r#"<nmaprun><host><status state="up"/><address addr="192.168.1.1" addrtype="ipv4"/><address addr="AA-BB-CC-DD-EE-FF" addrtype="mac" vendor="Juniper Networks"/><hostnames><hostname name="router.example.local."/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports><os><osmatch name="Juniper Junos" accuracy="98"/><osclass type="router" vendor="Juniper" osfamily="Junos" accuracy="98"/></os></host></nmaprun>"#;
        let devices = parse_xml(xml).expect("valid Nmap XML");
        let item = &devices[0];
        assert_eq!(item.hostname.as_deref(), Some("router.example.local"));
        assert_eq!(item.hostname_source.as_deref(), Some("Nmap hostname"));
        assert_eq!(item.mac_address.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(item.manufacturer.as_deref(), Some("Juniper Networks"));
        assert_eq!(
            item.os_fingerprint_source.as_deref(),
            Some("Nmap OS detection")
        );
        assert_eq!(item.device_type.as_deref(), Some("Network appliance"));
        assert_eq!(item.device_type_source.as_deref(), Some("Nmap OS class"));
    }

    #[test]
    fn falls_back_to_nmap_os_class_when_os_match_is_missing() {
        let xml = r#"<nmaprun><host><status state="up"/><address addr="192.168.1.2" addrtype="ipv4"/><os><osclass type="router" vendor="Juniper" osfamily="Junos" osgen="21.4" accuracy="91"/></os></host></nmaprun>"#;
        let devices = parse_xml(xml).expect("valid Nmap XML");
        assert_eq!(
            devices[0].os_fingerprint.as_deref(),
            Some("Juniper Junos 21.4")
        );
        assert_eq!(
            devices[0].os_fingerprint_source.as_deref(),
            Some("Nmap OS class")
        );
        assert_eq!(devices[0].os_accuracy, Some(91));
        assert_eq!(devices[0].device_type.as_deref(), Some("Network appliance"));
    }

    #[test]
    fn ignores_hosts_without_ipv4_and_down_hosts() {
        let xml = r#"<nmaprun><host><status state="up"/><address addr="fe80::1" addrtype="ipv6"/></host><host><status state="down"/><address addr="192.168.1.2" addrtype="ipv4"/></host></nmaprun>"#;
        assert!(parse_xml(xml).expect("valid XML").is_empty());
    }
}
