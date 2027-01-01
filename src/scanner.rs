use ipnet::Ipv4Net;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::mpsc::Sender,
    time::Duration,
};
use tokio::{net::TcpStream, task::JoinSet, time::timeout};

#[derive(Clone, Debug)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub open_ports: Vec<u16>,
    pub response_ms: Option<u128>,
}

#[derive(Clone, Debug)]
pub enum ScanEvent {
    Progress { checked: usize, total: usize },
    DeviceFound(Device),
    Finished,
    Failed(String),
}

const PORTS: &[u16] = &[22, 53, 80, 135, 139, 443, 445, 3389];

pub fn parse_network(input: &str) -> Result<Ipv4Net, String> {
    let trimmed = input.trim();
    let network = if trimmed.contains('/') {
        trimmed.parse::<Ipv4Net>()
            .map_err(|_| "Enter a valid IPv4 network, such as 192.168.1.0/24.".to_string())?
    } else {
        format!("{trimmed}/32").parse::<Ipv4Net>()
            .map_err(|_| "Enter a valid IPv4 address or CIDR network.".to_string())?
    };

    if network.prefix_len() < 20 {
        return Err("For this initial release, scans are limited to /20 or smaller networks (up to 4,096 addresses).".into());
    }
    Ok(network)
}

pub fn start_scan(network: Ipv4Net, sender: Sender<ScanEvent>) {
    std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                let _ = sender.send(ScanEvent::Failed(format!("Could not start scanner: {error}")));
                return;
            }
        };

        runtime.block_on(async move {
            let hosts: Vec<Ipv4Addr> = if network.prefix_len() == 32 {
                vec![network.network()]
            } else {
                network.hosts().collect()
            };
            let total = hosts.len();
            let mut tasks = JoinSet::new();
            let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(128));

            for ip in hosts {
                let permit_pool = semaphore.clone();
                let tx = sender.clone();
                tasks.spawn(async move {
                    let _permit = permit_pool.acquire_owned().await.ok();
                    let started = std::time::Instant::now();
                    let mut open_ports = Vec::new();

                    for port in PORTS {
                        let address = SocketAddr::new(IpAddr::V4(ip), *port);
                        if timeout(Duration::from_millis(450), TcpStream::connect(address))
                            .await
                            .is_ok_and(|result| result.is_ok())
                        {
                            open_ports.push(*port);
                        }
                    }

                    if !open_ports.is_empty() {
                        let hostname = tokio::task::spawn_blocking(move || {
                            dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok()
                        }).await.ok().flatten();

                        let _ = tx.send(ScanEvent::DeviceFound(Device {
                            ip,
                            hostname,
                            open_ports,
                            response_ms: Some(started.elapsed().as_millis()),
                        }));
                    }
                    let _ = tx.send(ScanEvent::Progress { checked: 1, total });
                });
            }

            while tasks.join_next().await.is_some() {}
            let _ = sender.send(ScanEvent::Finished);
        });
    });
}

#[cfg(test)]
mod tests {
    use super::parse_network;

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
    fn rejects_invalid_input() {
        assert!(parse_network("not-an-address").is_err());
    }
}
