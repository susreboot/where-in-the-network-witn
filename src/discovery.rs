use ipnet::Ipv4Net;
use std::net::Ipv4Addr;
use std::sync::{atomic::AtomicBool, mpsc::Sender, Arc};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub hostname_source: Option<String>,
    pub mac_address: Option<String>,
    pub manufacturer: Option<String>,
    pub open_ports: Vec<u16>,
    pub response_ms: Option<u128>,
    #[serde(default)]
    pub icmp_response_ms: Option<u128>,
    /// UDP ports that returned a protocol-valid response; silence is inconclusive.
    #[serde(default)]
    pub udp_responsive_ports: Vec<u16>,
    pub os_fingerprint: Option<String>,
    #[serde(default)]
    pub os_fingerprint_source: Option<String>,
    pub os_accuracy: Option<u8>,
    #[serde(default)]
    pub device_type: Option<String>,
    #[serde(default)]
    pub device_type_source: Option<String>,
    pub services: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum ScanEvent {
    Progress { checked: usize, total: usize },
    DeviceFound(Device),
    DeviceUpdated(Device),
    Finished,
    Cancelled,
    Failed(String),
}

/// A single discovery job. Keeping targets in a request object leaves room
/// for provider-specific options without coupling the UI to scanner details.
#[derive(Clone, Debug)]
pub struct DiscoveryRequest {
    pub networks: Vec<Ipv4Net>,
    /// TCP ports selected for this scan.
    pub tcp_ports: Vec<u16>,
    /// Whether to send one bounded ICMP echo request per target.
    pub icmp_enabled: bool,
    /// Whether to send bounded, protocol-valid DNS and NTP discovery requests.
    pub udp_enabled: bool,
    pub cancel: Arc<AtomicBool>,
}

/// Discovery providers report observations through the same event contract.
/// Future providers can implement this for Nmap XML, vendor APIs, or other
/// authorized discovery sources.
pub trait DiscoveryProvider: Send + Sync {
    fn id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn start(&self, request: DiscoveryRequest, sender: Sender<ScanEvent>);
}

/// Coordinates the currently selected discovery provider. The first release
/// intentionally uses one provider so completion/progress semantics remain
/// unambiguous; multi-provider event aggregation can be added independently.
pub struct DiscoveryEngine {
    provider: Box<dyn DiscoveryProvider>,
}

impl Default for DiscoveryEngine {
    fn default() -> Self {
        Self {
            provider: Box::new(crate::scanner::TcpConnectProvider),
        }
    }
}

impl DiscoveryEngine {
    pub fn provider_id(&self) -> &'static str {
        self.provider.id()
    }

    pub fn provider_name(&self) -> &'static str {
        self.provider.display_name()
    }

    pub fn start_scan(&self, request: DiscoveryRequest, sender: Sender<ScanEvent>) {
        self.provider.start(request, sender);
    }
}

#[cfg(test)]
mod tests {
    use super::{DiscoveryEngine, DiscoveryProvider};

    #[test]
    fn default_engine_registers_native_tcp_provider() {
        let engine = DiscoveryEngine::default();
        assert_eq!(engine.provider_id(), "tcp-connect");
        assert_eq!(engine.provider_name(), "TCP connect discovery");
    }
}
