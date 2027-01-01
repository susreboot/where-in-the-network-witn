# WITN — Where in the Network

**Know what's connected.**

WITN is a Windows-first network discovery utility designed to make local network visibility approachable. It pairs a focused discovery engine with a clean, modern desktop interface and plain-English explanations.

## Current status

Early development — v0.1.0 preview.

The first milestone includes:
- A native Rust desktop application built with egui/eframe.
- IPv4 address and CIDR input, including multiple subnet targets in one scan.
- Deduplicated target handling for overlapping or repeated ranges, with a 16,384-address aggregate scan ceiling.
- TCP connection checks against common ports.
- Reverse DNS hostname lookup when available.
- Local ARP/neighbor-cache MAC address discovery for hosts on the same Layer-2 segment.
- Best-effort offline manufacturer identification from a small built-in OUI prefix list.
- Live scan progress and discovered-device results with IP, hostname, MAC, manufacturer, open ports, and probe duration.
- A dedicated NOC workspace with scan-derived topology, device counts, scan progress, MAC identification totals, and a network asset table.
- A scan-derived device topology map that groups discovered endpoints by the target subnet/range, independent of SNMP availability.
- A dark graphite interface with cyan accents.
- Manual SNMPv3 AuthPriv system identity queries using SHA-256 and AES-128.
- Read-only retrieval of sysName, sysDescr, sysObjectID, and sysUpTime.
- Read-only IF-MIB interface inventory using bounded SNMP GETNEXT walks: interface description, MAC address, administrative/operational status, MTU, and reported speed.
- Read-only Q-BRIDGE-MIB VLAN discovery: VLAN IDs/names and observed port PVID assignments.
- Read-only LLDP-MIB neighbor discovery: remote system name/description, remote port, chassis ID, and local receiving port index.
- A visual LLDP neighborhood view for the currently queried device, including observed local-to-remote port relationships.
- A centralized settings panel with a session-only Meraki Dashboard API key and organization ID entry point.
- Font-independent vector-drawn interface icons rendered by egui, avoiding missing Unicode icon glyphs.

## Important discovery limitation

The current scanner identifies devices that accept connections on the checked TCP ports across any supplied, reachable IPv4 ranges. The scan-derived topology map visualizes discovered endpoints grouped by their scanned range; these group connectors are organizational relationships, not verified physical or Layer-2 links. Routed scanning depends on the workstation's routing table and intervening network ACLs/firewalls; WITN does not bypass network segmentation. A device that does not respond is **not necessarily offline**. Firewalls, host configuration, VLAN boundaries, and network policy can prevent these checks from succeeding. MAC addresses are read from the operating system's ARP/neighbor cache and are generally available only for devices on the same local Layer-2 segment. Manufacturer names are best-effort matches against a small built-in OUI list; an unknown manufacturer does not mean the MAC address is invalid.

WITN does not claim that a quiet scan proves an address is unused.

## SNMPv3 infrastructure discovery

The initial SNMPv3 panel performs a manual, read-only query against one IP address using SNMPv3 USM AuthPriv (SHA-256 authentication and AES-128 privacy) on UDP port 161. It retrieves the standard system group values: system name, description, object identifier, and uptime. The UI does not save credentials to disk, and the discovery module exposes GET requests only. Configure a dedicated least-privilege SNMPv3 account on each managed device and ensure UDP/161 is permitted from the workstation. The interface inventory performs bounded GETNEXT walks of standard IF-MIB columns. Some devices restrict table access or omit optional values; missing values are shown as unavailable. Interface speed is the standard ifSpeed value and may be capped at 4,294,967,295 bits per second on interfaces faster than 4 Gbps. VLAN discovery currently reports configured VLAN names and per-port PVID observations where Q-BRIDGE-MIB is exposed; this is not a complete tagged/untagged membership map. LLDP neighbor data is read from LLDP-MIB and is available only when LLDP is enabled and the device exposes the remote systems table. Local port values are reported as interface indexes, not guaranteed friendly interface names. CDP remains future work. Credentials currently exist in application memory while the query runs; secure OS credential storage and memory-hardening are future work.

## Application settings and credentials

The settings panel currently provides a session-only entry point for Meraki Dashboard API credentials. Values are held in application memory and are discarded when WITN closes; they are not yet persisted or used to make API requests. Persistent credential storage using Windows Credential Manager or DPAPI will be implemented before saved credentials or production integrations are enabled. Never use a production API key in this preview build.

## Build

Install Rust 1.90 or newer (required by the SNMPv3 library), then run:

```powershell
cargo run --release
```

## Scope and responsible use

Only scan networks and address ranges you own or are explicitly authorized to assess. The initial version performs a limited set of TCP connection checks and does not attempt exploitation, authentication, or intrusive service testing.

## Roadmap

1. Reliable discovery and clear scan-state reporting.
2. Multi-subnet scanning across directly connected and routed IPv4 networks.
3. Expand SNMPv3 discovery to IP addressing and improve VLAN port membership/interface mapping; add device classification.
4. Expanded device identification and manufacturer/OUI coverage.
5. Expand infrastructure topology by combining observations from multiple queried devices, verifying reciprocal LLDP links, and distinguishing confirmed links from scan-range groupings.
6. CSV export, Windows packaging, installer, icons, and automated release builds.

## Technology

- Rust
- egui / eframe
- snmp2 (SNMPv3 with pure-Rust cryptography)
- Tokio
- ipnet
- Reverse DNS lookup
- Windows ARP cache integration

## License

MIT. See [LICENSE](LICENSE) once added.


## Network platform integrations

- A central integrations settings area with session-only credential fields for Cisco Meraki, Juniper Mist, and HPE Aruba Central.
- Planned connector targets include Cisco Catalyst Center, Fortinet FortiManager/FortiGate, Palo Alto Panorama, Ubiquiti UniFi, Ruckus, and ExtremeCloud IQ.
