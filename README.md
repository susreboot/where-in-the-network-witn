# WITN — Where in the Network

**Know what's connected.**

WITN is a Windows-first network discovery utility designed to make local network visibility approachable. It pairs a focused discovery engine with a clean, modern desktop interface and plain-English explanations.

Project site: [https://susreboot.github.io/where-in-the-network-witn/](https://susreboot.github.io/where-in-the-network-witn/). The page source lives in [`site/`](site/) and is published from the `gh-pages` branch.

## Current status

Early development — v0.6.5 preview.

The v0.6.5 maintenance release fixes the discovered-device inventory viewport so multiple device rows are visible without requiring the user to scroll immediately. It also applies the formatting correction required by the Windows CI workflow.

The first milestone includes:
- A native Rust desktop application built with egui/eframe.
- A provider-oriented discovery architecture with a shared device/event model, discovery request contract, and an initial TCP-connect provider.
- TCP port probing separated from target enumeration and host enrichment, making scan methods independently testable and replaceable.
- IPv4 address and CIDR input, including multiple subnet targets in one scan.
- Deduplicated target handling for overlapping or repeated ranges, with a 16,384-address aggregate scan ceiling.
- TCP connection checks using Common, Windows / SMB, Network infrastructure, and Web services profiles, or up to 128 custom TCP ports.
- Independent local ARP/neighbor-cache observations before and after active TCP checks, so a cached local host can appear even when none of the selected TCP ports accepts a connection.
- Native service fingerprinting across a curated set of 100 common TCP ports, including protocol-aware probes for HTTP, SSH, SMB2/3, RDP, Redis, MySQL, PostgreSQL, and common banner-based services.
- Optional UDP discovery for DNS (53) and NTP (123), using small protocol-valid requests and recording only validated responses. UDP is off by default; no response is inconclusive.
- Multi-source hostname resolution: reverse DNS (PTR) with a bounded two-second lookup, followed by a bounded Windows NetBIOS name-table fallback when PTR lookup is unavailable. Hostnames are normalized and the UI identifies the source of each resolved name.
- Local ARP/neighbor-cache MAC address discovery for hosts on the same Layer-2 segment.
- Best-effort offline manufacturer identification from an expanded built-in OUI prefix list covering common enterprise and endpoint vendors; unknown and invalid MAC addresses remain unidentified.
- Live scan progress and discovered-device results with IP, hostname, MAC, manufacturer, device type, evidence source, open ports, service banners, application-level OS-family hints, and probe duration.
- The NOC evidence legend uses egui-drawn vector circles and a diamond for the default gateway marker, avoiding Unicode symbol glyphs that may render inconsistently across Windows fonts.
- A dedicated NOC workspace with vector-drawn section, metric, and device-evidence icons; scan-derived topology; device counts; scan progress; MAC identification totals; a network asset table; and NOC report CSV, standalone HTML, and PDF export.
- An inventory device detail panel opened by selecting an IP address, showing available identity, fingerprint, service, port, and probe observations, with copy actions for individual fields, the IP address, and the complete detail record.
- CSV export for the currently filtered inventory and the most recent 500 saved scan-history entries, including scan metadata and per-device observations.
- A scan-derived device topology map that groups discovered endpoints by the target subnet/range, independently detects and highlights the active IPv4 default gateway when available, and displays open TCP ports as green service badges beneath each device.
- Switchable dark and light themes with theme-aware navigation, settings surfaces, readable form fields, and high-contrast cyan/teal accents. UI status indicators use text or vector-drawn shapes rather than unsupported Unicode icon glyphs.
- Manual SNMPv3 AuthPriv system identity queries using SHA-256 and AES-128.
- Read-only retrieval of sysName, sysDescr, sysObjectID, and sysUpTime.
- Read-only IF-MIB interface inventory using bounded SNMP GETNEXT walks: interface description, MAC address, administrative/operational status, MTU, and reported speed.
- Read-only Q-BRIDGE-MIB VLAN discovery: VLAN IDs/names and observed port PVID assignments.
- Read-only LLDP-MIB neighbor discovery: remote system name/description, remote port, chassis ID, and local receiving port index.
- A visual LLDP neighborhood view for the currently queried device, including observed local-to-remote port relationships.
- A redesigned integrations settings window with a wider, scrollable layout, side-by-side Meraki/Mist cards, a dedicated Aruba configuration card, planned connector list, and clearly separated credential-security controls.
- Windows Credential Manager storage for Meraki API keys, Juniper Mist API tokens, and Aruba Central OAuth client credentials, with explicit save/load/delete controls.
- Font-independent vector-drawn interface icons rendered by egui, avoiding missing Unicode icon glyphs.

## Discovery architecture

The scan form also offers optional ICMP echo discovery and optional DNS/NTP UDP response discovery. When enabled, WITN sends one bounded ping request per target using the operating system ping utility. A successful reply is recorded as ICMP evidence separately from TCP response time and open ports. The default remains disabled. A missing ICMP reply is inconclusive because endpoint firewalls and network ACLs often filter echo requests. ICMP does not replace TCP checks and does not change network configuration. Optional UDP discovery sends a small DNS A query for the reserved `witn-probe.invalid` name to UDP/53 and an NTP client request to UDP/123. Each response wait is limited to 700 ms; only responses with matching DNS transaction/response fields or a valid NTP server/broadcast response with a matching originate timestamp are recorded. Silence is not interpreted as a closed port. UDP discovery is disabled by default.

The scan form provides focused TCP profiles: **Common** checks the existing default ports; **Windows / SMB** checks common Windows management and file-sharing ports; **Network infrastructure** checks common SSH, HTTPS, and network-device management ports; and **Web services** checks common HTTP/HTTPS alternatives. Selecting **Custom** clears the preset and allows up to 128 operator-selected TCP ports. All profiles perform TCP connection checks only. They do not log in, issue configuration commands, or establish that a service is vulnerable. Optional UDP discovery is a separate checkbox and currently tests only DNS and NTP protocol responses; it does not perform generic UDP port scanning. ICMP and TCP are separate evidence types; an ICMP reply can identify a responsive host even when none of the selected TCP ports accept connections.

The desktop UI submits target ranges to the discovery engine through a provider-neutral request and event contract. The initial provider is the native Rust scanner with configurable TCP connection checks, optional ICMP echo probes, and optional protocol-specific DNS/NTP UDP probes. It keeps target enumeration, TCP port checks, ICMP response evidence, and local neighbor-cache observations as separate signals. The scan UI accepts comma- or whitespace-separated TCP ports; blank input selects ports 22, 53, 80, 135, 139, 443, 445, and 3389. Custom selections are deduplicated, validated (1–65535), and limited to 128 ports. Local ARP/neighbor-cache entries are collected independently before and after TCP probing and merged into the same inventory records. Cache entries can be stale and are not proof that a device is currently reachable. Discovered devices use a shared model so future providers can contribute observations without requiring the NOC and inventory views to understand provider-specific output formats.

The provider interface is intentionally small in this first refactoring. WITN currently runs one native provider per scan; combining multiple native providers will require an explicit event aggregator so progress and completion are reported correctly. Native service fingerprinting is a separate, optional workflow that imports protocol observations into the shared device model. It scans a curated list of 100 common TCP ports, limits each run to 1,024 addresses, and uses bounded connection and response timeouts.


Hostname resolution prefers reverse DNS PTR records, bounded to two seconds per lookup. On Windows, devices without a usable PTR record receive a best-effort NetBIOS lookup using nbtstat, with a 1.8-second per-host timeout and no more than 16 concurrent NetBIOS lookups. Returned names are normalized (including removal of trailing DNS root dots and rejection of placeholder/IP-literal values). NetBIOS names may be unavailable when NetBIOS over TCP/IP is disabled, filtered, or unsupported; this fallback does not bypass network controls. A missing name remains explicitly unresolved rather than being guessed from the MAC address.

The current scanner identifies devices that accept connections on the checked TCP ports across any supplied, reachable IPv4 ranges. Native fingerprinting separately checks a curated common-port set and sends small, read-only protocol probes to identify services and exposed version/banner details. It can derive cautious OS-family hints when a service explicitly identifies its platform, such as an SSH distribution banner, Microsoft IIS/HTTPAPI, or Redis server information. SMB2/3 and RDP responses identify those services but are not treated as proof of Windows. These are application-layer observations, not raw TCP/IP stack fingerprints. Device-type labels expose their evidence source, such as an OUI vendor match, native application/service fingerprint, or TCP port/service pattern. A vendor match is a manufacturer hint, not proof of the device's function. The scan-derived topology map visualizes discovered endpoints grouped by their scanned range; these groupings are organizational relationships, not verified physical or Layer-2 links. The map reads the active IPv4 default route from the Windows routing table to display the default gateway; if that route cannot be read, the gateway is marked unavailable rather than guessed. When a discovered device matches that gateway address, WITN labels it **Router** with source **IPv4 routing table**, regardless of manufacturer. Hostnames that clearly indicate a router, gateway, or firewall are labeled **Router candidate**. Green port badges show only TCP ports that accepted the scanner connection checks. Routed scanning depends on the workstation's routing table and intervening network ACLs/firewalls; WITN does not bypass network segmentation. A device that does not respond is **not necessarily offline**. Firewalls, host configuration, VLAN boundaries, and network policy can prevent these checks from succeeding. MAC addresses are read from the operating system's ARP/neighbor cache and are generally available only for devices on the same local Layer-2 segment. Manufacturer names are best-effort matches against an expanded but still incomplete built-in OUI prefix list; an unknown manufacturer does not mean the MAC address is invalid.

WITN does not claim that a quiet scan proves an address is unused.

## Native service and OS-family fingerprinting

Run a WITN discovery scan first, then select **Fingerprint devices**. The native fingerprint worker scans a curated list of 100 common TCP ports across the same validated IPv4 targets, with a 1,024-target limit and bounded concurrency/timeouts. It uses small, read-only protocol exchanges to identify services and banners, including HTTP server headers, SSH/FTP/SMTP/POP3/IMAP banners, SMB2/3 dialect negotiation, RDP/X.224 responses, Redis server information, MySQL greeting versions, and PostgreSQL SSL negotiation. Service details are added to the device inventory and saved scan snapshot. The worker also performs bounded reverse-DNS/NetBIOS hostname resolution and imports MAC/manufacturer observations from the local ARP neighbor cache when available. HTTPS ports are currently identified by their port assignment only; TLS handshake, certificate, and encrypted service-version inspection remain a follow-on capability.

OS-family hints are emitted only when an application or protocol response provides useful evidence. Each hint includes its evidence source. This initial native implementation does not assign Nmap-style numeric match accuracy. A service banner can identify a product or distribution, but it does not prove the underlying kernel or hardware. This first native implementation does **not** reproduce Nmap's raw-packet TCP/IP stack fingerprinting, its complete service-probe database, or its full OS-match database. It does not require Nmap, Npcap, or administrator privileges for the TCP connect probes. Follow organizational software and network policies and scan only authorized ranges.

## SNMPv3 infrastructure discovery

The initial SNMPv3 panel performs a manual, read-only query against one IP address using SNMPv3 USM AuthPriv (SHA-256 authentication and AES-128 privacy) on UDP port 161. It retrieves the standard system group values: system name, description, object identifier, and uptime. The UI does not save credentials to disk, and the discovery module exposes GET requests only. Configure a dedicated least-privilege SNMPv3 account on each managed device and ensure UDP/161 is permitted from the workstation. The interface inventory performs bounded GETNEXT walks of standard IF-MIB columns. Some devices restrict table access or omit optional values; missing values are shown as unavailable. Interface speed is the standard ifSpeed value and may be capped at 4,294,967,295 bits per second on interfaces faster than 4 Gbps. VLAN discovery currently reports configured VLAN names and per-port PVID observations where Q-BRIDGE-MIB is exposed; this is not a complete tagged/untagged membership map. LLDP neighbor data is read from LLDP-MIB and is available only when LLDP is enabled and the device exposes the remote systems table. Local port values are reported as interface indexes, not guaranteed friendly interface names. CDP remains future work. Credentials currently exist in application memory while the query runs; secure OS credential storage and memory-hardening are future work.

## Appearance

Use the top-bar theme control to cycle through **Dark**, **Light**, and **Neon Cyber** appearances while WITN is running. Dark remains the default. Neon Cyber uses a deep navy palette, bright cyan primary accents, dark blue surfaces, and a restrained cyan grid backdrop. The palette is adapted to egui's native desktop controls; browser-only effects such as particle animation, CSS glow, and responsive web breakpoints are intentionally not simulated. Theme selection is saved locally and restored on the next launch. The same preferences file also remembers inventory search text, TCP port filter, hostname/open-port filter, and sort selection.

## Local user preferences

WITN automatically saves the selected appearance (Dark, Light, or Neon Cyber) and inventory view settings (search text, TCP port filter, hostname/open-port filter, and sort order). Preferences are restored at startup and stored locally in:

```
%LOCALAPPDATA%\\WITN\\preferences.json
```

If `LOCALAPPDATA` is unavailable, WITN falls back to `%APPDATA%` and then the current user's home directory. The file contains display and filter preferences only. API credentials are not written to this file; saved secrets remain in Windows Credential Manager. Preferences are not synchronized between computers.

## Application settings and credentials

The settings panel includes configuration entry points for Cisco Meraki Dashboard, Juniper Mist, and HPE Aruba Central. On Windows, the credential actions store the following secrets in the current user's Windows Credential Manager using the Rust `keyring` library:

- Meraki Dashboard API key.
- Juniper Mist API token.
- Aruba Central OAuth client ID and client secret.

Use **Save credentials securely** to store non-empty secret fields, **Load saved credentials** to retrieve them into the current session, and **Delete saved credentials** to remove the stored entries. Organization IDs, customer/tenant IDs, and API base URLs remain session-only in this milestone. The credential store is scoped to the current Windows user profile; WITN does not place API secrets in its own configuration files or intentionally write them to logs. Access to the Windows account and its credential store remains a security boundary.

These settings do not yet make vendor API requests. The next integration milestone will add connection tests and read-only inventory retrieval with vendor-specific authentication, timeouts, and error handling. Non-Windows builds compile with credential-storage operations reported as unsupported. Do not treat a stored credential as proof that a vendor connection works.

## CSV exports

Use **Export inventory CSV** above the discovered-device list to export the current view, including active search and filter selections. The NOC workspace provides CSV, standalone HTML, and PDF report exports. HTML and PDF reports use a structured executive summary, a dedicated scan-range map page, and a separate asset register; HTML includes print-to-PDF support. Each report includes scan status, target ranges, checked-address totals, default gateway, device and MAC counts, and the NOC asset inventory. The HTML report is self-contained and print-friendly; the PDF is generated directly by WITN. Use **Export history CSV** in Scan History to export the most recent 500 saved scans. History exports include scan ID, timestamp, targets, duration, completion/cancellation status, device count, and device observations. Fields containing commas, quotes, or line breaks are escaped using standard CSV quoting. Exports are created only when requested and saved to a location chosen in the Windows Save dialog; WITN does not transmit exported data.

## In-app Help / About

The **Help / About** workspace is available from the left navigation. It includes:

- Application identity, package version, and a link to the source repository.
- A short getting-started guide for targets, TCP ports, scans, and inventory review.
- Explanations of unknown hostnames, MAC/manufacturer observations, open TCP ports, and topology limitations.
- Troubleshooting for empty scans, native service fingerprinting limitations, SNMPv3 timeouts, local scan history, and CSV export failures.
- An authorized-use reminder describing WITN's limited, read-only discovery scope.

The displayed version is read from the Cargo package version, so it stays aligned with `Cargo.toml`.

## Build

WITN is a Windows desktop app. There is no installer yet, so build and start it from PowerShell.

1. Install Rust 1.90 or newer from [https://rustup.rs](https://rustup.rs). Download `rustup-init.exe`, run it, and accept the default install. If the installer asks for Visual Studio C++ build tools, install those too. Close PowerShell and open a new window when the install finishes.
2. Confirm Rust is ready:

```powershell
rustc --version
cargo --version
```

3. Download the source. With Git:

```powershell
git clone https://github.com/susreboot/where-in-the-network-witn.git
cd where-in-the-network-witn
```

Without Git, download the repository ZIP from GitHub, extract it, and `cd` into the folder that contains `Cargo.toml`.

4. Start the app from that folder:

```powershell
cargo run --release
```

The first build can take several minutes. Leave PowerShell open. When the build finishes, the WITN window opens.

5. In WITN, enter one address or range you are allowed to scan, such as `192.168.1.0/24` or `127.0.0.1`, then click **Start scan**.

If `cargo` is not recognized, restart PowerShell or the computer and try again. If the build fails, confirm you are in the folder that contains `Cargo.toml` and that `rustc --version` reports 1.90 or newer.

## Scope and responsible use

Only scan networks and address ranges you own or are explicitly authorized to assess. The initial version performs limited TCP connection checks, optional ICMP echo requests, and optional protocol-specific DNS/NTP UDP discovery requests. It does not attempt exploitation, authentication, or intrusive service testing.

## Local scan history

Completed native scans are saved locally in a SQLite database under the current Windows user's `%LOCALAPPDATA%/WITN/history.db` folder. The Scan History workspace lists the most recent 500 scans and can reopen a saved device snapshot without rescanning. Active native scans can be cancelled from the scan progress area; outstanding TCP probe tasks are stopped, devices already discovered remain in the current results, and the partial result is saved with a `Cancelled` status. Existing history databases are upgraded automatically to include scan status. Each snapshot stores the original target text, completion timestamp (Unix time), duration, device count, and discovered device fields including hostname, MAC address, manufacturer, and open TCP ports. The current snapshot captures the native scan results. After successful native fingerprinting, WITN updates the most recently saved history snapshot so the stored inventory matches the enriched on-screen results. The database is local to the current user profile; it is not synchronized or transmitted. History is saved after a successful native scan. Historical comparison is available by selecting two saved scans (A and B). WITN compares devices by IP and reports additions, removals, and changes to hostname, MAC address, manufacturer, device classification, OS fingerprint/source, open TCP ports, and detected services. CSV export is available for the current filtered inventory and the most recent 500 history entries. History export includes scan metadata and one row per discovered device; empty scans retain a metadata-only row. The Scan History workspace supports deleting an individual entry, deleting all saved scans after an explicit confirmation, and applying a 30-, 90-, or 180-day retention window. Unlimited retention is also available and does not delete records. Retention is applied only when the operator selects **Apply retention**; WITN does not silently purge scan records. The workspace reports the number of currently listed saved scans and the SQLite database file size. Deleting a history entry also clears any open snapshot or comparison selection that references it.

## Development roadmap

### Stage 1 — Core application workflows
- [x] Native IPv4/CIDR scanning and multi-subnet target validation.
- [x] Discovered-device inventory and scan progress.
- [x] Scan history with local SQLite snapshots and historical scan comparison.
- [x] Cancel active scans and retain partial results.
- [x] Search inventory across IP, hostname and name source, MAC, manufacturer, device type, OS and fingerprint source, services, and detected ports.
- [x] Filter by TCP port, hostname resolution, and presence of open ports.
- [x] Sort by IP address, hostname, manufacturer, device type, open-port count, or response time.
- [x] Select an inventory device to open a detail panel with hostname/source, normalized MAC/manufacturer, device classification/source, OS fingerprint/confidence/source, open TCP ports, detected services, and probe duration.
- [x] Copy device fields and addresses, including individual detail values and a complete device summary.
- [x] Export the current filtered inventory and saved scan history to CSV, including scan status and device observations.
- [x] In-app Help / About with getting-started guidance, discovery limitations, and troubleshooting.

### Stage 2 — Finish core usability and polish
- [x] Persist user preferences, including theme and inventory view settings.
- [x] Add a selectable Neon Cyber theme alongside Dark and Light, with deep navy surfaces, cyan primary accents, and a subtle grid backdrop.
- [x] Remove duplicate workspace navigation and redundant Settings entry points.
- [x] Improve inventory empty-state guidance and provide a direct clear-filters action.
- [x] Add conservative evidence-based device classifications, explicit observation-status labels, and actionable scan-error guidance.
- [x] Align the discovered-device search, port filter, device filter, sort control, and clear action in a consistent labeled grid.
- [x] Standardize workspace title size, subtitle styling, and title-to-subtitle spacing across Overview, NOC, Scan History, and Help / About.
- [x] Review and standardize spacing and typography across Overview, NOC, Scan History, Help / About, and Settings.
- [x] Add Ctrl+1 through Ctrl+5 shortcuts for Overview, NOC, Scan History, Help / About, and Settings.
- [x] Make the workspace sidebar user-resizable and use consistent compact central workspace padding.
- [x] Clarify topology evidence with a scan-range grouping label, observation legend, and distinct device evidence markers.
- [x] Add individual and bulk history deletion, configurable 30/90/180-day or unlimited retention, and local database size reporting.
- [x] Make Overview, NOC, Scan History, Help / About, Settings, and the scan-range inventory map reflow for smaller windows.

### Stage 3 — Expand native discovery
- [x] Add named TCP port profiles for common endpoints, Windows / SMB, network infrastructure, and web services, while retaining custom TCP port selection.
- [x] Add optional ICMP echo host discovery with a bounded one-ping probe and distinct response evidence.
- [x] Optional DNS and NTP UDP discovery using bounded protocol-valid requests; only valid responses are recorded, with UDP disabled by default.
- [x] Improve hostname, OS, MAC, and device-type enrichment with bounded PTR/NetBIOS resolution, normalized MAC addresses, expanded offline OUI hints, native service-banner and protocol fingerprints, and clearly sourced port-based heuristics.
- [x] Replace external Nmap enrichment with native bounded scanning of 100 common TCP ports and read-only application protocol probes.
- [x] Add live fingerprint progress reporting and a multi-row discovered-device table with a taller viewport that displays multiple device rows at once.
- [ ] Add TLS handshake, certificate metadata, ALPN, and HTTPS service/version identification.
- [ ] Add optional TCP/IP stack OS fingerprinting using packet capture, with explicit privilege and driver requirements.
- [ ] Expand native service signatures and version matching beyond the initial protocol set.
- [ ] Improve SNMPv3 inventory, interface-to-IP mapping, and VLAN/port relationships.
- [ ] Add reciprocal LLDP validation and CDP where supported.

### Stage 4 — Read-only network platform integrations
- [ ] Cisco Meraki Dashboard API connection test and read-only inventory.
- [ ] Juniper Mist API connection test and read-only inventory.
- [ ] HPE Aruba Central API connection test and read-only inventory.
- [ ] Add vendor-specific timeouts, permission guidance, error handling, and credential protection.
- [ ] Evaluate Cisco Catalyst Center, Fortinet, Palo Alto, Ubiquiti, Ruckus, and Extreme after the first integrations.

### Stage 5 — NOC, reporting, and distribution
- [ ] Richer operational NOC with device health and availability.
- [ ] Verified topology, VLAN/subnet context, and infrastructure status.
- [ ] Scheduled scans, change alerts, and summary reporting.
- [x] Add standalone HTML and paginated PDF NOC reporting alongside CSV export.
- [ ] Add Excel inventory and scan-history exports.
- [ ] Windows installer, application branding, and signed release workflow.

**Development rule:** finish and verify the simple core workflows before expanding into complex integrations or monitoring. Discovery remains read-only and limited to networks the operator is authorized to assess.

## Topology evidence and interpretation

The scan-derived inventory map is a **scan-range view**, not a physical network diagram. The map, group frames, and device table resize with the workspace. On a narrow window the cards stack into fewer columns, and long card text is shortened so it stays inside the card. Devices are grouped by the CIDR ranges supplied for the scan; that grouping is inferred from the target list and does not establish Layer-2 adjacency, a switch connection, or a physical link. device table use an evidence marker to distinguish a TCP port response, an ICMP echo reply, a DNS/NTP UDP protocol response, a MAC address found in the local neighbor cache, and an IP address observed without those signals. The default gateway is read separately from the workstation's active IPv4 routing table.

The SNMP view's LLDP neighborhood is different: its neighbor entries are reported by the queried device through LLDP-MIB. A displayed line means that device reported the neighbor; it does not establish that the neighbor reported the reverse relationship. Reciprocal LLDP validation and broader multi-device topology remain planned work. Missing LLDP entries do not prove that no physical connection exists.

## Device classification and observation status

The inventory and device detail view provide conservative device classification based only on observations already collected. Classification sources are shown alongside the result: **MAC vendor** (built-in OUI match), **Native application/service fingerprint**, or **TCP ports / services**. Examples include network-infrastructure candidates identified from vendor prefixes, printer candidates identified from print-related ports/services, and Windows/SMB host candidates identified from narrow port patterns. These labels are candidates, not verified device identities. Devices without sufficient evidence remain **Unclassified**.

Hostname resolution is bounded: reverse DNS PTR lookups have a two-second timeout, followed on Windows by the existing limited-concurrency NetBIOS fallback. Returned names are normalized, and each resolved name identifies its source. MAC addresses are normalized to lowercase colon-separated notation; invalid, broadcast, all-zero, and multicast addresses are rejected as endpoint MACs. Manufacturer identification uses an expanded but incomplete offline OUI prefix list, using the built-in offline OUI list; no external vendor lookup is required.

Native fingerprinting records service and application evidence, including protocol-specific responses and version/banner strings. OS-family hints are labeled **Native application/service fingerprint** and include a conservative confidence estimate. Port-only inferences remain labeled **TCP port heuristic** and do not carry a confidence percentage. Neither a service banner nor a port pattern proves the underlying operating system or device role.

Observation status distinguishes TCP, ICMP, and protocol-valid DNS/NTP UDP responses from a local neighbor-cache observation or an IP-only observation. These labels describe what WITN observed; they are not health checks and do not imply that an endpoint is offline when no probe responds. Scan errors now appear in a consistent issue panel with a short next-step suggestion.

## UI polish notes

Workspace headers now use a consistent 24 px title and 12 px subtitle treatment. Primary workspace sections use a consistent 16 px heading scale, with smaller 9–11 px labels reserved for metadata, table headers, and field captions. Vertical gaps between workspace headers, toolbars, cards, and result sections have been normalized while retaining denser spacing inside data tables. Settings uses the same title hierarchy as the main workspaces, and integration descriptions use a more readable body size. These adjustments are limited to layout and presentation; discovery behavior and data handling are unchanged.

The workspace navigation presents one entry per destination. Settings is accessed from the sidebar rather than duplicated in the top bar. Inventory empty states distinguish an unpopulated inventory from filters that hide existing results, and the filtered-empty state provides a one-click reset.

The sidebar can be resized between a compact and expanded width. Central workspace padding uses a compact, consistent margin to preserve usable content space. Keyboard shortcuts are available from anywhere in the main application: **Ctrl+1** Overview, **Ctrl+2** NOC, **Ctrl+3** Scan History, **Ctrl+4** Help / About, and **Ctrl+5** Settings. Selecting Scan History with its shortcut also refreshes the saved scan list.

## Version 0.6.4

v0.6.4 gives the discovered-device table a minimum viewport height so multiple device rows remain visible without scrolling, while retaining the wide, horizontally scrollable table layout.

- The desktop window can shrink to 720×520. Overview, NOC, Scan History, Help / About, and Settings wrap, stack, or scroll so controls and text stay inside the window.
- The scan-range inventory map sizes to the available pane. device table use fewer columns on narrow windows, and long hostnames, addresses, and port lists stay inside each card.
- The LLDP neighborhood view stacks neighbor cards when the pane is narrow and scales the radial layout when it is wider.
- Metric cards drop to one or two columns on smaller panes. Inventory filters stack, and wide tables keep readable columns with horizontal scrolling.
- A discovered device that matches the workstation default gateway is labeled **Router**, with source **IPv4 routing table**. Hostnames that clearly indicate a router, gateway, or firewall are labeled **Router candidate**.
- Manufacturer matching uses a broader built-in IEEE OUI table for common home and business network equipment.
- Scan, history, SNMP, and CSV handling fixes from the previous review are included: TCP port validation before a scan starts, SNMPv3 credential handling, native fingerprint history snapshot updates, CSV formula-prefix protection, and compiler/CI cleanup.

## Interface themes

- Light and dark themes use egui's supported `Visuals` background and widget styling APIs.
- Foreground colors for status, warning, error, and credential indicators adapt to the active theme to maintain readable contrast.

## Technology

- Rust
- egui / eframe
- snmp2 (SNMPv3 with pure-Rust cryptography)
- Tokio
- ipnet
- Reverse DNS lookup and Windows NetBIOS fallback
- Windows ARP cache integration
- Native TCP service and application fingerprinting with bounded, protocol-aware probes

## License

MIT. See [LICENSE](LICENSE).


## Network platform integrations

- A central integrations settings area with session-only credential fields for Cisco Meraki, Juniper Mist, and HPE Aruba Central.
- Planned connector targets include Cisco Catalyst Center, Fortinet FortiManager/FortiGate, Palo Alto Panorama, Ubiquiti UniFi, Ruckus, and ExtremeCloud IQ.


### Theme contrast improvements
The light theme uses darker foreground colors for device-map labels and port badges, stronger borders around device table, and a high-contrast credential-vault label. Credential security explanatory text is also rendered with the primary text color for readability. Dark-theme port badge colors remain tuned for dark surfaces.

### Navigation fix
- Selecting NOC now exits Scan History before displaying the NOC workspace, so navigation works directly between those sections.


### Neon Cyber theme
- Deep navy background (#0a0f1c) and dark blue surfaces (#0d1a3a).
- Neon cyan (#00ffcc) is the primary action and navigation accent.
- Cyan grid lines provide subtle depth without competing with inventory data.
- High-contrast text and restrained status colors preserve readability in a dense desktop utility.
- Magenta and purple are used sparingly for warning/error emphasis; electric blue remains available for future semantic accents.
