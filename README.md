# WITN — Where in the Network

**Know what's connected.**

WITN is a Windows-first network discovery utility designed to make local network visibility approachable. It pairs a focused discovery engine with a clean, modern desktop interface and plain-English explanations.

## Current status

Early development — v0.1.0 preview.

The first milestone includes:
- A native Rust desktop application built with egui/eframe.
- IPv4 address and CIDR input.
- TCP connection checks against common ports.
- Reverse DNS hostname lookup when available.
- Live scan progress and discovered-device results.
- A dark graphite interface with cyan accents.

## Important discovery limitation

This first scanner identifies devices that accept connections on the checked TCP ports. A device that does not respond is **not necessarily offline**. Firewalls, host configuration, VLAN boundaries, and network policy can prevent these checks from succeeding.

WITN does not claim that a quiet scan proves an address is unused.

## Build

Install the stable Rust toolchain, then run:

```powershell
cargo run --release
```

## Scope and responsible use

Only scan networks and address ranges you own or are explicitly authorized to assess. The initial version performs a limited set of TCP connection checks and does not attempt exploitation, authentication, or intrusive service testing.

## Roadmap

1. Reliable discovery and clear scan-state reporting.
2. Device identification, MAC address discovery, and manufacturer lookup.
3. User-configurable port checks and service hints.
4. Plain-English network insights and CSV export.
5. Windows packaging, installer, icons, and automated release builds.

## Technology

- Rust
- egui / eframe
- Tokio
- ipnet
- Reverse DNS lookup

## License

MIT. See [LICENSE](LICENSE) once added.
