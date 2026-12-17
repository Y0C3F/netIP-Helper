# netIP-Helper — Client-Side Network Engineering & IP Intelligence Suite

[![Version](https://img.shields.io/badge/version-v1.0.0-2563eb?style=for-the-badge)](MODE_OPERATOIRE.md)
[![Architecture](https://img.shields.io/badge/Architecture-100%25_Client--Side-0ea5e9?style=for-the-badge)](index.html)
[![Standards](https://img.shields.io/badge/RFC-1918_%7C_5952_%7C_6598-10b981?style=for-the-badge)](index.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge)](LICENSE)
[![Live Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-0ea5e9?style=for-the-badge)](https://y0c3f.github.io/netIP-Helper/)

**netIP-Helper** is a fast, zero-backend **Network Engineering, Subnetting & IP OSINT Intelligence Suite** built for network architects, firewall auditors, and SOC analysts. Every calculation runs **100% client-side** in your browser with automatic sample clearing on focus, CSV/JSON/clipboard exports, and multi-source public IP enrichment.

📖 **Mode Opératoire (FR)**: [MODE_OPERATOIRE.md](MODE_OPERATOIRE.md)

---

## Project Context & Why It Exists

During firewall policy audits, incident triage, and enterprise network design, engineers constantly switch between fragmented online calculators to validate public IPs, compress IPv6 addresses, compute CIDR boundaries, check risky ports, and detect overlapping subnets.

**netIP-Helper** consolidates all 5 everyday network engineering workflows into a single clean, auditable, privacy-preserving workspace:
- **Safe for Sensitive Log Snippets**: IP parsing, CIDR math, port lookup, and subnet overlap detection execute locally in JavaScript without sending internal IP plans to third-party servers.
- **Instant Friction-Free UX**: Sample inputs auto-clear cleanly on click/focus so operators can paste logs or IPs immediately.
- **Audit-Ready Exports**: Export enriched IP tables and subnet calculations to CSV or clipboard reports in one click.

---

## Screenshots

### 1. Public IP Analyzer & Multi-Source OSINT Enrichment
![netIP-Helper Public IP Analyzer](docs/screenshots/netip-public-analyzer.png)

### 2. Exact CIDR & Subnet Calculator (IPv4 & IPv6 RFC 5952)
![netIP-Helper CIDR & Subnet Calculator](docs/screenshots/netip-cidr-calculator.png)

---

## Core Modules (5 Views)

| Module | Purpose | Technical Details |
| :--- | :--- | :--- |
| **1. Public IP Analyzer** | Extract & enrich public IPs from logs | Separates public IPs from RFC 1918/6598 private IPs; queries `ipinfo.io` and `ipwho.is` for ASN, ISP, organization, city/country, and exports CSV/reports. |
| **2. IP / Subnet Classifier** | Bulk validate & normalize IPv4/IPv6 | Imports `.txt`/`.csv` lists, normalizes IPv6 via **RFC 5952** compression, and classifies Private, CGNAT (`100.64.0.0/10`), Link-Local, Loopback, and Public scopes. |
| **3. CIDR & Subnet Calculator** | Exact IPv4 & IPv6 subnet math | Computes Network Address, Broadcast, Subnet Mask, Wildcard Mask, Usable Host Range, Total/Usable Host counts, prefix density bar, and quick presets. |
| **4. Port Info & Validator** | Security lookup across 57 service ports | Instant search by port number, protocol (`TCP`/`UDP`), service name, and risk classification (`High`, `Medium`, `Low`) for firewall rule reviews. |
| **5. Membership & Overlap Matrix** | Detect subnet collisions & containment | Checks whether an IP belongs to a CIDR block and computes pairwise `OVERLAP` / `CONTAINS` / `DISJOINT` matrices across network plans. |

---

## Quick Start

```powershell
git clone https://github.com/Y0C3F/netIP-Helper.git
cd netIP-Helper
python -m http.server 8765 --bind 127.0.0.1
```

Open **http://127.0.0.1:8765** in your browser (or open `index.html` directly).

### Keyboard Shortcuts
- `1`–`5`: Switch directly between the 5 network engineering modules (`Public IP`, `IP Classifier`, `CIDR Calc`, `Port Validator`, `Overlap Matrix`).

---

## Contributing & Governance

- [Mode Opératoire (FR)](MODE_OPERATOIRE.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [MIT License](LICENSE)
