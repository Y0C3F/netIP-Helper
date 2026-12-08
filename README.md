# netIP-Helper — IP, Subnet, CIDR & Port Intelligence Suite

[![Version](https://img.shields.io/badge/version-v1.0.0-1363b8?style=for-the-badge)](MODE_OPERATOIRE.md)
[![Client-Side](https://img.shields.io/badge/Zero_Backend-HTML5_&_JS-0ea5e9?style=for-the-badge)](index.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981?style=for-the-badge)](LICENSE)

**netIP-Helper** is a zero-backend, client-side network engineering and OSINT utility suite combining five essential IP, subnet, CIDR, and port tools in a clean SaaS interface.

📖 **Full Operational Guide / Mode Opératoire**: [MODE_OPERATOIRE.md](MODE_OPERATOIRE.md)

---

## Included Modules

1. **Public IP Analyzer** — Extracts unique public IPs from lists or raw logs, filters private RFC 1918 / CGNAT ranges, enriches via `ipinfo.io` / `ipwho.is` / `ipapi.co` + built-in infrastructure DB, and provides direct OSINT links (IPinfo, AbuseIPDB, VirusTotal, Shodan, BGP.he.net) with CSV export.
2. **IP / Subnet Analyzer (v4/v6)** — Batch validator, normalizer (RFC 5952 IPv6 compression), and Public/Private classifier with `.txt`/`.csv` import and CSV/TXT export.
3. **CIDR & Subnet Calculator** — Exact IPv4 & IPv6 subnet calculation (Network Address, Broadcast, Netmask, Wildcard Mask, Usable Host Range, Host Count, Prefix Density).
4. **Port Info & Validator** — Validates single ports, port ranges (`8080-8090`), and protocol expressions (`tcp/443`, `udp/53`) alongside a searchable 57-port Well-Known Ports database with risk profiles.
5. **Membership & Overlap Check** — IP-in-Subnet containment check, 2-subnet comparator, and batch CIDR overlap detector matrix.

---

## Project Structure

```text
netIP-Helper/
├── index.html              # 5-module SaaS Web UI
├── MODE_OPERATOIRE.md      # Complete step-by-step operational guide (FR)
├── README.md               # Overview & quick start
├── LICENSE                 # MIT License
└── assets/
    ├── css/styles.css      # Royal-navy sidebar & light ice-slate SaaS theme
    └── js/
        ├── ip-math.js      # Pure IPv4/IPv6, CIDR, port & risk math engine
        └── app.js          # UI controller, OSINT enrichment & exports
```

---

## Run Locally

Open `index.html` directly in any modern browser, or serve locally:

```powershell
cd netIP-Helper
python -m http.server 8765 --bind 127.0.0.1
```
Then open **http://127.0.0.1:8765**.
