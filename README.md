<div align="center">

<img src="docs/screenshots/logo-PEye.png" width="30%" alt="PublicEye: OSINT Intelligence Platform"/>

<br>

[![Version](https://img.shields.io/badge/version-3.0-f0a500?style=flat-square)]()
[![License](https://img.shields.io/badge/license-MIT-f0a500?style=flat-square)](LICENSE)
[![Modules](https://img.shields.io/badge/modules-20-f0a500?style=flat-square)]()
[![Python](https://img.shields.io/badge/Python-3.8+-f0a500?style=flat-square&logo=python&logoColor=white)]()

**OSINT Intelligence Platform**

[Live Platform](https://siteq8.github.io/PublicEye) · [Features](#-live-api-modules) · [Quick Start](#-quick-start) · [Release](https://github.com/SiteQ8/PublicEye/releases/tag/v3.0.0)

</div>

---

## What is PublicEye

PublicEye is a full-featured OSINT intelligence platform that performs live scans using real public APIs, with results displayed instantly inline, without redirecting users outside the platform.

It’s designed for analysts, investigators, and security teams who require real-time intelligence capabilities.

## Demo data

The Investigations and IOC Manager pages, and the IOC and case counters on the dashboard, show hardcoded samples; the scan and lookup modules return live results. Demo data: the results shown here are hardcoded samples that only show how the tool works. Every brand, domain and organisation in them is fictional.

---

## Screenshots

<div align="center">

### Login

<img src="docs/screenshots/login.svg" width="50%" alt="Login"/>

### Dashboard: Intelligence Overview

<img src="docs/screenshots/dashboard.svg" width="100%" alt="Dashboard"/>

### Domain Scan: Live Results from sans.org

<img src="docs/screenshots/scan.svg" width="100%" alt="Scan Results"/>

</div>

---

## Live API Modules

Every result is real data from public APIs, queried in real-time.

| Module | API Source | What It Does |
|--------|-----------|--------------|
| **DNS Records** | dns.google | A, AAAA, MX, NS, TXT, SOA, CNAME, CAA with SPF/DMARC flagging |
| **Subdomains** | crt.sh | Certificate Transparency: all unique subdomains from every cert ever issued |
| **IP & Geolocation** | ipwho.is | Country, city, ISP, ASN, coordinates with flag emoji |
| **Shodan InternetDB** | internetdb.shodan.io | Open ports, hostnames, CPEs, CVEs, no API key needed |
| **Email Security** | dns.google | MX, SPF, DMARC, 10 DKIM selectors, STRONG/MODERATE/WEAK score |
| **WHOIS / RDAP** | rdap.org | Registration dates, status, nameservers, registrar entities |
| **Crypto Tracker** | blockchain.info | Bitcoin balance, TX count, recent transactions with links |
| **Wayback Machine** | archive.org | Check archived snapshots, link to full calendar |
| **GitHub Code Search** | api.github.com | Repository search with stars, language, description |
| **CertStream** | certstream.calidog.io | Real-time WebSocket certificate monitoring with brand filter |
| **Username Probing** | Direct HTTP | Probes 20 platforms live, shows LIKELY EXISTS / CHECK MANUALLY |

---

## Inline Search Modules

Results load inside PublicEye, no external tabs, no context switching.

| Module | Method | What It Does |
|--------|--------|--------------|
| **Telegram OSINT** | iframe (TGStat, Lyzem) | Channel/group search with switchable source tabs |
| **Dark Web** | iframe (SearX.be) | Dark web references + leak searches |
| **Social Media** | iframe (SearX, Phonebook.cz) | Social media intel with 3 source tabs |
| **Google Dorks** | Generator + iframe | 14 auto-generated dorks with Run ▶ button |
| **Phone Lookup** | iframe (SearX.be) | Phone number intelligence search |
| **Email Discovery** | iframe (Phonebook.cz) | Email address discovery |
| **Image OSINT** | iframe (SearX.be) | Image intelligence search |

---

## Intelligence Features

| Feature | Description |
|---------|-------------|
| **Dashboard** | 5 live metrics, OSINT capabilities table, threat level, quick actions |
| **Investigations** | Case management with INV IDs, priorities, IOC counts |
| **IOC Manager** | 12 preloaded indicators: add custom IOCs (domain/ip/hash/email/url/cve) |
| **Threat Feeds** | 6 sources: CISA ICS-CERT, AlienVault OTX, URLhaus, PhishTank, MalwareBazaar, FS-ISAC |
| **Reports** | JSON, HTML, CSV, STIX/TAXII export formats |
| **API Keys** | Optional: Shodan, VirusTotal, Hunter.io, SecurityTrails, AbuseIPDB |
| **Settings** | Scan engine, CertStream, platform preferences |

---

## Quick Start

### Online

**[https://siteq8.github.io/PublicEye](https://siteq8.github.io/PublicEye)**

Login: `admin` / `Eye@2025`

### Local

```bash
git clone https://github.com/SiteQ8/PublicEye.git
open PublicEye/docs/index.html
```

### Python CLI

```bash
pip install requests
python3 publiceye.py -t sans.org -m all -o html
```

---

## Architecture

**Self-contained**, zero server, zero build step, zero dependencies.  
Secure, client-side architecture with sandboxed execution.  
🚀 Tier 2 & 3 coming soon: enhanced features, integrations, and advanced security.
20 sidebar pages organized into 5 sections:

- **Intelligence:** Dashboard, Investigations, IOC Manager
- **Collection:** Domain Recon, Shodan, Email OSINT, Username
- **Social & Dark Web:** Social Media, Telegram, Dark Web
- **Advanced:** Crypto, Google Dorks, Wayback, Code Search, Image, Phone
- **Monitoring:** CertStream (live WebSocket), Threat Feeds

**Design:** Dark OSINT theme, JetBrains Mono + Outfit fonts, gold `#F0A500` accent on near-black `#07080A`, CRT scanline overlay, login with demo credentials.

---

## License

MIT, see [LICENSE](LICENSE).

---

<div align="center">
  <sub>PublicEye v3.0, OSINT Intelligence Platform</sub><br>
  <sub><a href="https://github.com/SiteQ8">@SiteQ8</a>, Ali AlEnezi</sub>
</div>
