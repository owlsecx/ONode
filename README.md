<h1 align="center">🦉 ONode</h1>

<p align="center"><b>Owl Network Diagnostic Suite</b><br/>
DNS · port scan · WHOIS · ping · traceroute · SSL/TLS · GeoIP · HTTP headers · CIDR · routes · latency</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.9%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ONode/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Scan and probe only hosts and networks you own or
> are permitted to assess.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

ONode is a one-stop **network reconnaissance and diagnostics** toolkit. It does
DNS lookups and dig-style record queries, finds your local and public IP, runs a
threaded TCP **port scan** with a top-ports table, performs **WHOIS**, **ping**,
**traceroute**, **SSL/TLS** inspection, **GeoIP**, **HTTP header** capture, a
**CIDR** calculator, routes / ARP listing, TCP **latency** measurement and IP
**classification**. Runs as an interactive menu or a non-interactive CLI with
JSON output, on Linux (also Windows/macOS).

## 💭 Why I built this

Network triage means a dozen different commands — `dig`, `nmap`, `whois`,
`traceroute`, `openssl s_client`, an IP calculator, a GeoIP lookup — each with
its own syntax and output. I wanted one tool that covers the whole first pass
from a single menu, gives clean colourised output, and can also run headless
with JSON so it drops straight into scripts and reports.

## ✨ Features

- **DNS** lookups + dig-style records; reverse DNS
- **Local & public IP**, IP **classification**, **CIDR** calculator
- **Port scan** (threaded) with a top-ports table
- **WHOIS** (the registry's own server, else RDAP), **ping**, **traceroute**, TCP **latency**
- **SSL/TLS** inspection — certificate, key, trust, whether it covers the host — **GeoIP**, **HTTP headers**
- **Routes / ARP** listing
- **Reports** — one or several checks in a self-contained **HTML** page, JSON, CSV or TXT
- Interactive menu TUI and a non-interactive CLI with **JSON output** and exit codes

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.9+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/ONode.git
cd ONode
pip install .          # installs the `ONode` command
# or: python3 -m onode
```

## 🚀 Usage

```bash
ONode                                  # interactive menu
ONode --dns example.com                 # DNS lookup
ONode --scan 192.168.1.10 --ports 1-1024
ONode --ssl example.com                 # SSL/TLS inspection
ONode --cidr 192.168.1.0/24             # CIDR calculator
ONode --classify 8.8.8.8 --json-out out.json
ONode --geoip 8.8.8.8                   # without an address: your public IP
ONode --whois example.com
ONode --headers https://example.com
ONode --trace example.com
ONode --dns example.com --ssl example.com --whois example.com -o report.html
```

## 🗂️ Project layout

A Python package (`onode/`): `colour_design_system`, `banner`, `help_screen`,
`ui_helpers`, `config`, `identity`, `top_ports`, `certificate`, `core_functions`,
`htmlkit`, `output_save`, `interrupt`,
`interactive_modules`, `main_menu`, `cli_mode` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ONode/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
