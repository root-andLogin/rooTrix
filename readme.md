# 🦉RooTrix v1.0     |    RooTrix  V2.0

> AI Pentest Agent — Tkinter Edition
> A desktop penetration-testing assistant with an animated intro, live dashboard,
> severity charts, CVE/CVSS disclosure, recon panel, scan history and multi-format
> reporting — all in pure Python + Tkinter.

---

## Table of Contents

1. [Overview](#overview)
2. [Feature Highlights](#feature-highlights)
3. [Project Structure](#project-structure)
4. [Requirements](#requirements)
5. [Installation](#installation)
6. [Usage Guide](#usage-guide)
7. [Understanding the Output](#understanding-the-output)
8. [Report Formats](#report-formats)
9. [Scan Checks Reference](#scan-checks-reference)
10. [History Database](#history-database)
11. [Troubleshooting](#troubleshooting)
12. [Security & Ethics Notice](#security--ethics-notice)
13. [Roadmap](#roadmap)

---

## Overview

**RooTrix** is a lightweight, self-contained desktop penetration-testing agent.
It performs non-intrusive reconnaissance and vulnerability checks against a target
URL, enriches findings with real CVE data from the NVD (National Vulnerability
Database), and produces downloadable reports.

It is designed for:

- Students learning offensive security workflows
- Pentesters who want a fast first-pass triage tool
- Hackathon demos where visual output matters
- Lab environments (HTB, THM, Juice Shop, DVWA)

> Not a replacement for Burp Suite, Nuclei or Nessus — it is a **fast triage +
> reporting front-end** for common low-hanging-fruit issues.

---

## Feature Highlights

| Feature                        | Description                                                                                                                                             |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 🎬 **Animated intro**          | Radar-sweep splash screen that auto-closes after ~2.6s                                                                                                  |
| 📊 **Live dashboard**          | Stat cards (scans run, critical/high/medium/low) that update per scan                                                                                   |
| 📈 **Severity charts**         | Matplotlib donut chart (distribution %) + bar chart (count per severity), embedded in the UI                                                            |
| 🔎 **Recon panel**             | DNS/IP resolution, open port sweep with service labels, `Server` banner, tech fingerprint (WordPress / React / Django / Laravel / Next.js / Cloudflare) |
| 🚨 **12 vulnerability checks** | Security headers, TLS validity & protocol, exposed `.git` / `.env`, admin panels, directory listing, `phpinfo()`, server version disclosure             |
| 🧾 **CVE + CVSS**              | Queries NVD API 2.0 and attaches real CVE IDs with official CVSS base scores                                                                            |
| 🗂 **Scan history**            | SQLite-backed history tab — view and re-render any past report                                                                                          |
| 📄 **Multi-format export**     | PDF (`fpdf2`), styled HTML, and Markdown                                                                                                                |
| ⌨ **Live console**             | Real-time step-by-step scan log with timestamps                                                                                                         |
| 🖥 **Dark themed UI**          | GitHub-dark inspired palette, styled ttk widgets, severity-colored tree rows                                                                            |


---

## Project Structure

RooTrix/ ├── app.py # Main application (single file) ├── requirements.txt # Python dependencies ├── strixlite_history.db # Created automatically on first run (SQLite) └── reports/ # Created automatically; exported reports ├── strixlite_example.com_20261204_101500.pdf ├── strixlite_example.com_20261204_101500.html └── strixlite_example.com_20261204_101500.md





---

## Requirements

- **Python 3.8+**
- Internet access (for HTTP requests + NVD CVE lookups)

### Python packages (`requirements.txt`)

```txt
requests>=2.31
matplotlib>=3.7
fpdf2>=2.7


Package	Used for
requests	HTTP fingerprinting and path probing
matplotlib	Embedded severity charts
fpdf2	PDF report generation
All other imports (socket, ssl, sqlite3, tkinter, json, threading) are part of the Python standard library.

Installation
1. Get the files
bash



mkdirRooTrix&& cd RooTrix
Save the application code as app.py and the dependencies as requirements.txt.

2. Create a virtual environment (recommended)
Windows (PowerShell):

powershell



py -m venv .venv
.venv\Scripts\Activate.ps1
Linux / macOS:

bash



python3 -m venv .venv
source .venv/bin/activate
3. Install dependencies
bash



python -m pip install -r requirements.txt
4. Verify Tkinter is available
Tkinter ships with most Python installers. Check with:

bash



python -m tkinter
A small "Tk" window should appear.
If it fails on Linux: sudo apt install python3-tk
If it fails on Windows: re-run the Python installer and enable tcl/tk and IDLE.
5. Launch
bash



python app.py
Usage Guide
Step 1 — Animated intro
On launch, a radar-sweep splash screen appears for ~2.6 seconds while modules initialize. The main window then opens automatically.

Step 2 — Run a scan
Open the 🎯 NEW SCAN tab.
Enter a target: example.com or https://example.com (scheme is auto-added).
Press ▶ RUN SCAN (or hit Enter).
Watch the ⌨ LIVE CONSOLE stream each step:



[*] Resolving example.com ...
[+] IP: 93.184.216.34  |  Open ports: 80/HTTP, 443/HTTPS
[*] Fingerprinting HTTP response ...
[+] Status 200 | Server: nginx | Tech: Bootstrap
[!] FINDING [MEDIUM]: Missing Content-Security-Policy
[*] Enriching findings with CVE data (NVD API) ...
[✔] Scan complete.
Step 3 — Review results
Recon panel (left) — JSON view of IP, open ports, server banner, technologies.
Findings table (right) — severity-colored rows with CVSS estimate and matched CVE IDs.
Click any row — the detail box below shows description, evidence, remediation, and full CVE text.
Step 4 — Check the dashboard
Switch to 📊 DASHBOARD:

Stat cards update with this scan's counts.
Donut chart shows severity distribution (%).
Bar chart shows count per severity.
The findings table mirrors the last scan.
Step 5 — Export
From the NEW SCAN tab's export bar:



Button	Output
⬇ Export PDF	Watermarked-style PDF with recon header + findings + CVE table
⬇ Export HTML	Dark-themed HTML report, openable in any browser
⬇ Export Markdown	Plain-text report for docs / Git
Files land in reports/ and the full path is shown in a dialog.

Step 6 — History
Open 🗂 HISTORY:

Every scan is stored with timestamp, target, and severity counts.
📄 VIEW REPORT — re-renders the full Markdown report of that scan.
🗑 DELETE — removes a scan (with confirmation).
⟳ REFRESH — reloads the list.
Step 7 — Stop a scan
Press ⏹ STOP during a scan. The engine finishes its current step and the status bar shows Scan aborted.

Understanding the Output
Severity model


Severity	Color	Meaning
CRITICAL	🔴 #ff1744	Immediate compromise risk (exposed .env, .git)
HIGH	🟠 #ff5252	Strong attack path (invalid TLS, legacy protocols)
MEDIUM	🟡 #ffb300	Weakens defenses (missing CSP, HSTS)
LOW	🟢 #8bc34a	Minor hardening gap
INFO	🔵 #42a5f5	Informational disclosure
Risk score
risk_score = highest CVSS estimate among findings (0.0 – 10.0). It answers: "what is the worst thing on this box right now?"

CVSS estimates vs. official CVSS
Each check ships with a CVSS hint — a realistic baseline for that class of issue.
Matched CVEs carry official NVD scores (CVSS v3.1 → v3.0 → v2 fallback order).
Report Formats
Markdown skeleton
markdown



#RooTrixPenetration Test Report
**Target:** https://example.com
**Date:** 2026-12-04 10:15:00
**IP:** 93.184.216.34  **Open ports:** 80/HTTP, 443/HTTPS
**Server:** nginx  **Tech:** Bootstrap

**Risk score:** 5.4/10 — Severity summary: CRITICAL:0 HIGH:0 MEDIUM:2 LOW:2 INFO:1

## Findings

### 1. [MEDIUM] Missing Content-Security-Policy
- **CVSS (est.):** 5.4
- **Remediation:** Define a Content-Security-Policy header restricting script/style sources.
HTML
Self-contained dark-themed page — suitable to attach to a ticket or open in a browser.

PDF
Header block (target, date, recon), then findings ordered by severity, each with evidence, remediation and CVE sub-entries.

Scan Checks Reference


Check	Severity	CVSS (est.)	Detects
Missing HSTS	MEDIUM	5.9	No Strict-Transport-Security on HTTPS
Missing CSP	MEDIUM	5.4	No Content-Security-Policy
Missing X-Frame-Options	LOW	4.3	Clickjacking exposure
Missing X-Content-Type-Options	LOW	3.7	MIME-sniffing confusion
Server Version Disclosure	INFO	0.0	Server: nginx/1.18.0 style banner
TLS Certificate Invalid/Expired	HIGH	7.4	Untrusted or expired chain
Legacy TLS Enabled	HIGH	7.5	TLSv1.1 accepted → CVE enrichment
Directory Listing	MEDIUM	5.3	Index of / responses
Exposed .git	CRITICAL	9.1	.git/HEAD readable
Exposed .env	CRITICAL	9.8	.env readable
Admin Panel Reachable	MEDIUM	6.5	admin/, wp-admin/ return 200
phpinfo() Exposed	MEDIUM	5.3	phpinfo() page discoverable
Probed paths: .git/HEAD, .env, admin/, administrator/, wp-admin/, phpinfo.php, backup.zip, db.sql, config.php.bak, .htaccess, server-status, robots.txt, sitemap.xml, actuator/, api/, debug/, console/

Port sweep: 21, 22, 25, 80, 443, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 9000

History Database
SQLite file strixlite_history.db, table scans:



Column	Type	Contents
id	INTEGER PK	Auto-increment scan ID
ts	TEXT	ISO timestamp
target	TEXT	Scanned URL
findings_json	TEXT	Full findings array
summary_json	TEXT	Recon + counts + risk score
Inspect manually:

bash



sqlite3 strixlite_history.db "SELECT id, ts, target FROM scans ORDER BY id DESC LIMIT 5;"
Troubleshooting


Problem	Cause	Fix
ModuleNotFoundError: matplotlib	Dependency missing	python -m pip install matplotlib
ModuleNotFoundError: fpdf	Wrong package	pip install fpdf2 (not fpdf)
No module named tkinter	Tk not installed	Linux: sudo apt install python3-tk
Charts blank	HAS_MPL false	Install matplotlib; app still runs without charts
PDF export fails	fpdf2 missing	pip install fpdf2
No CVE results	NVD rate limit (5 req / 30s unauth)	Wait, or add an API key to the NVD request headers
SSLError on targets	Broken cert chain	Expected — verify=False is intentional
Blank window	Old Tcl/Tk	Update Python to 3.10+
Scan hangs	Target unreachable	Timeouts cap at 8s per request; press STOP
Recommended test targets
bash



# OWASP Juice Shop
docker run -d -p 3000:3000 bkimminich/juice-shop
# then scan http://localhost:3000
Security & Ethics Notice
Only scan systems you own or have written authorization to test.
The tool sends standard GET requests, header probes and port connects — non-destructive.
verify=False deliberately accepts invalid certificates so broken-TLS targets are still testable.
No credentials are stored; history contains only target URLs and findings.
Roadmap
 Subdomain enumeration module
 LLM-generated executive summary
 Authenticated scan support (cookies / bearer tokens)
 Nuclei template integration
 PDF severity charts
 Multi-target batch scanning
 Optional NVD API key field in the UI
 
 
 
 Copyright (c) 2026 [Your Name]. All rights reserved.

No permission is granted to use, copy, modify, merge, publish, distribute,
sublicense, or sell copies of this software without explicit written permission
from the copyright holder.
