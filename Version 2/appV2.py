#!/usr/bin/env python3
"""
STRIX-LITE v2.0 — AI Pentest Agent (Tkinter Edition)
=====================================================
Author   : root_andLogin
Features:
  - Animated radar splash screen
  - 5 switchable dark themes (full UI rebuild) 
  - Dark dashboard: stat cards, donut chart, severity bars, risk-trend line
  - Standard scan (headers, TLS, common paths) + DEEP scan
    (subdomains, nmap, .env hunt, API audit, WAF/403 bypass, crawler)
  - Deep scan now runs STANDARD scan afterwards automatically (2 phases)
  - Exposed asset path report: .env files, DB/backup files, API endpoints
  - CVE lookup + CVSS via NVD API 2.0
  - SQLite scan history with review/delete
  - Report export: PDF (footer: developer + copyright + page numbers), HTML, MD
  - NEW: Feedback tab — collect star ratings + comments during demos,
    stored in SQLite, exportable to CSV / Markdown

DISCLAIMER: Only scan targets you are explicitly authorized to test.
"""


# before uing this tool, kindly be aware of this modules and their functionality.
import os  
import csv
import re
import json
import socket
import sqlite3
import ssl
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from datetime import datetime
from urllib.parse import urlparse
import subprocess

import requests

try:
    import matplotlib
    matplotlib.use("TkAgg")
    from matplotlib.figure import Figure
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    HAS_MPL = True
except ImportError:
    HAS_MPL = False

try:
    from fpdf import FPDF
    HAS_PDF = True
except ImportError:
    HAS_PDF = False

APP_NAME  = "STRIX-LITE"
APP_VER   = "2.0"
DEV_NAME  = "root_andLogin"
COPYRIGHT = f"© {datetime.now().year} {DEV_NAME} — {APP_NAME}. All rights reserved."
DB_FILE   = "strixlite_history.db"
REPORT_DIR = "reports"
NVD_API   = "https://services.nvd.nist.gov/rest/json/cves/2.0"

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_COLORS = {"CRITICAL": "#ff1744", "HIGH": "#ff5252", "MEDIUM": "#ffb300",
              "LOW": "#8bc34a", "INFO": "#42a5f5"}

# ----------------------------------------------------------------------------
# THEMES (5) — applied at runtime; switching triggers a full UI rebuild
# ----------------------------------------------------------------------------
THEMES = {
    "GitHub Dark":     dict(BG="#0d1117", BG2="#161b22", CARD="#1c2128",
                            ACCENT="#58a6ff", ACCENT2="#7ee787",
                            FG="#e6edf3", MUTED="#8b949e", CONSOLE_BG="#010409"),
    "Midnight Purple": dict(BG="#0f0a1e", BG2="#1a1233", CARD="#241a45",
                            ACCENT="#a78bfa", ACCENT2="#34d399",
                            FG="#ece7ff", MUTED="#9a8fc7", CONSOLE_BG="#080514"),
    "Hacker Green":    dict(BG="#000000", BG2="#0a1a0a", CARD="#10240f",
                            ACCENT="#00ff41", ACCENT2="#00c853",
                            FG="#c8ffc8", MUTED="#4f8a4f", CONSOLE_BG="#001a00"),
    "Ocean Blue":      dict(BG="#0a1628", BG2="#0f2240", CARD="#16325c",
                            ACCENT="#38bdf8", ACCENT2="#4ade80",
                            FG="#e0f2fe", MUTED="#7ea6c9", CONSOLE_BG="#04101f"),
    "Crimson Night":   dict(BG="#120a0a", BG2="#1e0f0f", CARD="#2a1515",
                            ACCENT="#ff6b6b", ACCENT2="#ffd93d",
                            FG="#ffe8e8", MUTED="#b07a7a", CONSOLE_BG="#1a0505"),
}

def _apply_theme_globals(name):
    g = globals()
    for k, v in THEMES[name].items():
        g[k] = v

_apply_theme_globals("GitHub Dark")           # default
FONT   = ("Segoe UI", 10)
FONT_B = ("Segoe UI", 10, "bold")
FONT_H = ("Segoe UI", 16, "bold")
FONT_M = ("Consolas", 9)

# ----------------------------------------------------------------------------
# Findings knowledge base
# ----------------------------------------------------------------------------
CHECKS = {
    "missing_hsts": {"name": "Missing HTTP Strict-Transport-Security (HSTS)",
        "desc": "The server does not send the Strict-Transport-Security header, allowing SSL-stripping / protocol downgrade attacks.",
        "severity": "MEDIUM", "cvss_hint": 5.9,
        "remediation": "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains", "cve_search": None},
    "missing_csp": {"name": "Missing Content-Security-Policy",
        "desc": "No CSP header defined. Increases exposure to XSS and data-injection attacks.",
        "severity": "MEDIUM", "cvss_hint": 5.4,
        "remediation": "Define a Content-Security-Policy header restricting script/style sources.", "cve_search": None},
    "missing_xfo": {"name": "Missing X-Frame-Options (Clickjacking)",
        "desc": "Page can be framed by any origin, enabling clickjacking attacks.",
        "severity": "LOW", "cvss_hint": 4.3,
        "remediation": "Set X-Frame-Options: DENY or SAMEORIGIN, or use CSP frame-ancestors.", "cve_search": None},
    "missing_nosniff": {"name": "Missing X-Content-Type-Options",
        "desc": "Browser may MIME-sniff responses, leading to content-type confusion attacks.",
        "severity": "LOW", "cvss_hint": 3.7,
        "remediation": "Set X-Content-Type-Options: nosniff.", "cve_search": None},
    "server_disclosure": {"name": "Server Version Disclosure",
        "desc": "The Server header reveals software and version, aiding targeted attacks.",
        "severity": "INFO", "cvss_hint": 0.0,
        "remediation": "Remove or genericize the Server header (e.g., server_tokens off in nginx).", "cve_search": None},
    "tls_expired": {"name": "TLS Certificate Expired / Invalid",
        "desc": "The TLS certificate is expired, self-signed, or fails validation.",
        "severity": "HIGH", "cvss_hint": 7.4,
        "remediation": "Renew the certificate from a trusted CA and enable automatic renewal.",
        "cve_search": "tls certificate expired vulnerability"},
    "tls_old_version": {"name": "Outdated TLS/SSL Protocol Enabled",
        "desc": "Server accepts deprecated TLSv1.0/1.1 or SSLv3 (protocol downgrade risk).",
        "severity": "HIGH", "cvss_hint": 7.5,
        "remediation": "Disable TLS < 1.2; enforce TLS 1.2+ (prefer 1.3).",
        "cve_search": "tls 1.0 protocol downgrade vulnerability"},
    "dir_listing": {"name": "Directory Listing Enabled",
        "desc": "A common sensitive path returns a browsable index, exposing internal structure.",
        "severity": "MEDIUM", "cvss_hint": 5.3,
        "remediation": "Disable autoindex / directory listing on the web server.", "cve_search": None},
    "exposed_dotgit": {"name": "Exposed .git Directory",
        "desc": "/.git/HEAD is accessible — full source code and history may be recoverable.",
        "severity": "CRITICAL", "cvss_hint": 9.1,
        "remediation": "Block web access to .git; remove VCS artifacts from the webroot.", "cve_search": None},
    "exposed_env": {"name": "Exposed .env File",
        "desc": "/.env is accessible and may contain credentials, API keys, DB passwords.",
        "severity": "CRITICAL", "cvss_hint": 9.8,
        "remediation": "Block web access to .env; rotate any exposed credentials immediately.", "cve_search": None},
    "admin_panel": {"name": "Admin Panel Reachable",
        "desc": "A common admin path responded 200 and may be exposed to the internet.",
        "severity": "MEDIUM", "cvss_hint": 6.5,
        "remediation": "Restrict admin panels by IP allowlist / VPN, enforce MFA.", "cve_search": None},
    "phpinfo": {"name": "phpinfo() Page Exposed",
        "desc": "A phpinfo page is reachable, disclosing configuration, paths, and env vars.",
        "severity": "MEDIUM", "cvss_hint": 5.3,
        "remediation": "Remove phpinfo pages from production.", "cve_search": None},
    "db_exposed": {"name": "Database / Backup File Exposed",
        "desc": "A downloadable database dump, SQL file, or backup archive was found in the webroot.",
        "severity": "CRITICAL", "cvss_hint": 9.1,
        "remediation": "Remove backups/dumps from the webroot; block *.sql, *.db, *.zip at the webserver.",
        "cve_search": "database backup file exposed web"},
}

COMMON_PATHS = [
    ".git/HEAD", ".env", "admin/", "administrator/", "wp-admin/", "phpinfo.php",
    "backup.zip", "db.sql", "config.php.bak", ".htaccess", "server-status",
    "robots.txt", "sitemap.xml", "actuator/", "api/", "debug/", "console/",
]

try:
    import nmap as nmap_mod
    HAS_NMAP = True
except ImportError:
    HAS_NMAP = False

ADDON_UA = {"User-Agent": f"{APP_NAME}/{APP_VER}"}
SUB_WORDS = ["www","mail","api","dev","test","staging","admin","portal","vpn","sso",
             "auth","app","git","jenkins","grafana","kibana","db","redis","cdn",
             "backup","old","beta","demo","status","docs","shop","pay","hr","cpanel",
             "webmail","smtp","ns1","ns2","assets","storage","gateway","crm"]

ENV_PATHS_DEEP = [".env",".env.local",".env.production",".env.backup",".env.bak",
    ".env.dev",".env.old","backend/.env","app/.env","api/.env","config/.env",
    "laravel/.env","env.txt",".env~",".env.dist","core/.env","sites/default/settings.php"]

API_PATHS_DEEP = ["api/","api/v1/","api/v2/","rest/","graphql","swagger.json",
    "openapi.json","api-docs","actuator","actuator/health","actuator/env",
    "api/config","api/users","api/debug","api/tokens","debug/vars",
    ".well-known/openapi.json","graphql/console"]

DB_PATHS_DEEP = ["db.sql","backup.sql","database.sql","dump.sql","backup.zip",
    "backup.tar.gz","site.zip","db.sqlite","database.sqlite","dump/db.sql",
    "backup/db.sql","sql/backup.sql"]

SECRET_KEY_RE = re.compile(
    r"(?im)^\s*([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|DSN|API)[A-Z0-9_]*)\s*=\s*(.+)$")

BYPASS_HEADERS_SETS = [
    {},
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Forwarded-For": "127.0.0.1", "X-Original-URL": "/"},
    {"X-Rewrite-URL": "/"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
    {"X-Forwarded-Host": "localhost"},
    {"Client-IP": "127.0.0.1", "X-Real-IP": "127.0.0.1"},
]
BYPASS_PATH_VARIANTS = [lambda p: p, lambda p: p + "/.", lambda p: p + "/..;/",
                        lambda p: p.replace("/", "//"), lambda p: p + "%20",
                        lambda p: p + "?", lambda p: "/." + p.lstrip("/"),
                        lambda p: p.upper(), lambda p: "/" + p.lstrip("/") + "/..;/"]

# ----------------------------------------------------------------------------
# Database (scans + feedback)
# ----------------------------------------------------------------------------
def db_init():
    con = sqlite3.connect(DB_FILE)
    con.row_factory = sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT, target TEXT, findings_json TEXT, summary_json TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS feedback(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT, name TEXT, role TEXT, rating INTEGER, best_feature TEXT,
        comments TEXT)""")
    con.commit(); con.close()

def db_save(target, findings, summary):
    con = sqlite3.connect(DB_FILE)
    con.execute("INSERT INTO scans(ts,target,findings_json,summary_json) VALUES (?,?,?,?)",
                (datetime.now().isoformat(timespec="seconds"), target,
                 json.dumps(findings), json.dumps(summary)))
    con.commit(); con.close()

def db_list():
    con = sqlite3.connect(DB_FILE)
    rows = con.execute("SELECT id,ts,target,summary_json FROM scans ORDER BY id DESC").fetchall()
    con.close(); return rows

def db_get(sid):
    con = sqlite3.connect(DB_FILE)
    row = con.execute("SELECT ts,target,findings_json,summary_json FROM scans WHERE id=?", (sid,)).fetchone()
    con.close(); return row

def db_delete(sid):
    con = sqlite3.connect(DB_FILE)
    con.execute("DELETE FROM scans WHERE id=?", (sid,)); con.commit(); con.close()

def fb_save(name, role, rating, best, comments):
    con = sqlite3.connect(DB_FILE)
    con.execute("INSERT INTO feedback(ts,name,role,rating,best_feature,comments) VALUES (?,?,?,?,?,?)",
                (datetime.now().isoformat(timespec="seconds"), name, role, rating, best, comments))
    con.commit(); con.close()

def fb_list():
    con = sqlite3.connect(DB_FILE)
    rows = con.execute("SELECT id,ts,name,role,rating,best_feature,comments FROM feedback ORDER BY id DESC").fetchall()
    con.close(); return rows

def fb_stats():
    rows = fb_list()
    n = len(rows)
    avg = round(sum(r[4] for r in rows) / n, 2) if n else 0.0
    return n, avg

def fb_export_csv(path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "timestamp", "name", "role", "rating", "best_feature", "comments"])
        for r in fb_list():
            w.writerow(r)

def fb_export_md(path):
    rows = fb_list()
    n, avg = fb_stats()
    lines = [f"# {APP_NAME} — Demo Feedback Report", "",
             f"**Collected by:** {DEV_NAME}  |  **{COPYRIGHT}**", "",
             f"**Total responses:** {n}   **Average rating:** {avg} / 5", ""]
    for r in rows:
        stars = "★" * r[4] + "☆" * (5 - r[4])
        lines += [f"### {r[2]} ({r[3]}) — {stars}", f"*{r[1]}*", ""]
        if r[5]: lines.append(f"- Best feature: **{r[5]}**")
        if r[6]: lines.append(f"- Comments: {r[6]}")
        lines.append("")
    open(path, "w", encoding="utf-8").write("\n".join(lines))

# ----------------------------------------------------------------------------
# Engine helpers
# ----------------------------------------------------------------------------
def normalize_target(t: str) -> str:
    t = t.strip()
    if not t.startswith(("http://", "https://")):
        t = "https://" + t
    return t.rstrip("/")

def tcp_ports(host, ports=(80, 443, 8080, 8443, 21, 22, 25, 3306, 3389, 5432, 6379, 8000, 9000), timeout=1.5):
    open_ports = []
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        return None, []
    for p in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex((ip, p)) == 0:
                open_ports.append(p)
            s.close()
        except OSError:
            pass
    return ip, open_ports

SERVICE_HINTS = {80: "HTTP", 443: "HTTPS", 21: "FTP", 22: "SSH", 25: "SMTP",
                 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
                 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8000: "HTTP-Dev", 9000: "Service"}

def tls_info(host, port=443):
    info = {"cert_expired": False, "old_protocols": False, "issuer": "", "notAfter": ""}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                info["issuer"] = dict(x[0] for x in cert.get("issuer", {})).get("organizationName", "")
                not_after = cert.get("notAfter")
                info["notAfter"] = not_after or ""
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    info["cert_expired"] = exp < datetime.utcnow()
    except ssl.SSLCertVerificationError:
        info["cert_expired"] = True
    except Exception:
        pass
    for proto_name in ("TLSv1_1",):
        try:
            ctx2 = ssl.SSLContext(getattr(ssl, f"PROTOCOL_{proto_name}"))
            with socket.create_connection((host, port), timeout=3) as s2:
                with ctx2.wrap_socket(s2, server_hostname=host):
                    info["old_protocols"] = True
        except Exception:
            pass
    return info

def fetch_bypass(url, log=None):
    try:
        r = requests.get(url, timeout=6, verify=False, headers=ADDON_UA, allow_redirects=False)
    except requests.RequestException:
        return None
    if r.status_code not in (401, 403):
        return r
    path = urlparse(url).path or "/"
    for hs in BYPASS_HEADERS_SETS:
        for vf in BYPASS_PATH_VARIANTS:
            try:
                rb = requests.get(urlparse(url)._replace(path=vf(path)).geturl(),
                                  timeout=5, verify=False, headers={**ADDON_UA, **hs},
                                  allow_redirects=False)
                if rb.status_code == 200:
                    if log: log(f"[⚡] BYPASS OK: {hs} + {vf(path)} → 200 on {url}")
                    return rb
            except requests.RequestException:
                continue
    return r

# --- Exposed asset collector (env / db / api paths) --------------------------
def collect_exposed_assets(target, log):
    """Returns dict of discovered env / db / api paths with full URLs."""
    env, dbs, apis = [], [], []
    log("[*] Hunting exposed asset files (.env / db / backup) ...")
    for p in ENV_PATHS_DEEP:
        r = fetch_bypass(f"{target}/{p}", log)
        if r and r.status_code == 200 and "=" in r.text and not r.text.strip().startswith("<"):
            env.append(f"{target}/{p}")
            log(f"[!!!] .env exposed: {target}/{p}")
    for p in DB_PATHS_DEEP:
        r = fetch_bypass(f"{target}/{p}", log)
        if r and r.status_code == 200 and len(r.content) > 0:
            dbs.append(f"{target}/{p} ({len(r.content):,} bytes)")
            log(f"[!!!] DB/backup exposed: {target}/{p} ({len(r.content):,} bytes)")
    for p in API_PATHS_DEEP:
        r = fetch_bypass(f"{target}/{p}", log)
        if r and r.status_code < 400:
            apis.append(f"{target}/{p} [{r.status_code}]")
    log(f"[✔] assets found: {len(env)} .env | {len(dbs)} db/backup | {len(apis)} api")
    return {"env_paths": env, "db_paths": dbs, "api_paths": apis}

# --- Subdomain finder ---------------------------------------------------------
def find_subdomains(domain, log):
    subs, src = set(), {}
    try:
        log("[*] crt.sh passive lookup ...")
        r = requests.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=20, headers=ADDON_UA)
        if r.status_code == 200:
            for e in r.json():
                for n in e.get("name_value", "").split("\n"):
                    n = n.strip().lstrip("*.").lower()
                    if n.endswith(domain) and n != domain:
                        subs.add(n); src[n] = "crt.sh"
            log(f"[+] crt.sh → {len(subs)} subdomains")
    except requests.RequestException as e:
        log(f"[!] crt.sh failed: {e}")
    def probe(w):
        fq = f"{w}.{domain}"
        try: return fq, socket.gethostbyname(fq)
        except socket.gaierror: return None
    base = len(subs)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(30) as ex:
        for res in ex.map(probe, SUB_WORDS):
            if res and res[0] not in subs:
                subs.add(res[0]); src[res[0]] = f"dns-brute ({res[1]})"
    log(f"[✔] subdomain enum: {len(subs)} total ({len(subs)-base} via brute)")
    return sorted(subs), src

# --- Nmap with service + OS detection ----------------------------------------
def nmap_full(ip, log, ports="1-1000", os_detect=True):
    if HAS_NMAP:
        try:
            log(f"[*] nmap -sV{' -O -sC' if os_detect else ''} {ip} ...")
            nm = nmap_mod.PortScanner()
            nm.scan(ip, ports, arguments="-sV -T4 --open -Pn" + (" -O -sC" if os_detect else ""))
            results = []
            for h in nm.all_hosts():
                for proto in nm[h].all_protocols():
                    for port in nm[h][proto]:
                        s = nm[h][proto][port]
                        osm = (nm[h].get("osmatch") or [{}])
                        results.append({"port": port, "name": s.get("name", ""),
                                        "product": s.get("product", ""),
                                        "version": s.get("version", ""),
                                        "os": osm[0].get("name", "") if osm else "",
                                        "scripts": {k: v[:300] for k, v in s.get("script", {}).items()}})
                        log(f"[+] {port}/tcp OPEN {s.get('name','')} {s.get('product','')} "
                            f"{s.get('version','')} {('OS: '+osm[0]['name']) if osm and osm[0].get('name') else ''}")
            return results
        except Exception as e:
            log(f"[!] nmap failed ({e}) → raw fallback")
    BANNERS = {21:"FTP",22:"SSH",25:"SMTP",80:"HTTP",443:"HTTPS",445:"SMB",3306:"MySQL",
               3389:"RDP",5432:"PostgreSQL",6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",
               9200:"Elasticsearch",27017:"MongoDB"}
    from concurrent.futures import ThreadPoolExecutor
    def probe(p):
        s = socket.socket(); s.settimeout(1.5); banner = ""
        try:
            if s.connect_ex((ip, p)) == 0:
                try: s.settimeout(2); banner = s.recv(128).decode(errors="ignore").strip()
                except Exception: pass
                return {"port": p, "name": BANNERS.get(p, "?"), "product": banner[:60],
                        "version": "", "os": "", "scripts": {}}
        except OSError: pass
        finally:
            try: s.close()
            except Exception: pass
    with ThreadPoolExecutor(64) as ex:
        return [r for r in ex.map(probe, list(BANNERS)) if r]

# ----------------------------------------------------------------------------
# STANDARD SCAN
# ----------------------------------------------------------------------------
def recon_and_scan(target, log):
    findings = []
    parsed = urlparse(target)
    scheme, host = parsed.scheme, parsed.hostname

    log(f"[*] Resolving {host} ...")
    ip, ports = tcp_ports(host)
    recon = {"target": target, "ip": ip or "unresolved",
             "open_ports": [f"{p}/{SERVICE_HINTS.get(p, '?')}" for p in ports],
             "scheme": scheme, "server": "", "technologies": []}
    log(f"[+] IP: {ip}  |  Open ports: {', '.join(recon['open_ports']) or 'none (common set)'}")

    headers, body, status = {}, "", 0
    try:
        log("[*] Fingerprinting HTTP response ...")
        r = requests.get(target, timeout=8, verify=False, allow_redirects=True, headers=ADDON_UA)
        headers, status, body = dict(r.headers), r.status_code, r.text[:20000]
        server = headers.get("Server", "") or headers.get("X-Powered-By", "")
        recon["server"] = server
        techs = []
        low = body.lower()
        for sig, name in [("wp-content", "WordPress"), ("generator\" content=\"joomla", "Joomla"),
                          ("drupal", "Drupal"), ("__next", "Next.js"), ("ng-version", "Angular"),
                          ("react", "React"), ("laravel", "Laravel"), ("django", "Django"),
                          ("bootstrap", "Bootstrap"), ("cloudflare", "Cloudflare CDN")]:
            if sig in low:
                techs.append(name)
        recon["technologies"] = techs
        log(f"[+] Status {status} | Server: {server or 'hidden'} | Tech: {', '.join(techs) or 'n/a'}")
    except requests.RequestException as e:
        log(f"[!] HTTP request failed: {e}")

    def add(key, evidence=""):
        c = CHECKS[key]
        findings.append({"name": c["name"], "desc": c["desc"], "severity": c["severity"],
                         "cvss_hint": c["cvss_hint"], "remediation": c["remediation"],
                         "evidence": evidence, "cves": [], "cve_search": c["cve_search"]})
        log(f"[!] FINDING [{c['severity']}]: {c['name']} {evidence}")

    if headers:
        if "Strict-Transport-Security" not in headers and scheme == "https":
            add("missing_hsts")
        if "Content-Security-Policy" not in headers:
            add("missing_csp")
        if "X-Frame-Options" not in headers and "frame-ancestors" not in headers.get("Content-Security-Policy", ""):
            add("missing_xfo")
        if "X-Content-Type-Options" not in headers:
            add("missing_nosniff")
        if re.search(r"\d+\.\d+", headers.get("Server", "")):
            add("server_disclosure", f'(Server: {headers.get("Server")})')

    if scheme == "https":
        log("[*] Auditing TLS configuration ...")
        ti = tls_info(host, 443)
        if ti["cert_expired"]:
            add("tls_expired", f"(notAfter: {ti['notAfter'] or 'invalid chain'})")
        if ti["old_protocols"]:
            add("tls_old_version")

    log("[*] Probing common sensitive paths ...")
    for path in COMMON_PATHS:
        url = f"{target}/{path}"
        try:
            rr = requests.get(url, timeout=5, verify=False, headers=ADDON_UA)
            if rr.status_code == 200:
                if path == ".git/HEAD" and "ref:" in rr.text[:40]:
                    add("exposed_dotgit", f"({url})")
                elif path == ".env" and ("=" in rr.text and len(rr.text) > 20):
                    add("exposed_env", f"({url})")
                elif path == "phpinfo.php" and "phpinfo()" in rr.text:
                    add("phpinfo", f"({url})")
                elif path in ("admin/", "administrator/", "wp-admin/") and "<" in rr.text:
                    add("admin_panel", f"({url})")
                elif "Index of /" in rr.text:
                    add("dir_listing", f"({url})")
        except requests.RequestException:
            continue
    log(f"[*] Path probe complete. {len(findings)} finding(s) so far.")

    # ---- exposed assets (env/db/api paths) ----
    assets = collect_exposed_assets(target, log)
    recon.update(assets)
    if assets["db_paths"]:
        findings.append({"name": "Database / Backup File Exposed",
            "desc": "Downloadable database dumps or backup archives were found in the webroot.",
            "severity": "CRITICAL", "cvss_hint": 9.1,
            "remediation": CHECKS["db_exposed"]["remediation"],
            "evidence": ", ".join(assets["db_paths"]), "cves": [],
            "cve_search": CHECKS["db_exposed"]["cve_search"]})

    log("[*] Enriching findings with CVE data (NVD API) ...")
    for f in findings:
        if f["cve_search"]:
            try:
                rr = requests.get(NVD_API, params={"keywordSearch": f["cve_search"], "resultsPerPage": 3},
                                  timeout=10, headers=ADDON_UA)
                if rr.status_code == 200:
                    items = rr.json().get("vulnerabilities", [])
                    for it in items[:3]:
                        cve = it["cve"]
                        score, sev = None, f["severity"]
                        metrics = cve.get("metrics", {})
                        for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                            if mkey in metrics:
                                d = metrics[mkey][0]["cvssData"]
                                score, sev = d.get("baseScore"), d.get("baseSeverity", sev)
                                break
                        f["cves"].append({"id": cve["id"], "cvss": score, "severity": sev,
                                          "desc": (cve["descriptions"][0]["value"][:220])})
                    if f["cves"]:
                        log(f"[+] {f['name']}: matched {', '.join(c['id'] for c in f['cves'])}")
            except requests.RequestException:
                pass
    log("[✔] Standard scan complete.")
    summary = {"target": target, "recon": recon,
               "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER},
               "risk_score": round(max([f["cvss_hint"] for f in findings], default=0), 1)}
    return findings, summary

# ----------------------------------------------------------------------------
# DEEP SCAN
# ----------------------------------------------------------------------------
def deep_scan(target, log):
    findings = []
    parsed = urlparse(target); host = parsed.hostname
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        log(f"[!] DNS failed for {host}"); return findings, {"target": target, "recon": {}}
    domain = ".".join(host.split(".")[-2:])
    log(f"[*] Deep recon {target} → {ip}")

    subs, _ = find_subdomains(domain, log)

    ports = nmap_full(ip, log)
    recon = {"target": target, "ip": ip, "open_ports": [f"{p['port']}/{p['name']}" for p in ports],
             "scheme": parsed.scheme, "server": "", "technologies": [], "subdomains": subs}

    RISKY = {6379: ("Redis Unauthenticated", "HIGH", 9.1),
             27017: ("MongoDB Exposed", "HIGH", 8.8),
             3389: ("RDP Exposed", "MEDIUM", 5.9),
             445: ("SMB Exposed", "MEDIUM", 5.5),
             9200: ("Elasticsearch Exposed", "HIGH", 8.5)}
    for p in ports:
        if p["port"] in RISKY:
            n, sev, cv = RISKY[p["port"]]
            findings.append({"name": f"{n} (port {p['port']})", "desc": f"{p['name']} open on {ip}",
                "severity": sev, "cvss_hint": cv,
                "remediation": f"Restrict {p['name']} to trusted networks.",
                "evidence": f"{ip}:{p['port']}", "cves": [],
                "cve_search": f"{p['name']} unauthenticated exposure"})

    for p in ports:
        if p["product"] and p["version"]:
            findings.append({"name": f"Versioned Service {p['name']} {p['product']} {p['version']}",
                "desc": f"{p['product']} {p['version']} on {ip}:{p['port']}",
                "severity": "INFO", "cvss_hint": 0.0,
                "remediation": "Keep patched; verify against known CVEs.",
                "evidence": f"banner: {p['product']} {p['version']}", "cves": [],
                "cve_search": f"{p['product']} {p['version']}"})

    # exposed assets (env/db/api) — reuse collector for deep phase too
    assets = collect_exposed_assets(target, log)
    recon.update(assets)
    for ep in assets["env_paths"]:
        findings.append({"name": f"Exposed .env File", "desc": f".env readable at {ep}.",
            "severity": "CRITICAL", "cvss_hint": 9.8,
            "remediation": "Block dotfiles at webserver; rotate ALL exposed credentials.",
            "evidence": ep, "cves": [], "cve_search": None})
    if assets["db_paths"]:
        findings.append({"name": "Database / Backup File Exposed",
            "desc": "Downloadable DB dumps/backups found.", "severity": "CRITICAL",
            "cvss_hint": 9.1, "remediation": CHECKS["db_exposed"]["remediation"],
            "evidence": ", ".join(assets["db_paths"]), "cves": [], "cve_search": None})
    for ap in assets["api_paths"]:
        if re.search(r"(users|config|debug|tokens|actuator/env)", ap, re.I):
            findings.append({"name": f"Sensitive API Endpoint Unauthenticated",
                "desc": f"API route returns data without authentication: {ap}",
                "severity": "HIGH", "cvss_hint": 8.6,
                "remediation": "Enforce authn/authz on all API routes; disable debug endpoints.",
                "evidence": ap, "cves": [],
                "cve_search": "unauthenticated api endpoint information disclosure"})

    # crawler
    pages, params, redirects = crawl_links(target, log)
    recon["pages"], recon["params"], recon["redirects"] = pages, params, redirects

    log("[*] NVD CVE enrichment ...")
    for f in findings:
        if not f["cve_search"]: continue
        try:
            rr = requests.get(NVD_API, params={"keywordSearch": f["cve_search"], "resultsPerPage": 5},
                              timeout=12, headers=ADDON_UA)
            if rr.status_code == 200:
                for it in rr.json().get("vulnerabilities", [])[:5]:
                    cve = it["cve"]; score, sev = None, f["severity"]
                    for mk in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                        if mk in cve.get("metrics", {}):
                            d = cve["metrics"][mk][0]["cvssData"]
                            score, sev = d.get("baseScore"), d.get("baseSeverity", sev); break
                    f["cves"].append({"id": cve["id"], "cvss": score, "severity": sev,
                                      "desc": cve["descriptions"][0]["value"][:220]})
        except requests.RequestException:
            continue
    log("[✔] deep scan complete")
    summary = {"target": target, "recon": recon,
               "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER},
               "risk_score": round(max([f["cvss_hint"] for f in findings], default=0), 1)}
    return findings, summary

# --- Crawler -------------------------------------------------------------------
def crawl_links(target, log, max_pages=15):
    pages, params, redirects = {target}, set(), set()
    queue = [target]
    while queue and len(pages) < max_pages:
        url = queue.pop(0)
        try:
            r = requests.get(url, timeout=6, verify=False, headers=ADDON_UA, allow_redirects=False)
        except requests.RequestException:
            continue
        if r.status_code in (301, 302, 307, 308):
            loc = r.headers.get("Location", "")
            if loc: redirects.add(f"{url} → {loc}")
            if loc.startswith("http") and loc not in pages:
                queue.append(loc); pages.add(loc)
            continue
        for m in re.findall(r'href=["\']([^"\']+)|src=["\']([^"\']+)', r.text):
            link = m[0] or m[1]
            if link.startswith("http") and urlparse(link).netloc == urlparse(target).netloc:
                if link not in pages: pages.add(link); queue.append(link)
            for pm in re.findall(r"[?&]([A-Za-z0-9_]+)=", link):
                params.add(pm)
    log(f"[✔] crawl: {len(pages)} pages, {len(params)} params, {len(redirects)} redirects")
    return sorted(pages), sorted(params), sorted(redirects)

# --- External tool bridges ------------------------------------------------------
def run_external(cmd, log, timeout=180):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        text = (out.stdout or "") + (out.stderr or "")
        for line in text.splitlines()[-30:]:
            log(f"    {line}")
        return text
    except FileNotFoundError:
        log(f"[!] {cmd[0]} not installed — apt install {cmd[0]}")
    except Exception as e:
        log(f"[!] {cmd[0]} failed: {e}")
    return ""

def sqlmap_test(target, params, log):
    if not params:
        log("[!] no parameters discovered to test"); return
    test_url = f"{target}?" + "&".join(f"{p}=1" for p in params[:5])
    log(f"[*] sqlmap: {test_url}")
    run_external(["sqlmap", "-u", test_url, "--batch", "--level=1", "--risk=1",
                  "--threads=4", "--forms"], log, timeout=300)

def nessus_scan(target, log):
    url, key, access = (os.environ.get("NESSUS_URL", "https://127.0.0.1:8834"),
                        os.environ.get("NESSUS_SECRET", ""),
                        os.environ.get("NESSUS_KEY", ""))
    if not key or not access:
        log("[!] set NESSUS_URL / NESSUS_KEY / NESSUS_SECRET env vars to enable Nessus bridge")
        return
    try:
        s = requests.Session(); s.verify = False
        s.headers.update({"X-ApiKeys": f"accessKey={access}; secretKey={key}"})
        pol = s.get(f"{url}/policies", timeout=10).json()
        log(f"[+] Nessus policies: {[p['name'] for p in pol.get('policies', [])][:5]}")
        scan = s.post(f"{url}/scans", json={"uuid": pol["policies"][0]["uuid"],
            "settings": {"name": f"{APP_NAME}-{datetime.now():%H%M}", "text_targets": target}}, timeout=15)
        log(f"[+] Nessus scan launched: {scan.status_code} {scan.text[:120]}")
    except Exception as e:
        log(f"[!] Nessus bridge failed: {e}")

# ----------------------------------------------------------------------------
# REPORT BUILDERS (PDF footer: developer + copyright on every page)
# ----------------------------------------------------------------------------
def sev_bar(counts):
    return "".join(f" {s}:{counts[s]}" for s in SEV_ORDER)

class StrixPDF(FPDF):
    def header(self):
        if self.page_no() > 1:
            self.set_font("Helvetica", "I", 8)
            self.set_text_color(120, 120, 120)
            self.cell(0, 6, f"{APP_NAME} Penetration Test Report", align="L", new_x="LMARGIN", new_y="NEXT")
            self.ln(2)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120, 120, 120)
        self.cell(0, 10, f"Developed by {DEV_NAME}  |  {COPYRIGHT}  |  Page {self.page_no()} of {{nb}}", align="C")

def report_markdown(summary, findings):
    r = summary["recon"]
    assets = ""
    if r.get("env_paths") or r.get("db_paths") or r.get("api_paths"):
        assets += "\n### Discovered Asset Paths\n"
        if r.get("env_paths"):  assets += "**.env files:**\n" + "\n".join(f"- {x}" for x in r["env_paths"]) + "\n"
        if r.get("db_paths"):   assets += "**DB/backup files:**\n" + "\n".join(f"- {x}" for x in r["db_paths"]) + "\n"
        if r.get("api_paths"):  assets += "**API endpoints:**\n" + "\n".join(f"- {x}" for x in r["api_paths"]) + "\n"
    lines = [f"# {APP_NAME} Penetration Test Report", "",
             f"**Target:** {summary['target']}  ",
             f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
             f"**IP:** {r['ip']}  **Open ports:** {', '.join(r['open_ports']) or 'none'}  ",
             f"**Server:** {r['server'] or 'hidden'}  **Tech:** {', '.join(r['technologies']) or 'n/a'}",
             "",
             f"**Risk score:** {summary['risk_score']}/10 — Severity summary:{sev_bar(summary['counts'])}",
             assets, "## Findings", ""]
    for i, f in enumerate(sorted(findings, key=lambda x: SEV_ORDER.index(x["severity"])), 1):
        lines += [f"### {i}. [{f['severity']}] {f['name']}",
                  f"- **CVSS (est.):** {f['cvss_hint']}",
                  f"- **Evidence:** {f['evidence'] or 'n/a'}",
                  f"- **Description:** {f['desc']}",
                  f"- **Remediation:** {f['remediation']}"]
        if f["cves"]:
            lines.append("- **CVE disclosures:**")
            for c in f["cves"]:
                lines.append(f"  - **{c['id']}** — CVSS {c['cvss']} ({c['severity']}): {c['desc']}")
        lines.append("")
    lines += ["---", f"*Developed by **{DEV_NAME}** | {COPYRIGHT}*"]
    return "\n".join(lines)

def report_html(summary, findings):
    import html as H
    r = summary["recon"]
    asset_html = ""
    if r.get("env_paths") or r.get("db_paths") or r.get("api_paths"):
        rows = ""
        for label, key in ((".env files", "env_paths"), ("DB/backup files", "db_paths"), ("API endpoints", "api_paths")):
            for x in r.get(key, []):
                rows += f"<tr><td>{label}</td><td>{H.escape(x)}</td></tr>"
        asset_html = f"""<div class="card"><b>📁 Discovered Asset Paths</b>
        <table style="margin-top:8px"><tr><th>Type</th><th>Path</th></tr>{rows}</table></div>"""
    md_rows = ""
    for f in sorted(findings, key=lambda x: SEV_ORDER.index(x["severity"])):
        cves = "<br>".join(f"<b>{c['id']}</b> (CVSS {c['cvss']} {c['severity']}): {H.escape(c['desc'])}"
                           for c in f["cves"]) or "—"
        md_rows += f"""<tr><td><span style="color:{SEV_COLORS[f['severity']]}"><b>{f['severity']}</b></span></td>
        <td>{H.escape(f['name'])}</td><td>{f['cvss_hint']}</td>
        <td>{H.escape(f['evidence'] or '—')}</td><td>{H.escape(f['remediation'])}</td>
        <td>{cves}</td></tr>"""
    return f"""<html><head><title>{APP_NAME} Report</title><style>
    body{{background:#0d1117;color:#e6edf3;font-family:Segoe UI,Arial;padding:30px}}
    table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #30363d;padding:8px}}
    h1{{color:#58a6ff}} .card{{background:#161b22;padding:15px;border-radius:8px;margin:10px 0}}
    footer{{text-align:center;color:#8b949e;padding:20px;font-size:12px;border-top:1px solid #30363d;margin-top:30px}}
    </style></head><body>
    <h1>🦉 {APP_NAME} Penetration Test Report</h1>
    <div class="card"><b>Target:</b> {H.escape(summary['target'])} | <b>Date:</b> {datetime.now():%Y-%m-%d %H:%M}
    | <b>IP:</b> {H.escape(str(r['ip']))} | <b>Ports:</b> {', '.join(r['open_ports']) or 'none'}<br>
    <b>Server:</b> {H.escape(r['server'] or 'hidden')} | <b>Tech:</b> {', '.join(r['technologies']) or 'n/a'}<br>
    <b>Risk score:</b> {summary['risk_score']}/10 <b>Summary:</b>{sev_bar(summary['counts'])}</div>
    {asset_html}
    <table><tr><th>Severity</th><th>Finding</th><th>CVSS(est)</th><th>Evidence</th><th>Remediation</th><th>CVE Disclosures</th></tr>
    {md_rows}</table>
    <footer>Developed by <b>{DEV_NAME}</b> &nbsp;|&nbsp; {COPYRIGHT}</footer>
    </body></html>"""

def report_pdf(summary, findings, path):
    if not HAS_PDF:
        raise RuntimeError("fpdf2 not installed (pip install fpdf2)")
    pdf = StrixPDF()
    pdf.alias_nb_pages()                     # enables "{nb}" total-page count
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18); pdf.set_text_color(0, 0, 0)
    pdf.cell(0, 12, f"{APP_NAME} Penetration Test Report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    r = summary["recon"]
    pdf.cell(0, 8, f"Target: {summary['target']}   Date: {datetime.now():%Y-%m-%d %H:%M}", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, f"IP: {r['ip']}   Open ports: {', '.join(r['open_ports']) or 'none'}", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, f"Server: {r['server'] or 'hidden'}   Tech: {', '.join(r['technologies']) or 'n/a'}", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, f"Risk score: {summary['risk_score']}/10   Summary:{sev_bar(summary['counts'])}", new_x="LMARGIN", new_y="NEXT")

    # asset paths section
    if r.get("env_paths") or r.get("db_paths") or r.get("api_paths"):
        pdf.ln(3); pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "Discovered Asset Paths", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        for label, key in ((".env file:", "env_paths"), ("DB/backup:", "db_paths"), ("API:", "api_paths")):
            for x in r.get(key, []):
                pdf.multi_cell(0, 5, f"  {label} {x}")

    pdf.ln(4)
    for i, f in enumerate(sorted(findings, key=lambda x: SEV_ORDER.index(x["severity"])), 1):
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(*{"CRITICAL": (200, 20, 40), "HIGH": (220, 70, 70),
                             "MEDIUM": (220, 150, 20), "LOW": (110, 160, 60),
                             "INFO": (60, 130, 200)}[f["severity"]])
        pdf.cell(0, 8, f"{i}. [{f['severity']}] {f['name']}  (CVSS est. {f['cvss_hint']})", new_x="LMARGIN", new_y="NEXT")
        pdf.set_text_color(0, 0, 0); pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, f"Evidence: {f['evidence'] or 'n/a'}\n{f['desc']}\nFix: {f['remediation']}")
        for c in f["cves"]:
            pdf.set_font("Helvetica", "B", 9)
            pdf.multi_cell(0, 5, f"  CVE: {c['id']} — CVSS {c['cvss']} ({c['severity']})")
            pdf.set_font("Helvetica", "", 8)
            pdf.multi_cell(0, 4, f"      {c['desc']}")
        pdf.ln(2)
    pdf.output(path)

# ----------------------------------------------------------------------------
# GUI — Animated splash
# ----------------------------------------------------------------------------
class AnimatedIntro(tk.Toplevel):
    def __init__(self, master):
        super().__init__(master, bg=BG)
        self.overrideredirect(True)
        w, h = 620, 420
        self.geometry(f"{w}x{h}+{(self.winfo_screenwidth()-w)//2}+{(self.winfo_screenheight()-h)//2}")
        self.cv = tk.Canvas(self, bg=BG, highlightthickness=0, width=w, height=h)
        self.cv.pack(fill="both", expand=True)
        self.cx, self.cy, self.angle = w//2, h//2 - 20, 0
        self.after(30, self._tick)
        self.after(2600, self.destroy)

    def _tick(self):
        import math
        c = self.cv; c.delete("all")
        cx, cy = self.cx, self.cy
        for rad in (40, 80, 120, 150):
            c.create_oval(cx-rad, cy-rad, cx+rad, cy+rad, outline=ACCENT, width=1)
        a = math.radians(self.angle)
        x2, y2 = cx + 150*math.cos(a), cy + 150*math.sin(a)
        c.create_line(cx, cy, x2, y2, fill=ACCENT2, width=2)
        for ang in range(0, 360, 45):
            rad = math.radians(ang + self.angle)
            px, py = cx + 8*math.cos(rad), cy + 8*math.sin(rad)
            if ang % 90 == 0:
                c.create_oval(px-3, py-3, px+3, py+3, fill=ACCENT2, outline="")
        c.create_text(cx, cy-170, text=APP_NAME, fill=FG, font=("Segoe UI", 26, "bold"))
        c.create_text(cx, cy+175, text=f"AI Pentest Agent v{APP_VER} — initializing modules...",
                      fill=MUTED, font=FONT)
        self.angle = (self.angle + 6) % 360

# ----------------------------------------------------------------------------
# GUI — Main App
# ----------------------------------------------------------------------------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        db_init()
        os.makedirs(REPORT_DIR, exist_ok=True)
        self.theme_name = "GitHub Dark"
        self.current_findings, self.current_summary, self.last_counts = [], None, {s: 0 for s in SEV_ORDER}
        self._crawl_params = []
        self._build_ui()

    # ================= full (re)build — used on theme switch =================
    def _build_ui(self):
        for w in self.winfo_children():
            w.destroy()
        self.title(f"{APP_NAME} — AI Pentest Agent v{APP_VER}  |  by {DEV_NAME}")
        self.geometry("1280x800"); self.configure(bg=BG)
        self._style()
        nb = ttk.Notebook(self); nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.tab_dash, self.tab_scan = tk.Frame(nb, bg=BG), tk.Frame(nb, bg=BG)
        self.tab_hist, self.tab_fb   = tk.Frame(nb, bg=BG), tk.Frame(nb, bg=BG)
        nb.add(self.tab_dash, text="  📊 DASHBOARD  ")
        nb.add(self.tab_scan, text="  🎯 NEW SCAN  ")
        nb.add(self.tab_hist, text="  🗂 HISTORY  ")
        nb.add(self.tab_fb,   text="  💬 FEEDBACK  ")
        self._build_dash(); self._build_scan(); self._build_hist(); self._build_feedback()
        self.status = tk.Label(self, text="Ready. Scan only targets you are authorized to test.",
                               bg=BG2, fg=MUTED, anchor="w", font=FONT)
        self.status.pack(fill="x", side="bottom")

    def apply_theme(self, name):
        if name == self.theme_name: return
        self.theme_name = name
        _apply_theme_globals(name)
        self._build_ui()
        if self.current_summary:
            self._render_results(self.current_findings, self.current_summary, save=False)

    def _style(self):
        st = ttk.Style(); st.theme_use("clam")
        st.configure("TNotebook", background=BG, borderwidth=0)
        st.configure("TNotebook.Tab", background=BG2, foreground=MUTED, padding=[16, 8], font=FONT_B)
        st.map("TNotebook.Tab", background=[("selected", CARD)], foreground=[("selected", ACCENT)])
        st.configure("Treeview", background=CARD, foreground=FG, fieldbackground=CARD,
                     rowheight=26, font=FONT)
        st.configure("Treeview.Heading", background=BG2, foreground=ACCENT, font=FONT_B)
        st.configure("TButton", background=ACCENT, foreground="#0d1117", font=FONT_B, padding=8)
        st.configure("TCombobox", fieldbackground=BG2, background=BG2, foreground=FG)
        self.option_add("*TCombobox*Listbox.background", CARD)
        self.option_add("*TCombobox*Listbox.foreground", FG)
        self.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
        st.map("TButton", background=[("active", ACCENT2)])

    def card(self, parent, **kw):
        return tk.Frame(parent, bg=CARD, highlightbackground="#30363d", highlightthickness=1, **kw)

    # ============================ DASHBOARD ==================================
    def _build_dash(self):
        t = self.tab_dash
        head = tk.Frame(t, bg=BG); head.pack(fill="x", pady=(10, 4))
        tk.Label(head, text=f"🦉 {APP_NAME} Dashboard", bg=BG, fg=FG, font=FONT_H).pack(side="left", padx=14)
        tk.Label(head, text="● LIVE", bg=BG, fg=ACCENT2, font=FONT_B).pack(side="right", padx=14)
        # theme switcher
        tk.Label(head, text="Theme:", bg=BG, fg=FG, font=FONT).pack(side="right", padx=(14, 2))
        theme_cb = ttk.Combobox(head, values=list(THEMES), state="readonly", width=16, font=FONT)
        theme_cb.set(self.theme_name); theme_cb.pack(side="right")
        theme_cb.bind("<<ComboboxSelected>>", lambda e: self.apply_theme(theme_cb.get()))

        stats = tk.Frame(t, bg=BG); stats.pack(fill="x", padx=10, pady=6)
        self.stat_cards = {}
        for key, label in [("scans", "SCANS RUN"), ("crit", "CRITICAL"), ("high", "HIGH"),
                           ("med", "MEDIUM"), ("low", "LOW"), ("avg", "AVG RATING")]:
            c = self.card(stats); c.pack(side="left", expand=True, fill="x", padx=5, ipady=8)
            v = tk.Label(c, text="0", bg=CARD, fg=ACCENT, font=("Segoe UI", 24, "bold"))
            v.pack(); tk.Label(c, text=label, bg=CARD, fg=MUTED, font=FONT).pack()
            self.stat_cards[key] = v
        self._refresh_stats()

        body = tk.Frame(t, bg=BG); body.pack(fill="both", expand=True, padx=10, pady=6)
        # ---- charts card (donut + bars + trend) ----
        left = self.card(body); left.pack(side="left", fill="both", expand=True, padx=(0, 5))
        tk.Label(left, text="Severity Distribution • Count • Risk Trend", bg=CARD, fg=FG, font=FONT_B).pack(pady=6)
        self.chart_host = tk.Frame(left, bg=CARD); self.chart_host.pack(fill="both", expand=True)
        if HAS_MPL:
            self.fig = Figure(figsize=(8, 3.6), dpi=100, facecolor=CARD)
            gs = self.fig.add_gridspec(1, 3, wspace=0.4)
            self.ax1 = self.fig.add_subplot(gs[0])   # donut
            self.ax2 = self.fig.add_subplot(gs[1])   # bars
            self.ax3 = self.fig.add_subplot(gs[2])   # trend
            for ax in (self.ax1, self.ax2, self.ax3):
                ax.set_facecolor(CARD)
                ax.tick_params(colors=MUTED, labelsize=7)
                for sp in ax.spines.values(): sp.set_color("#30363d")
            self.canvas = FigureCanvasTkAgg(self.fig, master=self.chart_host)
            self.canvas.get_tk_widget().pack(fill="both", expand=True)
            self._draw_charts(self.last_counts)
        # ---- findings list ----
        right = self.card(body); right.pack(side="left", fill="both", expand=True, padx=(5, 0))
        tk.Label(right, text="Last Scan — Findings", bg=CARD, fg=FG, font=FONT_B).pack(pady=6)
        self.dash_tree = ttk.Treeview(right, columns=("sev", "name", "cvss"), show="headings", height=12)
        for col, w, title in (("sev", 90, "SEVERITY"), ("name", 340, "FINDING"), ("cvss", 70, "CVSS")):
            self.dash_tree.column(col, width=w, anchor="w"); self.dash_tree.heading(col, text=title)
        self.dash_tree.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        for s in SEV_COLORS:
            self.dash_tree.tag_configure(s, foreground=SEV_COLORS[s])

    def _refresh_stats(self):
        self.stat_cards["scans"].configure(text=str(len(db_list())))
        n, avg = fb_stats()
        self.stat_cards["avg"].configure(text=f"{avg}★" if n else "—", fg=ACCENT2)

    def _draw_charts(self, counts):
        if not HAS_MPL: return
        self.ax1.clear(); self.ax2.clear(); self.ax3.clear()
        for ax in (self.ax1, self.ax2, self.ax3):
            ax.set_facecolor(CARD)
            ax.tick_params(colors=MUTED, labelsize=7)
            for sp in ax.spines.values(): sp.set_color("#30363d")
        # donut with risk score center
        labels = [s for s in SEV_ORDER if counts.get(s, 0) > 0]
        sizes  = [counts[s] for s in labels]
        if sizes:
            self.ax1.pie(sizes, labels=labels, colors=[SEV_COLORS[s] for s in labels],
                         autopct="%1.0f%%", textprops={"color": FG, "fontsize": 7},
                         wedgeprops={"width": 0.42})
        else:
            self.ax1.text(.5, .5, "No findings", color=MUTED, ha="center", va="center", fontsize=8)
        self.ax1.axis("off")
        risk = getattr(self.current_summary, "risk_score", None) if self.current_summary else None
        center = f"{self.current_summary['risk_score']}★" if self.current_summary else "—"
        self.ax1.text(0, 0, center, color=FG, ha="center", va="center",
                      fontsize=14, fontweight="bold")
        # bars
        vals = [counts.get(s, 0) for s in SEV_ORDER]
        self.ax2.bar(SEV_ORDER, vals, color=[SEV_COLORS[s] for s in SEV_ORDER])
        self.ax2.set_title("Count by Severity", color=FG, fontsize=9)
        self.ax2.tick_params(colors=MUTED, labelsize=6)
        # risk trend (last 10 scans from history)
        rows = db_list()[:10][::-1]
        if rows:
            scores = [json.loads(r[3]).get("risk_score", 0) for r in rows]
            xs = list(range(len(scores)))
            self.ax3.plot(xs, scores, color=ACCENT2, marker="o", markersize=4)
            self.ax3.fill_between(xs, scores, alpha=0.2, color=ACCENT2)
            self.ax3.set_xticks(xs)
            self.ax3.set_xticklabels([r[1][5:10] for r in rows], fontsize=6, color=MUTED)
            self.ax3.set_ylim(0, 10)
            self.ax3.set_title("Risk Score Trend", color=FG, fontsize=9)
        else:
            self.ax3.text(.5, .5, "No history", color=MUTED, ha="center", va="center", fontsize=8)
            self.ax3.axis("off")
        self.fig.tight_layout()
        self.canvas.draw()

    # ============================ NEW SCAN ===================================
    def _build_scan(self):
        t = self.tab_scan
        top = self.card(t); top.pack(fill="x", padx=10, pady=10)
        tk.Label(top, text="Target (URL or host):", bg=CARD, fg=FG, font=FONT_B).pack(side="left", padx=(10, 6), pady=10)
        self.target_var = tk.StringVar()
        ent = tk.Entry(top, textvariable=self.target_var, width=38, bg=BG2, fg=FG,
                       insertbackground=ACCENT, relief="flat", font=FONT_M)
        ent.pack(side="left", ipady=5); ent.bind("<Return>", lambda e: self.start_scan())
        tk.Button(top, text="▶  RUN SCAN", command=self.start_scan).pack(side="left", padx=10)
        tk.Button(top, text="⏹  STOP", command=self.stop_scan,
                  bg="#d29922", fg="#0d1117", relief="flat", font=FONT_B, padx=10).pack(side="left")
        tk.Button(top, text="🌐 DEEP + STANDARD SCAN", command=self.start_deep,
                  bg="#238636", fg="#fff", relief="flat", font=FONT_B, padx=10).pack(side="left", padx=6)
        tk.Button(top, text="🐞 SQLMAP", command=self.run_sqlmap, bg=BG2, fg="#ff7b72",
                  relief="flat", font=FONT_B, padx=8).pack(side="left", padx=2)
        tk.Button(top, text="🧪 NESSUS", command=self.run_nessus, bg=BG2, fg=ACCENT2,
                  relief="flat", font=FONT_B, padx=8).pack(side="left", padx=2)

        body = tk.Frame(t, bg=BG); body.pack(fill="both", expand=True, padx=10)
        rec = self.card(body); rec.pack(side="left", fill="both", expand=True, padx=(0, 5))
        tk.Label(rec, text="🔎 RECON + ASSET PATHS", bg=CARD, fg=ACCENT, font=FONT_B).pack(pady=(8, 2))
        self.recon_txt = tk.Text(rec, bg=BG2, fg=FG, font=FONT_M, relief="flat", wrap="word", state="disabled")
        self.recon_txt.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        fin = self.card(body); fin.pack(side="left", fill="both", expand=True, padx=5)
        tk.Label(fin, text="🚨 FINDINGS (CVE / CVSS)", bg=CARD, fg=ACCENT, font=FONT_B).pack(pady=(8, 2))
        cols = ("sev", "name", "cvss", "cves")
        self.scan_tree = ttk.Treeview(fin, columns=cols, show="headings")
        for col, w, title in (("sev", 90, "SEV"), ("name", 300, "FINDING"),
                              ("cvss", 60, "CVSS"), ("cves", 180, "CVEs")):
            self.scan_tree.column(col, width=w, anchor="w"); self.scan_tree.heading(col, text=title)
        for s, col in SEV_COLORS.items():
            self.scan_tree.tag_configure(s, foreground=col)
        self.scan_tree.pack(fill="both", expand=True, padx=8)
        self.scan_tree.bind("<<TreeviewSelect>>", self._show_finding_detail)
        self.detail = tk.Text(fin, bg=BG2, fg=FG, font=FONT_M, height=9, relief="flat", wrap="word")
        self.detail.pack(fill="x", padx=8, pady=6)

        con = self.card(t); con.pack(fill="both", padx=10, pady=(6, 10))
        tk.Label(con, text="⌨ LIVE CONSOLE", bg=CARD, fg=MUTED, font=FONT_B).pack(anchor="w", padx=8, pady=(6, 0))
        self.console = tk.Text(con, bg=CONSOLE_BG, fg=ACCENT2, font=FONT_M, height=8,
                               relief="flat", wrap="word", state="disabled")
        self.console.pack(fill="both", expand=True, padx=8, pady=(2, 8))

        exp = tk.Frame(t, bg=BG); exp.pack(fill="x", padx=10, pady=(0, 10))
        for label, fn in [("⬇ Export PDF (footer + copyright)", lambda: self.export("pdf")),
                          ("⬇ Export HTML", lambda: self.export("html")),
                          ("⬇ Export Markdown", lambda: self.export("md"))]:
            tk.Button(exp, text=label, command=fn, bg=BG2, fg=ACCENT,
                      relief="flat", font=FONT_B, padx=12).pack(side="left", padx=4)

    def log(self, msg):
        def _do():
            self.console.configure(state="normal")
            self.console.insert("end", f"[{datetime.now():%H:%M:%S}] {msg}\n")
            self.console.see("end"); self.console.configure(state="disabled")
        self.after(0, _do)

    def _reset_console(self):
        self.console.configure(state="normal"); self.console.delete("1.0", "end")
        self.console.configure(state="disabled")

    def start_scan(self):
        target = normalize_target(self.target_var.get())
        if not target:
            messagebox.showwarning(APP_NAME, "Enter a target first."); return
        self._reset_console()
        self.scan_tree.delete(*self.scan_tree.get_children())
        self.status.configure(text=f"Scanning {target} ...", fg="#d29922")
        self.stop_flag = threading.Event()
        threading.Thread(target=self._worker, args=(target,), daemon=True).start()

    def start_deep(self):
        target = normalize_target(self.target_var.get())
        if not target:
            messagebox.showwarning(APP_NAME, "Enter a target first."); return
        self._reset_console()
        self.scan_tree.delete(*self.scan_tree.get_children())
        self.status.configure(text=f"Deep+Standard scanning {target} ...", fg="#d29922")
        self.stop_flag = threading.Event()
        threading.Thread(target=self._deep_worker, args=(target,), daemon=True).start()

    def stop_scan(self):
        if hasattr(self, "stop_flag"):
            self.stop_flag.set()
        self.log("[!] Stop requested — finishing current step.")
        self.status.configure(text="Stopped by user.", fg="#d29922")

    def _worker(self, target):
        try:
            findings, summary = recon_and_scan(target, self.log)
            if self.stop_flag.is_set():
                self.status.configure(text="Scan aborted.", fg="#d29922"); return
            self.after(0, self._render_results, findings, summary, True)
        except Exception as e:
            self.log(f"[!] Scan error: {e}")
            self.status.configure(text=f"Error: {e}", fg=SEV_COLORS["HIGH"])

    def _deep_worker(self, target):
        """PHASE 1: deep scan → PHASE 2: standard scan → merged results."""
        try:
            self.log("=" * 60)
            self.log("[*] PHASE 1/2 — DEEP SCAN (nmap/subdomains/env/api/bypass)")
            self.log("=" * 60)
            d_findings, d_summary = deep_scan(target, self.log)
            if self.stop_flag.is_set():
                self.status.configure(text="Scan aborted.", fg="#d29922"); return
            self.log("=" * 60)
            self.log("[*] PHASE 2/2 — STANDARD SCAN (headers/TLS/paths/assets)")
            self.log("=" * 60)
            s_findings, s_summary = recon_and_scan(target, self.log)
            if self.stop_flag.is_set():
                self.status.configure(text="Scan aborted.", fg="#d29922"); return

            seen = {f["name"] for f in d_findings}
            merged = d_findings + [f for f in s_findings if f["name"] not in seen]
            recon = {**s_summary["recon"], **d_summary["recon"]}
            summary = {"target": target, "recon": recon,
                       "counts": {s: sum(1 for f in merged if f["severity"] == s) for s in SEV_ORDER},
                       "risk_score": round(max([f["cvss_hint"] for f in merged], default=0), 1)}
            self.after(0, self._render_results, merged, summary, True)
        except Exception as e:
            self.log(f"[!] Deep scan error: {e}")

    def run_sqlmap(self):
        target = normalize_target(self.target_var.get())
        if not target: return
        threading.Thread(target=lambda: sqlmap_test(target, self._crawl_params, self.log),
                         daemon=True).start()

    def run_nessus(self):
        target = normalize_target(self.target_var.get())
        if not target: return
        threading.Thread(target=lambda: nessus_scan(target, self.log), daemon=True).start()

    def _render_results(self, findings, summary, save=True):
        self.current_findings, self.current_summary = findings, summary
        self.last_counts = summary["counts"]
        self.scan_tree.delete(*self.scan_tree.get_children())
        for f in sorted(findings, key=lambda x: SEV_ORDER.index(x["severity"])):
            cves = ", ".join(c["id"] for c in f["cves"]) or "—"
            self.scan_tree.insert("", "end", values=(f["severity"], f["name"],
                                                     f["cvss_hint"] or "—", cves), tags=(f["severity"],))
        r = summary["recon"]
        self.recon_txt.configure(state="normal"); self.recon_txt.delete("1.0", "end")
        self.recon_txt.insert("end", json.dumps({
            "target": r["target"], "resolved_ip": r["ip"], "open_ports": r["open_ports"],
            "server_banner": r.get("server", ""), "technologies": r.get("technologies", [])}, indent=2))
        extra = {k: r[k] for k in ("subdomains", "env_paths", "db_paths", "api_paths",
                                   "params", "redirects", "pages") if r.get(k)}
        if extra:
            self.recon_txt.insert("end", "\n\n── DISCOVERED ASSET PATHS ──\n" + json.dumps(extra, indent=2))
        self.recon_txt.configure(state="disabled")
        self._crawl_params = r.get("params", [])

        counts = summary["counts"]
        self.stat_cards["crit"].configure(text=str(counts["CRITICAL"]), fg=SEV_COLORS["CRITICAL"])
        self.stat_cards["high"].configure(text=str(counts["HIGH"]), fg=SEV_COLORS["HIGH"])
        self.stat_cards["med"].configure(text=str(counts["MEDIUM"]), fg=SEV_COLORS["MEDIUM"])
        self.stat_cards["low"].configure(text=str(counts["LOW"]), fg=SEV_COLORS["LOW"])
        self._refresh_stats()
        self._draw_charts(counts)
        self.dash_tree.delete(*self.dash_tree.get_children())
        for f in sorted(findings, key=lambda x: SEV_ORDER.index(x["severity"])):
            self.dash_tree.insert("", "end", values=(f["severity"], f["name"], f["cvss_hint"]),
                                  tags=(f["severity"],))
        if save:
            db_save(summary["target"], findings, summary)
        self.status.configure(text=f"Scan complete — {len(findings)} findings. Saved to history.", fg=ACCENT2)

    def _show_finding_detail(self, _evt=None):
        sel = self.scan_tree.selection()
        if not sel: return
        name = self.scan_tree.item(sel[0], "values")[1]
        f = next((x for x in self.current_findings if x["name"] == name), None)
        if not f: return
        self.detail.configure(state="normal"); self.detail.delete("1.0", "end")
        self.detail.insert("end", f"SEVERITY : {f['severity']}   CVSS(est): {f['cvss_hint']}\n"
                                  f"DESC     : {f['desc']}\nEVIDENCE : {f['evidence'] or 'n/a'}\n"
                                  f"FIX      : {f['remediation']}\n")
        for c in f["cves"]:
            self.detail.insert("end", f"CVE       : {c['id']}  CVSS {c['cvss']} ({c['severity']})\n           {c['desc']}\n")
        self.detail.configure(state="disabled")

    # ============================ EXPORT =====================================
    def export(self, fmt):
        if not self.current_summary:
            messagebox.showwarning(APP_NAME, "Run a scan first."); return
        base = f"{REPORT_DIR}/{APP_NAME.lower()}_{urlparse(self.current_summary['target']).hostname or 'target'}_{datetime.now():%Y%m%d_%H%M%S}"
        try:
            if fmt == "pdf":
                path = base + ".pdf"; report_pdf(self.current_summary, self.current_findings, path)
            elif fmt == "html":
                path = base + ".html"; open(path, "w", encoding="utf-8").write(report_html(self.current_summary, self.current_findings))
            else:
                path = base + ".md"; open(path, "w", encoding="utf-8").write(report_markdown(self.current_summary, self.current_findings))
            messagebox.showinfo(APP_NAME, f"Report saved:\n{os.path.abspath(path)}")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Export failed: {e}")

    # ============================ HISTORY ====================================
    def _build_hist(self):
        t = self.tab_hist
        bar = tk.Frame(t, bg=BG); bar.pack(fill="x", padx=10, pady=10)
        tk.Button(bar, text="⟳  REFRESH", command=self._refresh_hist).pack(side="left", padx=4)
        tk.Button(bar, text="📄  VIEW REPORT", command=self._view_hist, bg=BG2, fg=ACCENT,
                  relief="flat", font=FONT_B).pack(side="left", padx=4)
        tk.Button(bar, text="🗑  DELETE", command=self._del_hist, bg="#b62324", fg="#fff",
                  relief="flat", font=FONT_B).pack(side="left", padx=4)
        cols = ("id", "ts", "target", "crit", "high", "risk")
        self.hist_tree = ttk.Treeview(t, columns=cols, show="headings")
        for col, w, title in (("id", 50, "#"), ("ts", 170, "DATE"), ("target", 380, "TARGET"),
                              ("crit", 80, "CRITICAL"), ("high", 80, "HIGH"), ("risk", 90, "RISK")):
            self.hist_tree.column(col, width=w, anchor="w"); self.hist_tree.heading(col, text=title)
        self.hist_tree.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self._refresh_hist()

    def _refresh_hist(self):
        self.hist_tree.delete(*self.hist_tree.get_children())
        for sid, ts, target, sjson in db_list():
            s = json.loads(sjson); c = s.get("counts", {})
            self.hist_tree.insert("", "end", values=(sid, ts, target, c.get("CRITICAL", 0),
                                                     c.get("HIGH", 0), f"{s.get('risk_score', 0)}/10"))

    def _sel_hist(self):
        sel = self.hist_tree.selection()
        return int(self.hist_tree.item(sel[0], "values")[0]) if sel else None

    def _view_hist(self):
        sid = self._sel_hist()
        if not sid: messagebox.showinfo(APP_NAME, "Select a scan first."); return
        ts, target, fjson, sjson = db_get(sid)
        summary, findings = json.loads(sjson), json.loads(fjson)
        win = tk.Toplevel(self, bg=BG); win.title(f"Report — {target} ({ts})"); win.geometry("900x640")
        txt = tk.Text(win, bg=BG2, fg=FG, font=FONT_M, wrap="word")
        txt.pack(fill="both", expand=True, padx=8, pady=8)
        txt.insert("end", report_markdown(summary, findings)); txt.configure(state="disabled")

    def _del_hist(self):
        sid = self._sel_hist()
        if not sid: return
        if messagebox.askyesno(APP_NAME, f"Delete scan #{sid}?"):
            db_delete(sid); self._refresh_hist()

    # ============================ FEEDBACK (NEW) ==============================
    def _build_feedback(self):
        t = self.tab_fb
        head = tk.Frame(t, bg=BG); head.pack(fill="x", pady=(12, 4))
        tk.Label(head, text="💬 Demo Feedback", bg=BG, fg=FG, font=FONT_H).pack(side="left", padx=14)
        n, avg = fb_stats()
        tk.Label(head, text=f"{n} responses  •  avg {avg}★", bg=BG, fg=ACCENT2, font=FONT_B).pack(side="right", padx=14)

        form = self.card(t); form.pack(fill="x", padx=10, pady=6)
        row1 = tk.Frame(form, bg=CARD); row1.pack(fill="x", pady=8, padx=12)
        tk.Label(row1, text="Name:", bg=CARD, fg=FG, font=FONT_B).pack(side="left")
        self.fb_name = tk.Entry(row1, width=24, bg=BG2, fg=FG, insertbackground=ACCENT,
                                relief="flat", font=FONT_M)
        self.fb_name.pack(side="left", padx=(6, 20), ipady=4)
        tk.Label(row1, text="Role:", bg=CARD, fg=FG, font=FONT_B).pack(side="left")
        self.fb_role = ttk.Combobox(row1, values=["Instructor", "Student", "Security Pro",
                                                  "Developer", "Manager", "Audience", "Other"],
                                    state="readonly", width=14, font=FONT)
        self.fb_role.current(5); self.fb_role.pack(side="left", padx=6)

        row2 = tk.Frame(form, bg=CARD); row2.pack(fill="x", pady=4, padx=12)
        tk.Label(row2, text="Rating:", bg=CARD, fg=FG, font=FONT_B).pack(side="left")
        self.fb_rating = tk.IntVar(value=5)
        self.fb_stars = []
        for i in range(1, 6):
            b = tk.Button(row2, text="★", font=("Segoe UI", 18), bd=0,
                          bg=CARD, fg=ACCENT2, command=lambda v=i: self._set_stars(v))
            b.pack(side="left", padx=2); self.fb_stars.append(b)
        self._set_stars(5)
        tk.Label(row2, text="   Best feature:", bg=CARD, fg=FG, font=FONT_B).pack(side="left", padx=(20, 0))
        self.fb_best = ttk.Combobox(row1 if False else row2,
                                    values=["Splash/Themes", "Dashboard Charts", "Deep Scan Speed",
                                            "Asset Path Discovery", "PDF Report", "CVE Enrichment",
                                            "WAF Bypass", "Live Console"],
                                    state="readonly", width=22, font=FONT)
        self.fb_best.pack(side="left", padx=6)

        row3 = tk.Frame(form, bg=CARD); row3.pack(fill="x", pady=(4, 10), padx=12)
        tk.Label(row3, text="Comments:", bg=CARD, fg=FG, font=FONT_B).pack(anchor="w")
        self.fb_comments = tk.Text(row3, height=4, bg=BG2, fg=FG, insertbackground=ACCENT,
                                   relief="flat", font=FONT_M, wrap="word")
        self.fb_comments.pack(fill="x", pady=4)

        btns = tk.Frame(form, bg=CARD); btns.pack(pady=(0, 12))
        tk.Button(btns, text="✓  SUBMIT FEEDBACK", command=self._fb_submit).pack(side="left", padx=6)
        tk.Button(btns, text="⬇ Export CSV", command=self._fb_csv, bg=BG2, fg=ACCENT,
                  relief="flat", font=FONT_B).pack(side="left", padx=6)
        btns = tk.Frame(form, bg=CARD); btns.pack(pady=(0, 12))
        tk.Button(btns, text="✓  SUBMIT FEEDBACK", command=self._fb_submit).pack(side="left", padx=6)
        tk.Button(btns, text="⬇ Export CSV", command=self._fb_csv, bg=BG2, fg=ACCENT,
                  relief="flat", font=FONT_B).pack(side="left", padx=6)
        tk.Button(btns, text="⬇ Export MD (thank-you slide)", command=self._fb_md, bg=BG2,
                  fg=ACCENT2, relief="flat", font=FONT_B).pack(side="left", padx=6)

        tk.Label(t, text="Submitted feedback", bg=BG, fg=FG, font=FONT_B).pack(anchor="w", padx=14)
        cols = ("id", "ts", "name", "role", "rating", "best", "comments")
        self.fb_tree = ttk.Treeview(t, columns=cols, show="headings", height=8)
        for col, w, title in (("id", 40, "#"), ("ts", 150, "TIME"), ("name", 130, "NAME"),
                              ("role", 100, "ROLE"), ("rating", 70, "RATING"),
                              ("best", 180, "BEST FEATURE"), ("comments", 300, "COMMENTS")):
            self.fb_tree.column(col, width=w, anchor="w"); self.fb_tree.heading(col, text=title)
        self.fb_tree.pack(fill="both", expand=True, padx=10, pady=(4, 10))
        self._fb_refresh()

    def _set_stars(self, v):
        self.fb_rating.set(v)
        for i, b in enumerate(self.fb_stars, 1):
            b.configure(fg=ACCENT2 if i <= v else MUTED)

    def _fb_submit(self):
        name = self.fb_name.get().strip() or "Anonymous"
        fb_save(name, self.fb_role.get(), self.fb_rating.get(),
                self.fb_best.get(), self.fb_comments.get("1.0", "end").strip())
        self.fb_name.delete(0, "end"); self.fb_comments.delete("1.0", "end")
        self._set_stars(5); self._fb_refresh()
        n, avg = fb_stats()
        messagebox.showinfo(APP_NAME, f"Thank you, {name}!\nYour feedback was recorded.\n"
                                      f"Running average: {avg}★ from {n} responses.")
        self._refresh_stats()

    def _fb_refresh(self):
        self.fb_tree.delete(*self.fb_tree.get_children())
        for r in fb_list():
            self.fb_tree.insert("", "end", values=(r[0], r[1], r[2], r[3], "★" * r[4], r[5] or "—",
                                                   (r[6] or "")[:80]))

    def _fb_csv(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                                            initialfile=f"feedback_{datetime.now():%Y%m%d_%H%M}.csv")
        if path:
            fb_export_csv(path); messagebox.showinfo(APP_NAME, f"Feedback CSV saved:\n{os.path.abspath(path)}")

    def _fb_md(self):
        path = filedialog.asksaveasfilename(defaultextension=".md",
                                            initialfile=f"feedback_{datetime.now():%Y%m%d_%H%M}.md")
        if path:
            fb_export_md(path); messagebox.showinfo(APP_NAME, f"Feedback Markdown saved:\n{os.path.abspath(path)}")

# ----------------------------------------------------------------------------
if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    root = App()
    root.withdraw()
    AnimatedIntro(root)
    root.after(2600, root.deiconify)
    root.mainloop()


    
