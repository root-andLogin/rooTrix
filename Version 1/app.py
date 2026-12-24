#!/usr/bin/env python3
"""
STRIX-LITE — AI Pentest Agent (Tkinter Edition)
================================================
Features:
  - Animated intro splash screen
  - Dark-themed dashboard with live stats
  - Recon section (ports, HTTP headers, tech fingerprint, TLS info)
  - Vulnerability scanner (security headers, TLS, common paths, exposed files)
  - CVE lookup + CVSS scoring via NVD API 2.0
  - Severity donut + bar charts (matplotlib embedded)
  - Findings history stored in SQLite with review/delete
  - Report export: PDF, HTML, Markdown

DISCLAIMER: Only scan targets you are explicitly authorized to test.
"""
 
import os
import re
import json
import socket
import sqlite3
import ssl
import threading
import time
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

APP_NAME = "STRIX-LITE"
APP_VER = "1.0"
DB_FILE = "strixlite_history.db"
REPORT_DIR = "reports"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

SEV_COLORS = {"CRITICAL": "#ff1744", "HIGH": "#ff5252", "MEDIUM": "#ffb300",
              "LOW": "#8bc34a", "INFO": "#42a5f5"}
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# Dark theme palette
BG      = "#0d1117"
BG2     = "#161b22"
CARD    = "#1c2128"
ACCENT  = "#58a6ff"
ACCENT2 = "#7ee787"
FG      = "#e6edf3"
MUTED   = "#8b949e"
FONT    = ("Segoe UI", 10)
FONT_B  = ("Segoe UI", 10, "bold")
FONT_H  = ("Segoe UI", 16, "bold")
FONT_M  = ("Consolas", 9)

# ----------------------------------------------------------------------------
# Findings knowledge base: checks that map to known CVEs / CWE / CVSS hints
# Each check: name, description, severity, remediation, cve_search (NVD keywords)
# ----------------------------------------------------------------------------
CHECKS = {
    "missing_hsts": {
        "name": "Missing HTTP Strict-Transport-Security (HSTS)",
        "desc": "The server does not send the Strict-Transport-Security header, "
                "allowing SSL-stripping / protocol downgrade attacks.",
        "severity": "MEDIUM", "cvss_hint": 5.9,
        "remediation": "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "cve_search": None,
    }, 
    "missing_csp": {
        "name": "Missing Content-Security-Policy",
        "desc": "No CSP header defined. Increases exposure to XSS and data-injection attacks.",
        "severity": "MEDIUM", "cvss_hint": 5.4,
        "remediation": "Define a Content-Security-Policy header restricting script/style sources.",
        "cve_search": None,
    },
    "missing_xfo": {
        "name": "Missing X-Frame-Options (Clickjacking)",
        "desc": "Page can be framed by any origin, enabling clickjacking attacks.",
        "severity": "LOW", "cvss_hint": 4.3,
        "remediation": "Set X-Frame-Options: DENY or SAMEORIGIN, or use CSP frame-ancestors.",
        "cve_search": None,
    },
    "missing_nosniff": {
        "name": "Missing X-Content-Type-Options",
        "desc": "Browser may MIME-sniff responses, leading to content-type confusion attacks.",
        "severity": "LOW", "cvss_hint": 3.7,
        "remediation": "Set X-Content-Type-Options: nosniff.",
        "cve_search": None,
    },
    "server_disclosure": {
        "name": "Server Version Disclosure",
        "desc": "The Server header reveals software and version, aiding targeted attacks.",
        "severity": "INFO", "cvss_hint": 0.0,
        "remediation": "Remove or genericize the Server header (e.g., server_tokens off in nginx).",
        "cve_search": None,
    },
    "tls_expired": {
        "name": "TLS Certificate Expired / Invalid",
        "desc": "The TLS certificate is expired, self-signed, or fails validation.",
        "severity": "HIGH", "cvss_hint": 7.4,
        "remediation": "Renew the certificate from a trusted CA and enable automatic renewal.",
        "cve_search": "tls certificate expired vulnerability",
    },
    "tls_old_version": {
        "name": "Outdated TLS/SSL Protocol Enabled",
        "desc": "Server accepts deprecated TLSv1.0/1.1 or SSLv3 (protocol downgrade risk).",
        "severity": "HIGH", "cvss_hint": 7.5,
        "remediation": "Disable TLS < 1.2; enforce TLS 1.2+ (prefer 1.3). Related: CVE-2014-8730 class issues.",
        "cve_search": "tls 1.0 protocol downgrade vulnerability",
    },
    "dir_listing": {
        "name": "Directory Listing Enabled",
        "desc": "A common sensitive path returns a browsable index, exposing internal structure.",
        "severity": "MEDIUM", "cvss_hint": 5.3,
        "remediation": "Disable autoindex / directory listing on the web server.",
        "cve_search": None,
    },
    "exposed_dotgit": {
        "name": "Exposed .git Directory",
        "desc": "/.git/HEAD is accessible — full source code and history may be recoverable.",
        "severity": "CRITICAL", "cvss_hint": 9.1,
        "remediation": "Block web access to .git; remove VCS artifacts from the webroot.",
        "cve_search": None,
    },
    "exposed_env": {
        "name": "Exposed .env File",
        "desc": "/.env is accessible and may contain credentials, API keys, DB passwords.",
        "severity": "CRITICAL", "cvss_hint": 9.8,
        "remediation": "Block web access to .env; rotate any exposed credentials immediately.",
        "cve_search": None,
    },
    "admin_panel": {
        "name": "Admin Panel Reachable",
        "desc": "A common admin path responded 200 and may be exposed to the internet.",
        "severity": "MEDIUM", "cvss_hint": 6.5,
        "remediation": "Restrict admin panels by IP allowlist / VPN, enforce MFA.",
        "cve_search": None,
    },
    "phpinfo": {
        "name": "phpinfo() Page Exposed",
        "desc": "A phpinfo page is reachable, disclosing configuration, paths, and env vars.",
        "severity": "MEDIUM", "cvss_hint": 5.3,
        "remediation": "Remove phpinfo pages from production.",
        "cve_search": None,
    },
}

COMMON_PATHS = [
    ".git/HEAD", ".env", "admin/", "administrator/", "wp-admin/", "phpinfo.php",
    "backup.zip", "db.sql", "config.php.bak", ".htaccess", "server-status",
    "robots.txt", "sitemap.xml", "actuator/", "api/", "debug/", "console/",
]

# ----------------------------------------------------------------------------
# Database
# ----------------------------------------------------------------------------
def db_init():
    con = sqlite3.connect(DB_FILE)
    con.row_factory = sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT, target TEXT, findings_json TEXT, summary_json TEXT)""")
    con.commit()
    con.close()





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

# ----------------------------------------------------------------------------
# Engine: recon + vuln scan + CVE enrichment (NVD API 2.0)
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
        info["cert_expired"] = True  # invalid/untrusted cert
    except Exception:
        pass
    # probe legacy protocols
    for proto in ((ssl.PROTOCOL_TLSv1_1, "TLSv1.1"), ):
        try:
            ctx2 = ssl.SSLContext(proto)
            with socket.create_connection((host, port), timeout=3) as s2:
                with ctx2.wrap_socket(s2, server_hostname=host):
                    info["old_protocols"] = True
        except Exception:
            pass
    return info

def recon_and_scan(target, log):
    """Main engine. `log` is a callable(str) that appends to the live console."""
    findings = []
    parsed = urlparse(target)
    scheme, host = parsed.scheme, parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 80)

    # ---- Recon: DNS/IP + open ports ---------------------------------------
    log(f"[*] Resolving {host} ...")
    ip, ports = tcp_ports(host)
    recon = {"target": target, "ip": ip or "unresolved",
             "open_ports": [f"{p}/{SERVICE_HINTS.get(p, '?')}" for p in ports],
             "scheme": scheme, "server": "", "technologies": []}
    log(f"[+] IP: {ip}  |  Open ports: {', '.join(recon['open_ports']) or 'none (common set)'}")

    # ---- HTTP fingerprint --------------------------------------------------
    headers, body, status = {}, "", 0
    try:
        log("[*] Fingerprinting HTTP response ...")
        r = requests.get(target, timeout=8, verify=False, allow_redirects=True,
                         headers={"User-Agent": "StrixLite/1.0"})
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

    # ---- Security header checks -------------------------------------------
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

    # ---- TLS checks ---------------------------------------------------------
    if scheme == "https":
        log("[*] Auditing TLS configuration ...")
        ti = tls_info(host, 443)
        if ti["cert_expired"]:
            add("tls_expired", f"(notAfter: {ti['notAfter'] or 'invalid chain'})")
        if ti["old_protocols"]:
            add("tls_old_version")

    # ---- Common path checks -------------------------------------------------
    log("[*] Probing common sensitive paths ...")
    for path in COMMON_PATHS:
        url = f"{target}/{path}"
        try:
            rr = requests.get(url, timeout=5, verify=False,
                              headers={"User-Agent": "StrixLite/1.0"})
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

    # ---- CVE enrichment via NVD --------------------------------------------
    log("[*] Enriching findings with CVE data (NVD API) ...")
    for f in findings:
        if f["cve_search"]:
            try:
                rr = requests.get(NVD_API, params={"keywordSearch": f["cve_search"], "resultsPerPage": 3},
                                  timeout=10, headers={"User-Agent": "StrixLite/1.0"})
                if rr.status_code == 200:
                    items = rr.json().get("vulnerabilities", [])
                    for it in items[:3]:
                        cve = it["cve"]
                        cid = cve["id"]
                        score, sev = None, f["severity"]
                        metrics = cve.get("metrics", {})
                        for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                            if mkey in metrics:
                                d = metrics[mkey][0]["cvssData"]
                                score, sev = d.get("baseScore"), d.get("baseSeverity", sev)
                                break
                        f["cves"].append({"id": cid, "cvss": score, "severity": sev,
                                          "desc": (cve["descriptions"][0]["value"][:220])})
                    if f["cves"]:
                        log(f"[+] {f['name']}: matched {', '.join(c['id'] for c in f['cves'])}")
            except requests.RequestException:
                pass
    log("[✔] Scan complete.")

    # ---- Summary ------------------------------------------------------------
    summary = {"target": target, "recon": recon,
               "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER},
               "risk_score": round(max([f["cvss_hint"] for f in findings], default=0), 1)}
    return findings, summary



# ============================================================================
# STRIX-LITE v1.1 ADDON — deep recon, nmap/OS, .env hunt, API audit,
# WAF/403 bypass, theHarvester/sqlmap/nessus bridges, crawler & params
# ============================================================================

try:
    import nmap as nmap_mod
    HAS_NMAP = True
except ImportError:
    HAS_NMAP = False

ADDON_UA = {"User-Agent": "StrixLite/1.1"}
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

SECRET_KEY_RE = re.compile(
    r"(?im)^\s*([A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|DSN|API)[A-Z0-9_]*)\s*=\s*(.+)$")

# --- WAF / 403 bypass payloads (additive: only used when a 401/403 is hit) ---
BYPASS_HEADERS_SETS = [
    {},                                                        # baseline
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

def fetch_bypass(url, log=None):
    """Try a URL; on 401/403, attempt header+path bypass matrix. Return best response."""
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

# --- Nmap with service + OS detection (falls back to raw scan) ----------------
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

# --- .env deep hunter (with bypass) --------------------------------------------
def hunt_env_deep(target, log):
    findings, hits = [], []
    for p in ENV_PATHS_DEEP:
        r = fetch_bypass(f"{target}/{p}", log)
        if not r or r.status_code != 200: continue
        text = r.text
        if "=" not in text or text.strip().startswith("<"): continue
        secrets = SECRET_KEY_RE.findall(text)
        if not secrets and "APP_" not in text and "DB_" not in text: continue
        hits.append({"path": f"{target}/{p}", "keys": [k for k, _ in secrets]})
        findings.append({"name": f"Exposed .env File ({p})",
            "desc": f".env readable at {target}/{p}; keys: " +
                    ", ".join(k for k, _ in secrets[:10]) + " (values masked).",
            "severity": "CRITICAL", "cvss_hint": 9.8,
            "remediation": "Block dotfiles at webserver; rotate ALL exposed credentials.",
            "evidence": f"{len(secrets)} secret keys @ {target}/{p}",
            "cves": [], "cve_search": "environment credentials exposure dotenv"})
        log(f"[!!!] CRITICAL: .env readable {target}/{p} ({len(secrets)} secrets)")
    return findings, hits

# --- API discovery + security audit ---------------------------------------------
def hunt_api_deep(target, log):
    findings, apis = [], []
    for p in API_PATHS_DEEP:
        r = fetch_bypass(f"{target}/{p}", log)
        if not r or r.status_code >= 400: continue
        body, ct = r.text[:4000], r.headers.get("Content-Type", "")
        apis.append({"path": f"{target}/{p}", "status": r.status_code, "ct": ct})
        log(f"[+] API live: {target}/{p} [{r.status_code}] {ct}")
        if r.status_code == 200 and re.search(r"(users|config|debug|tokens|actuator/env)", p, re.I):
            findings.append({"name": f"Sensitive API Endpoint Unauthenticated ({p})",
                "desc": f"API route {target}/{p} returns data without authentication.",
                "severity": "HIGH", "cvss_hint": 8.6,
                "remediation": "Enforce authn/authz on all API routes; disable debug endpoints.",
                "evidence": f"HTTP 200 @ {target}/{p}", "cves": [],
                "cve_search": "unauthenticated api endpoint information disclosure"})
        if "graphql" in p.lower() and ("__schema" in body or "introspection" in body.lower()):
            findings.append({"name": "GraphQL Introspection Enabled",
                "desc": "GraphQL schema fully exposed via introspection.",
                "severity": "MEDIUM", "cvss_hint": 5.3,
                "remediation": "Disable introspection in production.", "evidence": p,
                "cves": [], "cve_search": None})
        if "actuator" in p.lower():
            findings.append({"name": "Spring Boot Actuator Exposed",
                "desc": f"Actuator reachable at {target}/{p} — env/heapdump risk.",
                "severity": "HIGH", "cvss_hint": 7.5,
                "remediation": "Restrict actuator endpoints via Spring Security.",
                "evidence": p, "cves": [], "cve_search": "spring boot actuator exposed"})
    return findings, apis

# --- Crawler: links, params, redirects, Location headers -------------------------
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

# --- External tool bridges (theHarvester / sqlmap / nessus) ----------------------
def run_external(cmd, log, timeout=180):
    """Shell out to an installed tool, stream last lines to console."""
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



def theharvester_scan(domain, log):
    log("[*] theHarvester passive recon ...")
    out = run_external(["theharvester", "-d", domain, "-b", "crtsh", "-l", "50"], log)
    emails = sorted(set(re.findall(r"[\w.+-]+@" + re.escape(domain), out)))
    hosts = sorted(set(re.findall(r"[\w.-]+\." + re.escape(domain), out)))
    log(f"[✔] theHarvester: {len(emails)} emails, {len(hosts)} hosts")
    return emails, hosts

def sqlmap_test(target, params, log):
    """Only runs if user clicks the SQLMAP button — targeted at discovered params."""
    if not params:
        log("[!] no parameters discovered to test"); return
    test_url = f"{target}?" + "&".join(f"{p}=1" for p in params[:5])
    log(f"[*] sqlmap: {test_url}")
    run_external(["sqlmap", "-u", test_url, "--batch", "--level=1", "--risk=1",
                  "--threads=4", "--forms"], log, timeout=300)

def nessus_scan(target, log):
    """Bridge to a running Nessus server via its REST API (needs Nessus running)."""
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
            "settings": {"name": f"STRIXLITE-{datetime.now():%H%M}", "text_targets": target}}, timeout=15)
        log(f"[+] Nessus scan launched: {scan.status_code} {scan.text[:120]}")
    except Exception as e:
        log(f"[!] Nessus bridge failed: {e}")

# --- Orchestrator: deep scan (called from new tab or via checkbox) ---------------
def deep_scan(target, log):
    findings = []
    parsed = urlparse(target); host = parsed.hostname
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        log(f"[!] DNS failed for {host}"); return findings, {"target": target, "recon": {}}
    domain = ".".join(host.split(".")[-2:])
    log(f"[*] Deep recon {target} → {ip}")

    # subdomains + passive recon
    subs, _ = find_subdomains(domain, log)
    emails, hosts = theharvester_scan(domain, log)

    # nmap
    ports = nmap_full(ip, log)
    recon = {"target": target, "ip": ip, "open_ports": [f"{p['port']}/{p['name']}" for p in ports],
             "scheme": parsed.scheme, "server": "", "technologies": [],
             "subdomains": subs, "emails": emails}

    # risky ports → findings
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

    # versioned banners → NVD lookup
    for p in ports:
        if p["product"] and p["version"]:
            findings.append({"name": f"Versioned Service {p['name']} {p['product']} {p['version']}",
                "desc": f"{p['product']} {p['version']} on {ip}:{p['port']}",
                "severity": "INFO", "cvss_hint": 0.0,
                "remediation": "Keep patched; verify against known CVEs.",
                "evidence": f"banner: {p['product']} {p['version']}", "cves": [],
                "cve_search": f"{p['product']} {p['version']}"})

    # .env + API (with bypass)
    env_f, env_hits = hunt_env_deep(target, log); findings += env_f
    api_f, apis = hunt_api_deep(target, log); findings += api_f
    recon["env_hits"], recon["apis"] = env_hits, apis

    # crawler
    pages, params, redirects = crawl_links(target, log)
    recon["pages"], recon["params"], recon["redirects"] = pages, params, redirects

    # NVD enrichment for everything with a cve_search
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

# ----------------------------------------------------------------------------
# Report builders
# ----------------------------------------------------------------------------
def sev_bar(counts):
    return "".join(f" {s}:{counts[s]}" for s in SEV_ORDER)

def report_markdown(summary, findings):
    r = summary["recon"]
    lines = [f"# STRIX-LITE Penetration Test Report",
             f"--------------------------------------",
             f"|  Maade By root_andLogin - nickname |",
             f"--------------------------------------",
             f"**Target:** {summary['target']}  ",
             f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
             f"**IP:** {r['ip']}  **Open ports:** {', '.join(r['open_ports']) or 'none'}  ",
             f"**Server:** {r['server'] or 'hidden'}  **Tech:** {', '.join(r['technologies']) or 'n/a'}",
             "",
             f"**Risk score:** {summary['risk_score']}/10 — Severity summary:{sev_bar(summary['counts'])}",
             "", "## Findings", ""]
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
    return "\n".join(lines)

def report_html(summary, findings):
    import html as H
    md_rows = ""
    for f in sorted(findings, key=lambda x: SEV_ORDER.index(x["severity"])):
        cves = "<br>".join(f"<b>{c['id']}</b> (CVSS {c['cvss']} {c['severity']}): {H.escape(c['desc'])}"
                           for c in f["cves"]) or "—"
        md_rows += f"""<tr><td><span style="color:{SEV_COLORS[f['severity']]}"><b>{f['severity']}</b></span></td>
        <td>{H.escape(f['name'])}</td><td>{f['cvss_hint']}</td>
        <td>{H.escape(f['evidence'] or '—')}</td><td>{H.escape(f['remediation'])}</td>
        <td>{cves}</td></tr>"""
    r = summary["recon"]
    return f"""<html><head><title>STRIX-LITE Report</title><style>
    body{{background:#0d1117;color:#e6edf3;font-family:Segoe UI,Arial;padding:30px}}
    table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #30363d;padding:8px}}
    h1{{color:#58a6ff}} .card{{background:#161b22;padding:15px;border-radius:8px;margin:10px 0}}
    </style></head><body>
    <h1>🦉 STRIX-LITE Penetration Test Report</h1>
    <div class="card"><b>Target:</b> {H.escape(summary['target'])} | <b>Date:</b> {datetime.now():%Y-%m-%d %H:%M}
    | <b>IP:</b> {H.escape(str(r['ip']))} | <b>Ports:</b> {', '.join(r['open_ports']) or 'none'}<br>
    <b>Server:</b> {H.escape(r['server'] or 'hidden')} | <b>Tech:</b> {', '.join(r['technologies']) or 'n/a'}<br>
    <b>Risk score:</b> {summary['risk_score']}/10 <b>Summary:</b>{sev_bar(summary['counts'])}</div>
    <table><tr><th>Severity</th><th>Finding</th><th>CVSS(est)</th><th>Evidence</th><th>Remediation</th><th>CVE Disclosures</th></tr>
    {md_rows}</table></body></html>"""

def report_pdf(summary, findings, path):
    if not HAS_PDF:
        raise RuntimeError("fpdf2 not installed (pip install fpdf2)")
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18); pdf.cell(0, 12, "STRIX-LITE Penetration Test Report", ln=1)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 8, f"Target: {summary['target']}   Date: {datetime.now():%Y-%m-%d %H:%M}", ln=1)
    r = summary["recon"]
    pdf.cell(0, 8, f"IP: {r['ip']}   Open ports: {', '.join(r['open_ports']) or 'none'}", ln=1)
    pdf.cell(0, 8, f"Server: {r['server'] or 'hidden'}   Tech: {', '.join(r['technologies']) or 'n/a'}", ln=1)
    pdf.cell(0, 8, f"Risk score: {summary['risk_score']}/10   Summary:{sev_bar(summary['counts'])}", ln=1)
    pdf.ln(4)
    for i, f in enumerate(sorted(findings, key=lambda x: SEV_ORDER.index(x["severity"])), 1):
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(*{"CRITICAL": (200, 20, 40), "HIGH": (220, 70, 70),
                             "MEDIUM": (220, 150, 20), "LOW": (110, 160, 60),
                             "INFO": (60, 130, 200)}[f["severity"]])
        pdf.cell(0, 8, f"{i}. [{f['severity']}] {f['name']}  (CVSS est. {f['cvss_hint']})", ln=1)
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
# GUI
# ----------------------------------------------------------------------------
class AnimatedIntro(tk.Toplevel):
    """Splash with sweeping radar animation."""
    def __init__(self, master):
        super().__init__(master, bg=BG)
        self.overrideredirect(True)
        w, h = 620, 420
        self.geometry(f"{w}x{h}+{(self.winfo_screenwidth()-w)//2}+{(self.winfo_screenheight()-h)//2}")
        self.cv = tk.Canvas(self, bg=BG, highlightthickness=0, width=w, height=h)
        self.cv.pack(fill="both", expand=True)
        self.cx, self.cy, self.angle, self.t = w//2, h//2 - 20, 0, 0.0
        self.after(30, self._tick)
        self.after(2600, self.destroy)

    def _tick(self):
        c = self.cv; c.delete("all")
        cx, cy = self.cx, self.cy
        for r in (40, 80, 120, 150):
            c.create_oval(cx-r, cy-r, cx+r, cy+r, outline=ACCENT, width=1)
        # rotating sweep
        import math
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
        self.t += 1

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        db_init()
        os.makedirs(REPORT_DIR, exist_ok=True)
        self.title(f"{APP_NAME} — AI Pentest Agent v{APP_VER}")
        self.geometry("1280x800"); self.configure(bg=BG)
        self.current_findings, self.current_summary = [], None
        self._style()
        self._build()
        self._animate_dash()

    def _style(self):
        st = ttk.Style(); st.theme_use("clam")
        st.configure("TNotebook", background=BG, borderwidth=0)
        st.configure("TNotebook.Tab", background=BG2, foreground=MUTED, padding=[16, 8], font=FONT_B)
        st.map("TNotebook.Tab", background=[("selected", CARD)], foreground=[("selected", ACCENT)])
        st.configure("Treeview", background=CARD, foreground=FG, fieldbackground=CARD,
                     rowheight=26, font=FONT)
        st.configure("Treeview.Heading", background=BG2, foreground=ACCENT, font=FONT_B)
        st.configure("TButton", background=ACCENT, foreground="#0d1117", font=FONT_B, padding=8)
        st.map("TButton", background=[("active", ACCENT2)])

    def card(self, parent, **kw):
        f = tk.Frame(parent, bg=CARD, highlightbackground="#30363d", highlightthickness=1, **kw)
        return f

    def _build(self):
        nb = ttk.Notebook(self); nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.tab_dash, self.tab_scan, self.tab_hist = tk.Frame(nb, bg=BG), tk.Frame(nb, bg=BG), tk.Frame(nb, bg=BG)
        nb.add(self.tab_dash, text="  📊 DASHBOARD  ")
        nb.add(self.tab_scan, text="  🎯 NEW SCAN  ")
        nb.add(self.tab_hist, text="  🗂 HISTORY  ")
        self._build_dash(); self._build_scan(); self._build_hist()
        self.status = tk.Label(self, text="Ready. Scan only targets you are authorized to test.",
                               bg=BG2, fg=MUTED, anchor="w", font=FONT)
        self.status.pack(fill="x", side="bottom")

    def start_deep(self):
        target = normalize_target(self.target_var.get())
        if not target:
            messagebox.showwarning(APP_NAME, "Enter a target first."); return
        self.console.configure(state="normal"); self.console.delete("1.0", "end"); self.console.configure(state="disabled")
        self.status.configure(text=f"Deep scanning {target} ...", fg="#d29922")
        threading.Thread(target=self._deep_worker, args=(target,), daemon=True).start()

    def _deep_worker(self, target):
        try:
            findings, summary = deep_scan(target, self.log)
            self.after(0, self._render_results, findings, summary)

               # reuses ALL existing rendering
        except Exception as e:
            self.log(f"[!] Deep scan error: {e}")

    def run_sqlmap(self):
        target = normalize_target(self.target_var.get())
        if not target: return
        threading.Thread(target=lambda: sqlmap_test(target, getattr(self, "_crawl_params", []), self.log),
                         daemon=True).start()

    def run_nessus(self):
        target = normalize_target(self.target_var.get())
        if not target: return
        threading.Thread(target=lambda: nessus_scan(target, self.log), daemon=True).start()

    # ---------- DASHBOARD ----------
    def _build_dash(self):
        t = self.tab_dash
        head = tk.Frame(t, bg=BG); head.pack(fill="x", pady=(10, 4))
        tk.Label(head, text=f"🦉 {APP_NAME} Dashboard", bg=BG, fg=FG, font=FONT_H).pack(side="left", padx=14)
        tk.Label(head, text="● LIVE", bg=BG, fg=ACCENT2, font=FONT_B).pack(side="right", padx=14)
        stats = tk.Frame(t, bg=BG); stats.pack(fill="x", padx=10, pady=6)
        self.stat_cards = {}
        for key, label in [("scans", "SCANS RUN"), ("crit", "CRITICAL"), ("high", "HIGH"),
                           ("med", "MEDIUM"), ("low", "LOW")]:
            c = self.card(stats); c.pack(side="left", expand=True, fill="x", padx=5, ipady=8)
            v = tk.Label(c, text="0", bg=CARD, fg=ACCENT, font=("Segoe UI", 24, "bold"))
            v.pack(); tk.Label(c, text=label, bg=CARD, fg=MUTED, font=FONT).pack()
            self.stat_cards[key] = v
        body = tk.Frame(t, bg=BG); body.pack(fill="both", expand=True, padx=10, pady=6)
        left = self.card(body); left.pack(side="left", fill="both", expand=True, padx=(0, 5))
        tk.Label(left, text="Severity Distribution — Latest Scan", bg=CARD, fg=FG, font=FONT_B).pack(pady=6)
        self.chart_host = tk.Frame(left, bg=CARD); self.chart_host.pack(fill="both", expand=True)
        if HAS_MPL:
            self.fig = Figure(figsize=(5, 3.4), dpi=100, facecolor=CARD)
            self.ax1 = self.fig.add_subplot(121); self.ax2 = self.fig.add_subplot(122)
            for ax in (self.ax1, self.ax2):
                ax.set_facecolor(CARD)
                ax.tick_params(colors=MUTED, labelsize=7)
                for sp in ax.spines.values(): sp.set_color("#30363d")
            self.canvas = FigureCanvasTkAgg(self.fig, master=self.chart_host)
            self.canvas.get_tk_widget().pack(fill="both", expand=True)
            self._empty_chart()
        right = self.card(body); right.pack(side="left", fill="both", expand=True, padx=(5, 0))
        tk.Label(right, text="Last Scan — Findings", bg=CARD, fg=FG, font=FONT_B).pack(pady=6)
        self.dash_tree = ttk.Treeview(right, columns=("sev", "name", "cvss"), show="headings", height=12)
        for col, w, title in (("sev", 90, "SEVERITY"), ("name", 340, "FINDING"), ("cvss", 70, "CVSS")):
            self.dash_tree.column(col, width=w, anchor="w"); self.dash_tree.heading(col, text=title)
        self.dash_tree.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.dash_tree.tag_configure("CRITICAL", foreground=SEV_COLORS["CRITICAL"])
        self.dash_tree.tag_configure("HIGH", foreground=SEV_COLORS["HIGH"])
        self.dash_tree.tag_configure("MEDIUM", foreground=SEV_COLORS["MEDIUM"])
        self.dash_tree.tag_configure("LOW", foreground=SEV_COLORS["LOW"])
        self.dash_tree.tag_configure("INFO", foreground=SEV_COLORS["INFO"])

    def _empty_chart(self):
        self.ax1.clear(); self.ax2.clear()
        self.ax1.text(.5, .5, "No scan data", color=MUTED, ha="center", va="center", fontsize=9)
        self.ax1.set_facecolor(CARD); self.ax1.axis("off"); self.ax2.axis("off")
        self.canvas.draw()

    def _animate_dash(self):
        # subtle pulse on the LIVE indicator
        if hasattr(self, "stat_cards"):
            pass
        self.after(1000, self._animate_dash)

    # ---------- NEW SCAN ----------
    def _build_scan(self):
        t = self.tab_scan
        top = self.card(t); top.pack(fill="x", padx=10, pady=10)
        tk.Label(top, text="Target (URL or host):", bg=CARD, fg=FG, font=FONT_B).pack(side="left", padx=(10, 6), pady=10)
        self.target_var = tk.StringVar()
        ent = tk.Entry(top, textvariable=self.target_var, width=44, bg=BG2, fg=FG,
                       insertbackground=ACCENT, relief="flat", font=FONT_M)
        ent.pack(side="left", ipady=5); ent.bind("<Return>", lambda e: self.start_scan())
        tk.Button(top, text="▶  RUN SCAN", command=self.start_scan).pack(side="left", padx=10)
        tk.Button(top, text="⏹  STOP", command=self.stop_scan,
                  bg="#d29922", fg="#0d1117", relief="flat", font=FONT_B, padx=10).pack(side="left")
        body = tk.Frame(t, bg=BG); body.pack(fill="both", expand=True, padx=10)
        # Recon panel
        rec = self.card(body); rec.pack(side="left", fill="both", expand=True, padx=(0, 5))
        tk.Label(rec, text="🔎 RECON", bg=CARD, fg=ACCENT, font=FONT_B).pack(pady=(8, 2))
        self.recon_txt = tk.Text(rec, bg=BG2, fg=FG, font=FONT_M, relief="flat", wrap="word", state="disabled")
        self.recon_txt.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        # Findings panel
        fin = self.card(body); fin.pack(side="left", fill="both", expand=True, padx=5)
        tk.Label(fin, text="🚨 FINDINGS (CVE / CVSS)", bg=CARD, fg=ACCENT, font=FONT_B).pack(pady=(8, 2))
        cols = ("sev", "name", "cvss", "cves")
        self.scan_tree = ttk.Treeview(fin, columns=cols, show="headings")
        tk.Button(top, text="🌐 DEEP SCAN (nmap+env+api+bypass)", command=self.start_deep,
                  bg="#238636", fg="#fff", relief="flat", font=FONT_B, padx=10).pack(side="left", padx=6)
        tk.Button(top, text="🐞 SQLMAP", command=self.run_sqlmap, bg=BG2, fg="#ff7b72",
                  relief="flat", font=FONT_B, padx=8).pack(side="left", padx=2)
        tk.Button(top, text="🧪 NESSUS", command=self.run_nessus, bg=BG2, fg=ACCENT2,
                  relief="flat", font=FONT_B, padx=8).pack(side="left", padx=2)
        for col, w, title in (("sev", 90, "SEV"), ("name", 300, "FINDING"),
                              ("cvss", 60, "CVSS"), ("cves", 180, "CVEs")):
            self.scan_tree.column(col, width=w, anchor="w"); self.scan_tree.heading(col, text=title)
        for s, col in SEV_COLORS.items():
            self.scan_tree.tag_configure(s, foreground=col)
        self.scan_tree.pack(fill="both", expand=True, padx=8)
        self.scan_tree.bind("<<TreeviewSelect>>", self._show_finding_detail)
        self.detail = tk.Text(fin, bg=BG2, fg=FG, font=FONT_M, height=9, relief="flat", wrap="word")
        self.detail.pack(fill="x", padx=8, pady=6)
        # Console
        con = self.card(t); con.pack(fill="both", padx=10, pady=(6, 10))
        tk.Label(con, text="⌨ LIVE CONSOLE", bg=CARD, fg=MUTED, font=FONT_B).pack(anchor="w", padx=8, pady=(6, 0))
        self.console = tk.Text(con, bg="#010409", fg=ACCENT2, font=FONT_M, height=8,
                               relief="flat", wrap="word", state="disabled")
        self.console.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        # export bar
        exp = tk.Frame(t, bg=BG); exp.pack(fill="x", padx=10, pady=(0, 10))
        for label, fn in [("⬇ Export PDF", lambda: self.export("pdf")),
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

    def start_scan(self):
        target = normalize_target(self.target_var.get())
        if not target:
            messagebox.showwarning(APP_NAME, "Enter a target first."); return
        self.console.configure(state="normal"); self.console.delete("1.0", "end"); self.console.configure(state="disabled")
        self.scan_tree.delete(*self.scan_tree.get_children())
        self.status.configure(text=f"Scanning {target} ...", fg="#d29922")
        self.stop_flag = threading.Event()
        threading.Thread(target=self._worker, args=(target,), daemon=True).start()

    def stop_scan(self):
        if hasattr(self, "stop_flag"):
            self.stop_flag.set()
        self.log("[!] Stop requested — finishing current step.")
        self.status.configure(text="Stopped by user.", fg="#d29922")

    def _worker(self, target):
        try:
            findings, summary = recon_and_scan(target, self.log)
            if getattr(self, "stop_flag", None) and self.stop_flag.is_set():
                self.status.configure(text="Scan aborted.", fg="#d29922"); return
            self.after(0, self._render_results, findings, summary)
        except Exception as e:
            self.log(f"[!] Scan error: {e}")
            self.status.configure(text=f"Error: {e}", fg=SEV_COLORS["HIGH"])

    def _render_results(self, findings, summary):
        self.current_findings, self.current_summary = findings, summary
        self.scan_tree.delete(*self.scan_tree.get_children())
        for f in sorted(findings, key=lambda x: SEV_ORDER.index(x["severity"])):
            cves = ", ".join(c["id"] for c in f["cves"]) or "—"
            self.scan_tree.insert("", "end", values=(f["severity"], f["name"],
                                                     f["cvss_hint"] or "—", cves), tags=(f["severity"],))
        r = summary["recon"]
        self.recon_txt.configure(state="normal"); self.recon_txt.delete("1.0", "end")
        self.recon_txt.insert("end", json.dumps({
            "target": r["target"], "resolved_ip": r["ip"], "open_ports": r["open_ports"],
            "server_banner": r["server"], "technologies": r["technologies"]}, indent=2))
        self.recon_txt.configure(state="disabled")
        extra = {k: r[k] for k in ("subdomains", "env_hits", "apis", "params", "redirects", "emails") if r.get(k)}
        self._crawl_params = r.get("params", [])
        self.recon_txt.insert("end", "\n\n" + json.dumps(extra, indent=2) if extra else "")
        # dashboard
        counts = summary["counts"]
        self.stat_cards["scans"].configure(text=str(sum(db_list().__len__() for _ in [0]) or 1 + self._db_count() - 1))
        self.stat_cards["crit"].configure(text=str(counts["CRITICAL"]), fg=SEV_COLORS["CRITICAL"])
        self.stat_cards["high"].configure(text=str(counts["HIGH"]), fg=SEV_COLORS["HIGH"])
        self.stat_cards["med"].configure(text=str(counts["MEDIUM"]), fg=SEV_COLORS["MEDIUM"])
        self.stat_cards["low"].configure(text=str(counts["LOW"]), fg=SEV_COLORS["LOW"])
        self._draw_charts(counts)
        self.dash_tree.delete(*self.dash_tree.get_children())
        for f in sorted(findings, key=lambda x: SEV_ORDER.index(x["severity"])):
            self.dash_tree.insert("", "end", values=(f["severity"], f["name"], f["cvss_hint"]),
                                  tags=(f["severity"],))
        db_save(summary["target"], findings, summary)
        self.status.configure(text=f"Scan complete — {len(findings)} findings. Saved to history.", fg=ACCENT2)

    def _db_count(self):
        return len(db_list())

    def _draw_charts(self, counts):
        if not HAS_MPL:
            return
        self.ax1.clear(); self.ax2.clear()
        labels = [s for s in SEV_ORDER if counts[s] > 0]
        sizes = [counts[s] for s in labels]
        if sizes:
            self.ax1.pie(sizes, labels=labels, colors=[SEV_COLORS[s] for s in labels],
                         autopct="%1.0f%%", textprops={"color": FG, "fontsize": 7},
                         wedgeprops={"width": 0.42})
            self.ax1.set_title("Distribution", color=FG, fontsize=9)
        else:
            self.ax1.text(.5, .5, "No findings", color=MUTED, ha="center", va="center")
            self.ax1.axis("off")
        all_s = SEV_ORDER; vals = [counts[s] for s in all_s]
        self.ax2.bar(all_s, vals, color=[SEV_COLORS[s] for s in all_s])
        self.ax2.set_title("Count by Severity", color=FG, fontsize=9)
        self.ax2.tick_params(colors=MUTED, labelsize=7)
        self.fig.tight_layout()
        self.canvas.draw()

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

    # ---------- EXPORT ----------
    def export(self, fmt):
        if not self.current_summary:
            messagebox.showwarning(APP_NAME, "Run a scan first."); return
        base = f"{REPORT_DIR}/strixlite_{urlparse(self.current_summary['target']).hostname or 'target'}_{datetime.now():%Y%m%d_%H%M%S}"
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

    # ---------- HISTORY ----------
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



# ----------------------------------------------------------------------------
if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    root = App()
    root.withdraw()
    AnimatedIntro(root)
    root.after(2600, root.deiconify)   # show main window after intro
    root.mainloop()



    
