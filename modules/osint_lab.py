"""
CyberForge Lab — Module 5: OSINT (Open Source Intelligence)
Covers: email header analysis, IP geolocation, domain WHOIS, Google dorking,
        social media footprinting, breach awareness.
"""

import re
import socket
import ipaddress
from datetime import datetime
from email import message_from_string
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt
from rich import box

try:
    import requests
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False

try:
    import dns.resolver
    import dns.reversename
    DNS_OK = True
except ImportError:
    DNS_OK = False

from core.engine import log, save_report, banner

console = Console()

# ─── LESSONS ──────────────────────────────────────────────────────────────────

LESSONS = {
    "1": {
        "title": "Email Header Analysis",
        "theory": """
[bold cyan]Email Header Analysis[/bold cyan]
Every email carries a detailed trail of servers it traversed. Analysing email
headers reveals the true originating IP, mail server hops, spam scores, and
whether SPF/DKIM/DMARC authentication passed.

[bold yellow]Key Fields:[/bold yellow]
  [cyan]Received:[/cyan]   Chain of servers the message passed through (read bottom-to-top)
  [cyan]From:[/cyan]       Claimed sender (easily spoofed)
  [cyan]Reply-To:[/cyan]   Replies go here — attackers use this in phishing
  [cyan]X-Originating-IP:[/cyan] True sender IP revealed by some mail servers
  [cyan]Authentication-Results:[/cyan] SPF/DKIM/DMARC pass/fail results

[bold yellow]Email Spoofing Defence:[/bold yellow]
  [cyan]SPF[/cyan]  — Sender Policy Framework: publishes authorised sending IPs
  [cyan]DKIM[/cyan] — DomainKeys Identified Mail: cryptographic signature on headers/body
  [cyan]DMARC[/cyan]— Domain-based Message Authentication: policy for SPF+DKIM failures

[bold green]Real-world:[/bold green]
  Phishing investigators use header analysis to trace attackers back to their
  originating IP/jurisdiction for law enforcement referrals.
        """,
        "action": "email_headers",
    },
    "2": {
        "title": "IP Intelligence & Geolocation",
        "theory": """
[bold cyan]IP Intelligence[/bold cyan]
Every public IP address has associated metadata: geolocation, ISP/ASN,
abuse reports, and reputation scores. OSINT investigators pivot on IPs to
identify infrastructure.

[bold yellow]Key Data Points:[/bold yellow]
  • Country, city, region, timezone
  • ISP / Organisation / ASN (Autonomous System Number)
  • Hostname (reverse DNS)
  • Reputation: is it on blocklists? Known to host malware C2?
  • Hosting provider (AWS, OVH, DigitalOcean → may indicate VPS/cloud)

[bold yellow]Accuracy Notes:[/bold yellow]
  Geolocation accuracy: country ~95%, city ~50-80%
  VPN/Tor IPs route to apparent locations that differ from attacker

[bold green]Free APIs:[/bold green]
  ipinfo.io, ip-api.com, shodan.io, VirusTotal, AbuseIPDB
        """,
        "action": "ip_intel",
    },
    "3": {
        "title": "WHOIS & Domain Intelligence",
        "theory": """
[bold cyan]WHOIS — Domain Registration Records[/bold cyan]
WHOIS is a public protocol revealing domain registration details: registrant
name/email, registrar, creation/expiry dates, nameservers.

[bold yellow]Investigative Value:[/bold yellow]
  • Identify domain owner (often hidden by privacy services)
  • Find registration email → pivot to other domains by same actor
  • Check expiry date → expired domains can be re-registered for attacks
  • Nameservers → identify hosting infrastructure

[bold yellow]Privacy & Evasion:[/bold yellow]
  GDPR restrictions reduced public WHOIS data since 2018.
  Domain privacy services (WhoisGuard, Domains by Proxy) mask real data.
  Historical WHOIS lookups via DomainTools can recover older registrant data.

[bold green]DNS Records to Enumerate:[/bold green]
  SPF (TXT) → reveals all authorised mail senders
  DMARC (TXT at _dmarc.domain) → policy enforcement level
  MX → mail server provider (Google Workspace? Microsoft 365?)
  SOA → primary authoritative nameserver
        """,
        "action": "whois_intel",
    },
    "4": {
        "title": "Google Dorking",
        "theory": """
[bold cyan]Google Dorking — Advanced Search Operators[/bold cyan]
Google's search operators can be weaponised to find sensitive information
accidentally exposed on the public internet — a technique called Google dorking
or Google hacking.

[bold yellow]Powerful Operators:[/bold yellow]
  [cyan]site:[/cyan]        Restrict to a specific domain
  [cyan]filetype:[/cyan]    Find specific file types (pdf, xls, sql, log, env)
  [cyan]inurl:[/cyan]       Search within URLs
  [cyan]intitle:[/cyan]     Search within page titles
  [cyan]intext:[/cyan]      Search within page body
  [cyan]cache:[/cyan]       View Google's cached version
  [cyan]-[/cyan]            Exclude terms

[bold yellow]Real OSINT Dorks:[/bold yellow]
  site:example.com filetype:pdf confidential
  inurl:/admin/login site:example.com
  filetype:env "DB_PASSWORD"
  intext:"Index of /" intitle:"Apache"
  site:linkedin.com "example.com" intitle:engineer

[bold red]Legal Note:[/bold red]
  Accessing data found via dorking without permission may be illegal under
  the Computer Fraud and Abuse Act (CFAA) or UK Computer Misuse Act.

[bold green]Resource:[/bold green]
  Exploit-DB Google Hacking Database: https://www.exploit-db.com/google-hacking-database
        """,
        "action": "google_dorks",
    },
    "5": {
        "title": "Subdomain Discovery",
        "theory": """
[bold cyan]Subdomain Enumeration[/bold cyan]
Organisations often have many subdomains: dev.example.com, staging.example.com,
api.example.com, admin.example.com. These are frequently less hardened than
the main site.

[bold yellow]Techniques:[/bold yellow]
  [cyan]DNS Brute-Force:[/cyan]   Try common subdomains via DNS resolution
  [cyan]Certificate Transparency:[/cyan] Public logs of all TLS certs issued
    → crt.sh, censys.io reveal every subdomain that ever had a cert
  [cyan]Search Engines:[/cyan]    site: operator with -www to exclude main site
  [cyan]ASN Discovery:[/cyan]     Find all IP ranges owned by a company

[bold yellow]Certificate Transparency:[/bold yellow]
  Every TLS cert issued is logged to public CT logs. Attackers monitor these
  logs in real-time to find new infrastructure as it's deployed.

[bold green]Tools:[/bold green]
  Subfinder, Amass, Sublist3r, dnsrecon, crt.sh
        """,
        "action": "subdomain_enum",
    },
}

# ─── GOOGLE DORK TEMPLATES ────────────────────────────────────────────────────

DORK_TEMPLATES = {
    "Exposed Files": [
        'site:{domain} filetype:pdf confidential',
        'site:{domain} filetype:xls OR filetype:xlsx password',
        'site:{domain} filetype:sql',
        'site:{domain} filetype:log',
        'site:{domain} filetype:env',
        'site:{domain} filetype:bak',
    ],
    "Admin Panels": [
        'site:{domain} inurl:admin',
        'site:{domain} inurl:login intitle:admin',
        'site:{domain} inurl:dashboard',
        'site:{domain} inurl:cpanel',
        'site:{domain} inurl:wp-admin',
    ],
    "Error Messages": [
        'site:{domain} intext:"SQL syntax"',
        'site:{domain} intext:"Warning: mysql"',
        'site:{domain} intext:"stack trace"',
        'site:{domain} intext:"Internal Server Error"',
    ],
    "People & Emails": [
        'site:linkedin.com "{domain}"',
        'site:{domain} "email" OR "contact" filetype:pdf',
        '@{domain} filetype:pdf',
    ],
    "Open Directories": [
        'site:{domain} intitle:"Index of /"',
        'site:{domain} intype:apache intitle:"Index of"',
    ],
}

COMMON_SUBDOMAINS = [
    "www", "mail", "remote", "ftp", "vpn", "dev", "staging", "test", "api",
    "admin", "login", "portal", "dashboard", "app", "mobile", "cdn", "static",
    "assets", "images", "video", "blog", "shop", "store", "support", "help",
    "docs", "wiki", "forum", "beta", "alpha", "pre", "old", "new", "secure",
    "webmail", "smtp", "pop", "imap", "mx", "ns1", "ns2", "dns", "git",
    "gitlab", "github", "jenkins", "jira", "confluence", "docker", "k8s",
    "cloud", "aws", "azure", "gcp", "monitoring", "grafana", "kibana",
]


# ─── ACTIONS ──────────────────────────────────────────────────────────────────

def parse_email_headers(raw_headers: str) -> dict:
    """Extract key fields from raw email headers."""
    msg = message_from_string(raw_headers + "\r\n\r\n")

    received_ips = []
    for r in msg.get_all("Received", []):
        ips = re.findall(r'\[(\d{1,3}(?:\.\d{1,3}){3})\]', r)
        received_ips.extend(ips)

    # Filter private IPs
    public_ips = []
    for ip in received_ips:
        try:
            addr = ipaddress.ip_address(ip)
            if not addr.is_private:
                public_ips.append(ip)
        except ValueError:
            pass

    auth_results = msg.get("Authentication-Results", "Not present")
    spf = "PASS" if "spf=pass" in auth_results.lower() else \
          "FAIL" if "spf=fail" in auth_results.lower() else "unknown"
    dkim = "PASS" if "dkim=pass" in auth_results.lower() else \
           "FAIL" if "dkim=fail" in auth_results.lower() else "unknown"
    dmarc = "PASS" if "dmarc=pass" in auth_results.lower() else \
            "FAIL" if "dmarc=fail" in auth_results.lower() else "unknown"

    return {
        "From": msg.get("From", "Not present"),
        "Reply-To": msg.get("Reply-To", "Not present"),
        "Subject": msg.get("Subject", "Not present"),
        "Date": msg.get("Date", "Not present"),
        "X-Originating-IP": msg.get("X-Originating-IP", "Not present"),
        "Public IPs from Received chain": ", ".join(public_ips) or "none found",
        "SPF": spf, "DKIM": dkim, "DMARC": dmarc,
        "Hops": str(len(msg.get_all("Received", []))),
    }


def ip_geolocate(ip: str) -> dict:
    if not REQUESTS_OK:
        return {"error": "requests not installed"}
    try:
        resp = requests.get(f"https://ipinfo.io/{ip}/json", timeout=10)
        if resp.status_code == 200:
            return resp.json()
        return {"error": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "No PTR record"


def whois_lookup(domain: str) -> dict:
    """Use socket to query WHOIS (port 43) on whois.iana.org."""
    if not DNS_OK:
        return {"error": "dnspython not installed"}
    try:
        # Find registrar's WHOIS server via IANA
        result = _raw_whois("whois.iana.org", domain)
        refer_match = re.search(r"refer:\s*(\S+)", result, re.IGNORECASE)
        if refer_match:
            whois_server = refer_match.group(1)
            result = _raw_whois(whois_server, domain)

        data = {}
        for line in result.splitlines():
            if ":" in line:
                key, _, val = line.partition(":")
                key = key.strip()
                val = val.strip()
                if key and val and key not in data:
                    data[key] = val
        return data or {"raw": result[:1000]}
    except Exception as e:
        return {"error": str(e)}


def _raw_whois(server: str, domain: str) -> str:
    with socket.create_connection((server, 43), timeout=10) as s:
        s.sendall(f"{domain}\r\n".encode())
        response = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            response += chunk
    return response.decode(errors="replace")


def check_dns_auth(domain: str) -> dict:
    if not DNS_OK:
        return {"error": "dnspython not installed"}
    results = {}
    # SPF
    try:
        spf = dns.resolver.resolve(domain, "TXT", lifetime=5)
        for r in spf:
            if "v=spf1" in str(r):
                results["SPF"] = str(r)
    except Exception:
        results["SPF"] = "not found"

    # DMARC
    try:
        dmarc = dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=5)
        results["DMARC"] = str(list(dmarc)[0])
    except Exception:
        results["DMARC"] = "not found"

    # MX
    try:
        mx = dns.resolver.resolve(domain, "MX", lifetime=5)
        results["MX"] = ", ".join(str(r.exchange) for r in mx)
    except Exception:
        results["MX"] = "not found"

    return results


def enumerate_subdomains(domain: str) -> list[str]:
    found = []
    console.print(f"\n[yellow]Brute-forcing {len(COMMON_SUBDOMAINS)} subdomains for {domain}...[/yellow]\n")
    import concurrent.futures

    def check_sub(sub):
        hostname = f"{sub}.{domain}"
        try:
            socket.getaddrinfo(hostname, None, socket.AF_INET)
            return hostname
        except socket.gaierror:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        futures = [ex.submit(check_sub, s) for s in COMMON_SUBDOMAINS]
        for f in concurrent.futures.as_completed(futures):
            result = f.result()
            if result:
                found.append(result)
                console.print(f"  [green]✓ {result}[/green]")
    return sorted(found)


# ─── MAIN MENU ────────────────────────────────────────────────────────────────

SAMPLE_EMAIL_HEADER = """From: "PayPal Security" <security@paypa1.com>
Reply-To: hacker@evil.ru
To: victim@example.com
Subject: Urgent: Your account has been suspended
Date: Thu, 09 May 2026 08:30:00 +0000
Received: from mail.evil.ru ([185.220.101.45]) by mx.example.com
Received: from localhost ([127.0.0.1]) by mail.evil.ru
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypa1.com; dkim=none; dmarc=fail
X-Spam-Score: 8.5
"""


def run():
    banner("OSINT", "Module 5 — Open Source Intelligence")

    while True:
        console.print(Panel(
            "\n".join([
                "[bold white]Select a lesson:[/bold white]",
                "",
                "[cyan]1[/cyan]  Email Header Analysis",
                "[cyan]2[/cyan]  IP Intelligence & Geolocation",
                "[cyan]3[/cyan]  WHOIS & Domain Intelligence",
                "[cyan]4[/cyan]  Google Dorking",
                "[cyan]5[/cyan]  Subdomain Discovery",
                "[cyan]0[/cyan]  Back to Main Menu",
            ]),
            title="[bold blue]OSINT[/bold blue]",
            border_style="blue",
        ))

        choice = Prompt.ask("[bold]Choice[/bold]", choices=["0","1","2","3","4","5"])
        if choice == "0":
            break

        lesson = LESSONS[choice]
        console.print(Panel(lesson["theory"],
                            title=f"[bold yellow]Theory: {lesson['title']}[/bold yellow]",
                            border_style="yellow"))
        input("\n  Press ENTER to run the practical exercise...")

        if lesson["action"] == "email_headers":
            console.print(Panel(SAMPLE_EMAIL_HEADER, title="Sample Phishing Email Headers", border_style="dim"))
            use_sample = Prompt.ask("Analyse sample phishing headers?", choices=["y", "n"], default="y")
            if use_sample == "y":
                raw = SAMPLE_EMAIL_HEADER
            else:
                console.print("[yellow]Paste raw email headers (end with a blank line):[/yellow]")
                lines = []
                while True:
                    line = input()
                    if not line:
                        break
                    lines.append(line)
                raw = "\n".join(lines)

            data = parse_email_headers(raw)
            t = Table(title="Email Header Analysis", box=box.ROUNDED)
            t.add_column("Field", style="cyan"); t.add_column("Value", style="yellow")
            for k, v in data.items():
                color = "red" if v in ("FAIL",) else "green" if v == "PASS" else "yellow"
                t.add_row(k, f"[{color}]{v}[/{color}]" if k in ("SPF","DKIM","DMARC") else v)
            console.print(t)
            if data.get("SPF") == "FAIL" or data.get("DMARC") == "FAIL":
                console.print("[bold red]⚠ This email failed authentication — likely SPOOFED/PHISHING![/bold red]")
            log("Email header analysis performed")

        elif lesson["action"] == "ip_intel":
            ip = Prompt.ask("IP address to investigate")
            try:
                addr = ipaddress.ip_address(ip)
                if addr.is_private:
                    console.print("[yellow]Note: Private IP — geolocation not applicable.[/yellow]")
            except ValueError:
                console.print("[red]Invalid IP address.[/red]")
                continue

            console.print(f"\n[yellow]Looking up {ip}...[/yellow]")
            rdns = reverse_dns(ip)
            geo = ip_geolocate(ip)

            t = Table(title=f"IP Intelligence: {ip}", box=box.ROUNDED)
            t.add_column("Field", style="cyan"); t.add_column("Value", style="yellow")
            t.add_row("Reverse DNS", rdns)
            for k, v in geo.items():
                if k not in ("readme",) and isinstance(v, str):
                    t.add_row(k.title(), v)
            console.print(t)

            report = f"IP Intel: {ip}\nDate: {datetime.now()}\nReverse DNS: {rdns}\n"
            report += "\n".join(f"{k}: {v}" for k, v in geo.items() if isinstance(v, str))
            path = save_report("osint_ip", report)
            console.print(f"\n[green]Report saved → {path}[/green]")
            log(f"IP intel: {ip}")

        elif lesson["action"] == "whois_intel":
            domain = Prompt.ask("Domain to WHOIS (e.g. example.com)")
            console.print(f"\n[yellow]WHOIS lookup for {domain}...[/yellow]")
            data = whois_lookup(domain)
            auth = check_dns_auth(domain)

            t = Table(title=f"WHOIS: {domain}", box=box.ROUNDED)
            t.add_column("Field", style="cyan"); t.add_column("Value", style="yellow")
            if "error" not in data:
                for k, v in list(data.items())[:20]:
                    t.add_row(k, v[:100])
            else:
                t.add_row("Error", data["error"])
            console.print(t)

            t2 = Table(title="Email Authentication Records", box=box.ROUNDED)
            t2.add_column("Record", style="cyan"); t2.add_column("Value", style="yellow")
            for k, v in auth.items():
                t2.add_row(k, v[:100])
            console.print(t2)
            log(f"WHOIS lookup: {domain}")

        elif lesson["action"] == "google_dorks":
            domain = Prompt.ask("Target domain (e.g. example.com)")
            console.print(Panel(
                "\n[bold yellow]Generated Google Dorks — copy and search manually:[/bold yellow]\n\n" +
                "\n\n".join(
                    f"[bold cyan]{cat}:[/bold cyan]\n" + "\n".join(f"  {d.format(domain=domain)}" for d in dorks)
                    for cat, dorks in DORK_TEMPLATES.items()
                ),
                title=f"Google Dorks for {domain}", border_style="yellow"
            ))
            report = f"Google Dorks: {domain}\nDate: {datetime.now()}\n\n"
            for cat, dorks in DORK_TEMPLATES.items():
                report += f"\n{cat}:\n" + "\n".join(f"  {d.format(domain=domain)}" for d in dorks) + "\n"
            path = save_report("osint_dorks", report)
            console.print(f"\n[green]Dork list saved → {path}[/green]")
            log(f"Google dorks generated for {domain}")

        elif lesson["action"] == "subdomain_enum":
            domain = Prompt.ask("Domain to enumerate (e.g. example.com)")
            found = enumerate_subdomains(domain)
            console.print(f"\n[green]{len(found)} subdomain(s) found.[/green]")
            if found:
                report = f"Subdomain Enum: {domain}\nDate: {datetime.now()}\n\n"
                report += "\n".join(f"  {s}" for s in found)
                path = save_report("osint_subdomains", report)
                console.print(f"[green]Report saved → {path}[/green]")
            log(f"Subdomain enumeration: {domain}")

        console.print("\n[dim]Press ENTER to continue...[/dim]")
        input()
