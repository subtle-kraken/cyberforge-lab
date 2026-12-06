"""
CyberForge Lab — Module 2: Web Application Security
Covers: HTTP headers analysis, directory brute-force, XSS detection,
        SQL injection detection, cookie security analysis.
"""

import re
import urllib.parse
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, IntPrompt
from rich import box

try:
    import requests
    from bs4 import BeautifulSoup
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False

from core.engine import log, save_report, banner, CFG

console = Console()

# ─── Payloads & wordlists ─────────────────────────────────────────────────────

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    '"><script>alert(1)</script>',
    "<img src=x onerror=alert(1)>",
    "';alert(1)//",
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
]

SQLI_PAYLOADS = [
    "'",
    "' OR '1'='1",
    "' OR '1'='1' --",
    "\" OR \"1\"=\"1",
    "1; DROP TABLE users--",
    "' UNION SELECT NULL--",
    "admin'--",
]

SQLI_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query(): query failed",
    "syntax error",
    "odbc drivers error",
    "ora-01756",
]

COMMON_DIRS = [
    "admin", "login", "wp-admin", "dashboard", "backup", "config",
    "api", "v1", "v2", "test", "dev", "staging", "uploads", "files",
    "static", "assets", "js", "css", "images", "img", ".git",
    "phpinfo.php", "robots.txt", "sitemap.xml", ".env", "README.md",
    "server-status", "console", "phpmyadmin", "manager", "secret",
]

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Protects against protocol downgrade attacks (HSTS)",
    "Content-Security-Policy": "Prevents XSS and data injection attacks",
    "X-Content-Type-Options": "Prevents MIME-type sniffing",
    "X-Frame-Options": "Prevents clickjacking",
    "Referrer-Policy": "Controls referrer information leakage",
    "Permissions-Policy": "Restricts browser feature access",
    "X-XSS-Protection": "Legacy XSS filter (older browsers)",
}

# ─── LESSONS ──────────────────────────────────────────────────────────────────

LESSONS = {
    "1": {
        "title": "HTTP Security Headers",
        "theory": """
[bold cyan]HTTP Security Headers[/bold cyan]
Modern browsers support security-related HTTP response headers that instruct them
how to behave. Missing or misconfigured headers are a top-10 OWASP finding.

[bold yellow]Critical Headers:[/bold yellow]
  [cyan]Strict-Transport-Security (HSTS)[/cyan]
    Forces browsers to use HTTPS only. Without it, users can be downgraded to HTTP.
  
  [cyan]Content-Security-Policy (CSP)[/cyan]
    Allowlist of trusted sources for scripts, styles, images. The primary XSS defence.
  
  [cyan]X-Content-Type-Options: nosniff[/cyan]
    Stops browsers from guessing MIME types — prevents polyglot file attacks.
  
  [cyan]X-Frame-Options: DENY | SAMEORIGIN[/cyan]
    Prevents the page from being iframed — core clickjacking defence.

[bold green]Exercise:[/bold green]
  We'll fetch response headers from a target and grade their security posture.
        """,
        "action": "header_check",
    },
    "2": {
        "title": "Directory & File Brute-Force",
        "theory": """
[bold cyan]Directory Brute-Force[/bold cyan]
Many web apps leave admin panels, backup files, and configuration documents
accessible at predictable paths. Brute-forcing common paths can reveal these.

[bold yellow]Tools of the Trade:[/bold yellow]
  • gobuster, dirb, feroxbuster, ffuf
  • Custom wordlists (SecLists project on GitHub)

[bold green]What to look for:[/bold green]
  200 OK  → File exists and is accessible
  301/302 → Redirect (may indicate admin panel)
  403     → Forbidden — file exists but server blocks access
  404     → Not found

[bold red]Legal Note:[/bold red]
  Only brute-force targets you are authorised to test.
        """,
        "action": "dir_bruteforce",
    },
    "3": {
        "title": "XSS Detection",
        "theory": """
[bold cyan]Cross-Site Scripting (XSS)[/bold cyan]
XSS is ranked in the OWASP Top 10. An attacker injects malicious scripts into
pages viewed by other users, enabling session hijacking, defacement, or
credential theft.

[bold yellow]Types:[/bold yellow]
  [cyan]Reflected XSS[/cyan]  — payload in URL, reflected immediately in response
  [cyan]Stored XSS[/cyan]     — payload stored in DB, shown to all future users
  [cyan]DOM XSS[/cyan]        — JavaScript reads attacker-controlled data from DOM

[bold yellow]Common Injection Points:[/bold yellow]
  • URL query parameters (?q=, ?search=, ?name=)
  • Form fields
  • HTTP headers (User-Agent, Referer)

[bold green]Defence:[/bold green]
  Output encoding, CSP, HTTPOnly cookies, input validation.
        """,
        "action": "xss_test",
    },
    "4": {
        "title": "SQL Injection Detection",
        "theory": """
[bold cyan]SQL Injection (SQLi)[/bold cyan]
SQL injection is the #1 critically-ranked vulnerability. An attacker inserts
SQL syntax into input fields to manipulate the database query.

[bold yellow]Attack Impact:[/bold yellow]
  • Bypass authentication (admin'-- )
  • Dump database contents (UNION SELECT)
  • Delete or alter data
  • Remote Code Execution (via INTO OUTFILE or xp_cmdshell)

[bold yellow]Detection Approach:[/bold yellow]
  Send payloads that cause SQL errors or change application behaviour.
  Error messages reveal DB type and query structure.

[bold green]Defence:[/bold green]
  Parameterised queries / prepared statements. NEVER string-concatenate SQL.
        """,
        "action": "sqli_test",
    },
    "5": {
        "title": "Cookie Security Analysis",
        "theory": """
[bold cyan]Cookie Security[/bold cyan]
Session cookies are the keys to a user's kingdom. Insecure cookie flags let
attackers steal or forge sessions.

[bold yellow]Critical Cookie Flags:[/bold yellow]
  [cyan]HttpOnly[/cyan]   — Blocks JavaScript access → mitigates XSS session theft
  [cyan]Secure[/cyan]     — Cookie only sent over HTTPS → prevents sniffing on HTTP
  [cyan]SameSite[/cyan]   — Controls cross-site requests → mitigates CSRF
               Strict > Lax > None (None requires Secure)

[bold yellow]OWASP Reference:[/bold yellow]
  Session Management Cheat Sheet, A07:2021 – Identification and Authentication Failures

[bold green]Exercise:[/bold green]
  We'll analyse cookies returned by a target and flag missing security attributes.
        """,
        "action": "cookie_check",
    },
}


# ─── ACTIONS ──────────────────────────────────────────────────────────────────

def _get(url: str, params: dict = None, timeout: int = 8) -> "requests.Response | None":
    if not REQUESTS_OK:
        console.print("[red]requests library not installed.[/red]")
        return None
    try:
        resp = requests.get(url, params=params, timeout=timeout,
                            headers={"User-Agent": "CyberForge-Lab/1.0"},
                            allow_redirects=True, verify=False)
        return resp
    except requests.exceptions.RequestException as e:
        console.print(f"[red]Request error: {e}[/red]")
        return None


def check_headers(url: str) -> dict:
    resp = _get(url)
    if not resp:
        return {}
    present = {}
    missing = {}
    for header, desc in SECURITY_HEADERS.items():
        val = resp.headers.get(header)
        if val:
            present[header] = val
        else:
            missing[header] = desc
    return {"present": present, "missing": missing, "status": resp.status_code,
            "server": resp.headers.get("Server", "hidden")}


def dir_bruteforce(base_url: str, wordlist: list[str] = None) -> list[dict]:
    if not REQUESTS_OK:
        return []
    wordlist = wordlist or COMMON_DIRS
    base_url = base_url.rstrip("/")
    found = []
    console.print(f"\n[yellow]Probing {len(wordlist)} paths on {base_url}...[/yellow]\n")
    for path in wordlist:
        url = f"{base_url}/{path}"
        try:
            resp = requests.get(url, timeout=5,
                                headers={"User-Agent": "CyberForge-Lab/1.0"},
                                allow_redirects=False, verify=False)
            status = resp.status_code
            if status in (200, 301, 302, 403, 401):
                color = {"200": "green", "301": "cyan", "302": "cyan",
                         "403": "yellow", "401": "yellow"}.get(str(status), "white")
                console.print(f"  [{color}]{status}[/{color}]  {url}")
                found.append({"url": url, "status": status})
        except requests.exceptions.RequestException:
            pass
    return found


def xss_test(url: str, param: str) -> list[dict]:
    if not REQUESTS_OK:
        return []
    results = []
    for payload in XSS_PAYLOADS:
        encoded = urllib.parse.quote(payload)
        test_url = f"{url}?{param}={encoded}"
        resp = _get(test_url)
        if resp and payload in resp.text:
            results.append({"payload": payload, "url": test_url, "reflected": True})
        else:
            results.append({"payload": payload, "url": test_url, "reflected": False})
    return results


def sqli_test(url: str, param: str) -> list[dict]:
    if not REQUESTS_OK:
        return []
    results = []
    baseline = _get(url, {param: "test"})
    baseline_len = len(baseline.text) if baseline else 0
    for payload in SQLI_PAYLOADS:
        resp = _get(url, {param: payload})
        if not resp:
            continue
        text_lower = resp.text.lower()
        error_hit = any(e in text_lower for e in SQLI_ERRORS)
        len_diff = abs(len(resp.text) - baseline_len)
        suspicious = error_hit or len_diff > 500
        results.append({
            "payload": payload,
            "status": resp.status_code,
            "sql_error": error_hit,
            "len_diff": len_diff,
            "suspicious": suspicious,
        })
    return results


def cookie_check(url: str) -> list[dict]:
    resp = _get(url)
    if not resp:
        return []
    findings = []
    for cookie in resp.cookies:
        issues = []
        if not cookie.has_nonstandard_attr("HttpOnly") and "httponly" not in str(cookie._rest).lower():
            issues.append("Missing HttpOnly")
        if not cookie.secure:
            issues.append("Missing Secure flag")
        samesite = cookie._rest.get("SameSite", "") if hasattr(cookie, "_rest") else ""
        if not samesite:
            issues.append("Missing SameSite")
        findings.append({
            "name": cookie.name,
            "value": cookie.value[:20] + "..." if len(cookie.value) > 20 else cookie.value,
            "secure": cookie.secure,
            "issues": issues,
        })
    return findings


# ─── UI HELPERS ───────────────────────────────────────────────────────────────

def show_header_results(url: str, data: dict) -> str:
    console.print(f"\n  [cyan]Status:[/cyan] {data.get('status')}  "
                  f"[cyan]Server:[/cyan] {data.get('server')}\n")

    if data.get("present"):
        t = Table(title="Present Headers ✓", box=box.SIMPLE, header_style="bold green")
        t.add_column("Header", style="green")
        t.add_column("Value", style="white")
        for h, v in data["present"].items():
            t.add_row(h, v[:80])
        console.print(t)

    if data.get("missing"):
        t = Table(title="Missing Headers ✗", box=box.SIMPLE, header_style="bold red")
        t.add_column("Header", style="red")
        t.add_column("Impact", style="yellow")
        for h, v in data["missing"].items():
            t.add_row(h, v)
        console.print(t)

    score = len(data.get("present", {}))
    total = len(SECURITY_HEADERS)
    grade = "A" if score == total else "B" if score >= 5 else "C" if score >= 3 else "F"
    console.print(f"\n  Security Grade: [bold {'green' if grade == 'A' else 'yellow' if grade in 'BC' else 'red'}]{grade}[/bold]  ({score}/{total} headers present)\n")

    report = f"Header Check: {url}\nDate: {datetime.now()}\nGrade: {grade} ({score}/{total})\n\n"
    report += "PRESENT:\n" + "\n".join(f"  {k}: {v}" for k, v in data.get("present", {}).items())
    report += "\n\nMISSING:\n" + "\n".join(f"  {k}" for k in data.get("missing", {}).keys())
    return report


# ─── MAIN MENU ────────────────────────────────────────────────────────────────

def run():
    banner("Web Security", "Module 2 — Web Application Vulnerabilities")

    while True:
        console.print(Panel(
            "\n".join([
                "[bold white]Select a lesson:[/bold white]",
                "",
                "[cyan]1[/cyan]  HTTP Security Headers",
                "[cyan]2[/cyan]  Directory & File Brute-Force",
                "[cyan]3[/cyan]  XSS Detection",
                "[cyan]4[/cyan]  SQL Injection Detection",
                "[cyan]5[/cyan]  Cookie Security Analysis",
                "[cyan]0[/cyan]  Back to Main Menu",
            ]),
            title="[bold blue]Web Security[/bold blue]",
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

        if lesson["action"] == "header_check":
            url = Prompt.ask("Target URL (e.g. https://example.com)")
            if not url.startswith("http"):
                url = "https://" + url
            data = check_headers(url)
            if data:
                report = show_header_results(url, data)
                path = save_report("web_headers", report)
                console.print(f"[green]Report saved → {path}[/green]")
                log(f"Header check on {url}")

        elif lesson["action"] == "dir_bruteforce":
            url = Prompt.ask("Target base URL (e.g. https://example.com)")
            if not url.startswith("http"):
                url = "https://" + url
            found = dir_bruteforce(url)
            console.print(f"\n[green]{len(found)} path(s) discovered.[/green]")
            if found:
                report = f"Dir Brute-Force: {url}\nDate: {datetime.now()}\n\n"
                report += "\n".join(f"  {r['status']}  {r['url']}" for r in found)
                path = save_report("web_dirbrute", report)
                console.print(f"[green]Report saved → {path}[/green]")

        elif lesson["action"] == "xss_test":
            url = Prompt.ask("Target URL (e.g. https://testphp.vulnweb.com/search.php)")
            param = Prompt.ask("Vulnerable parameter name (e.g. searchFor)", default="q")
            results = xss_test(url, param)
            t = Table(title="XSS Test Results", box=box.ROUNDED, header_style="bold magenta")
            t.add_column("Payload", style="cyan", no_wrap=False)
            t.add_column("Reflected", style="green")
            for r in results:
                t.add_row(r["payload"], "[bold green]YES ⚠[/bold green]" if r["reflected"] else "[dim]no[/dim]")
            console.print(t)
            hits = sum(1 for r in results if r["reflected"])
            if hits:
                console.print(f"\n[bold red]⚠  {hits} payload(s) reflected — potential XSS vulnerability![/bold red]")
            log(f"XSS test on {url} ?{param}")

        elif lesson["action"] == "sqli_test":
            url = Prompt.ask("Target URL (e.g. https://testphp.vulnweb.com/listproducts.php)")
            param = Prompt.ask("Parameter name (e.g. cat)", default="id")
            results = sqli_test(url, param)
            t = Table(title="SQLi Test Results", box=box.ROUNDED, header_style="bold magenta")
            t.add_column("Payload", style="cyan")
            t.add_column("Status")
            t.add_column("SQL Error", style="red")
            t.add_column("Suspicious", style="yellow")
            for r in results:
                t.add_row(r["payload"], str(r["status"]),
                          "YES" if r["sql_error"] else "no",
                          "[bold red]YES ⚠[/bold red]" if r["suspicious"] else "no")
            console.print(t)
            log(f"SQLi test on {url} ?{param}")

        elif lesson["action"] == "cookie_check":
            url = Prompt.ask("Target URL")
            if not url.startswith("http"):
                url = "https://" + url
            findings = cookie_check(url)
            if not findings:
                console.print("[yellow]No cookies found.[/yellow]")
            else:
                t = Table(title="Cookie Security Analysis", box=box.ROUNDED)
                t.add_column("Cookie", style="cyan")
                t.add_column("Secure", style="green")
                t.add_column("Issues", style="red")
                for f in findings:
                    t.add_row(f["name"], "✓" if f["secure"] else "✗",
                              "\n".join(f["issues"]) if f["issues"] else "[green]None[/green]")
                console.print(t)
            log(f"Cookie check on {url}")

        console.print("\n[dim]Press ENTER to continue...[/dim]")
        input()
