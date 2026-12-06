"""
CyberForge Lab — Module 1: Network Reconnaissance & Scanning
Covers: port scanning, banner grabbing, ping sweep, ARP discovery, traceroute.
"""

import socket
import subprocess
import platform
import ipaddress
import concurrent.futures
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, IntPrompt
from rich import box

try:
    import dns.resolver
    DNS_OK = True
except ImportError:
    DNS_OK = False

from core.engine import log, save_report, banner, CFG

console = Console()

# ─── LESSONS ──────────────────────────────────────────────────────────────────

LESSONS = {
    "1": {
        "title": "Port Scanning",
        "theory": """
[bold cyan]What is Port Scanning?[/bold cyan]
A port scanner probes a server or host for open ports. Open ports indicate running 
services — each service is a potential attack surface.

[bold yellow]Key Concepts:[/bold yellow]
  • TCP/IP ports range from 0–65535
  • Well-known ports: 0–1023 (HTTP=80, HTTPS=443, SSH=22, FTP=21)
  • SYN scan (half-open): stealthier, sends SYN, waits for SYN-ACK
  • Full connect scan: completes TCP handshake — noisier but reliable

[bold green]Real-world Use:[/bold green]
  Penetration testers use port scans to map a target's attack surface before
  attempting exploitation. Defenders use them to audit their own exposure.

[bold red]Legal Note:[/bold red]
  Only scan hosts you own or have explicit written permission to test.
        """,
        "action": "port_scan",
    },
    "2": {
        "title": "Banner Grabbing",
        "theory": """
[bold cyan]What is Banner Grabbing?[/bold cyan]
Many services announce themselves by sending a "banner" — a short message
containing software name and version — when a client connects.

[bold yellow]Why It Matters:[/bold yellow]
  • Reveals software versions → lookup CVEs
  • Reveals OS hints
  • Common targets: FTP (21), SSH (22), SMTP (25), HTTP (80)

[bold green]Defensive Tip:[/bold green]
  Suppress or falsify banners to slow down attackers (security-through-obscurity,
  not a replacement for patching).
        """,
        "action": "banner_grab",
    },
    "3": {
        "title": "Ping Sweep",
        "theory": """
[bold cyan]What is a Ping Sweep?[/bold cyan]
A ping sweep sends ICMP echo-request packets to a range of IP addresses to
discover which hosts are online — the first step of network reconnaissance.

[bold yellow]Tools of the Trade:[/bold yellow]
  • fping, nmap -sn, masscan
  • Many networks block ICMP; combine with TCP/UDP probes

[bold green]Defensive Tip:[/bold green]
  Blocking ICMP at the perimeter slows sweeps but can break legitimate diagnostics.
  Better: detect sweep patterns in IDS/SIEM logs.
        """,
        "action": "ping_sweep",
    },
    "4": {
        "title": "DNS Enumeration",
        "theory": """
[bold cyan]What is DNS Enumeration?[/bold cyan]
DNS enumeration extracts information from the Domain Name System: subdomains,
mail servers (MX), name servers (NS), and text records (TXT — often holds 
SPF/DMARC policies or verification tokens).

[bold yellow]Record Types:[/bold yellow]
  A    → IPv4 address
  AAAA → IPv6 address
  MX   → Mail exchange
  NS   → Name server
  TXT  → Free-form text
  CNAME→ Alias to another hostname

[bold green]Real-world Use:[/bold green]
  Bug bounty hunters enumerate subdomains to find forgotten dev/staging servers
  that may lack hardening.
        """,
        "action": "dns_enum",
    },
}


# ─── ACTIONS ──────────────────────────────────────────────────────────────────

def port_scan(target: str, port_range: tuple[int, int] = (1, 1024)) -> list[dict]:
    """Thread-pool TCP connect scan. Returns list of open port dicts."""
    start, end = port_range
    open_ports = []

    def check_port(port):
        try:
            with socket.create_connection((target, port), timeout=0.5):
                try:
                    service = socket.getservbyport(port)
                except OSError:
                    service = "unknown"
                return {"port": port, "state": "open", "service": service}
        except (ConnectionRefusedError, OSError, TimeoutError):
            return None

    console.print(f"\n[yellow]Scanning {target} ports {start}–{end}...[/yellow]")
    with concurrent.futures.ThreadPoolExecutor(max_workers=200) as ex:
        futures = {ex.submit(check_port, p): p for p in range(start, end + 1)}
        for f in concurrent.futures.as_completed(futures):
            result = f.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda x: x["port"])
    return open_ports


def banner_grab(target: str, port: int, timeout: float = 3.0) -> str:
    """Attempt to retrieve a service banner."""
    try:
        with socket.create_connection((target, port), timeout=timeout) as s:
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = s.recv(1024).decode(errors="replace").strip()
            return data
    except Exception as e:
        return f"[Error] {e}"


def ping_host(host: str) -> bool:
    """Return True if host responds to ping."""
    param = "-n" if platform.system().lower() == "windows" else "-c"
    cmd = ["ping", param, "1", "-w", "500", host] if platform.system().lower() == "windows" else \
          ["ping", param, "1", "-W", "1", host]
    result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return result.returncode == 0


def ping_sweep(network_cidr: str) -> list[str]:
    """Ping all hosts in a CIDR range. Returns list of alive IPs."""
    try:
        net = ipaddress.ip_network(network_cidr, strict=False)
    except ValueError as e:
        console.print(f"[red]Invalid network: {e}[/red]")
        return []

    hosts = list(net.hosts())
    if len(hosts) > 512:
        console.print("[red]Range too large (max /23). Narrow your CIDR.[/red]")
        return []

    alive = []
    console.print(f"\n[yellow]Sweeping {len(hosts)} hosts in {network_cidr}...[/yellow]")
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as ex:
        futures = {ex.submit(ping_host, str(h)): str(h) for h in hosts}
        for f in concurrent.futures.as_completed(futures):
            if f.result():
                ip = futures[f]
                alive.append(ip)
                console.print(f"  [green]✓ {ip} is ALIVE[/green]")

    return sorted(alive)


def dns_enum(domain: str) -> dict:
    """Enumerate common DNS record types for a domain."""
    if not DNS_OK:
        return {"error": "dnspython not installed. Run: pip install dnspython"}

    results = {}
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=5)
            results[rtype] = [str(r) for r in answers]
        except Exception:
            results[rtype] = []
    return results


# ─── UI HELPERS ───────────────────────────────────────────────────────────────

def show_port_results(target: str, open_ports: list[dict]) -> str:
    table = Table(title=f"Port Scan Results — {target}", box=box.ROUNDED,
                  header_style="bold magenta")
    table.add_column("Port", style="cyan", justify="right")
    table.add_column("State", style="green")
    table.add_column("Service", style="yellow")
    for p in open_ports:
        table.add_row(str(p["port"]), p["state"], p["service"])
    console.print(table)

    report = f"Port Scan: {target}\nDate: {datetime.now()}\n\n"
    report += "\n".join(f"  {p['port']}/tcp  {p['state']}  {p['service']}" for p in open_ports)
    return report


def show_dns_results(domain: str, results: dict) -> str:
    table = Table(title=f"DNS Enumeration — {domain}", box=box.ROUNDED,
                  header_style="bold magenta")
    table.add_column("Record", style="cyan")
    table.add_column("Values", style="yellow")
    for rtype, vals in results.items():
        table.add_row(rtype, "\n".join(vals) if vals else "[dim]none[/dim]")
    console.print(table)

    report = f"DNS Enumeration: {domain}\nDate: {datetime.now()}\n\n"
    report += "\n".join(f"  {k}: {', '.join(v) if v else 'none'}" for k, v in results.items())
    return report


# ─── MAIN MENU ────────────────────────────────────────────────────────────────

def run():
    banner("Network Recon", "Module 1 — Reconnaissance & Scanning")

    while True:
        console.print(Panel(
            "\n".join([
                "[bold white]Select a lesson:[/bold white]",
                "",
                "[cyan]1[/cyan]  Port Scanning",
                "[cyan]2[/cyan]  Banner Grabbing",
                "[cyan]3[/cyan]  Ping Sweep",
                "[cyan]4[/cyan]  DNS Enumeration",
                "[cyan]0[/cyan]  Back to Main Menu",
            ]),
            title="[bold blue]Network Recon[/bold blue]",
            border_style="blue",
        ))

        choice = Prompt.ask("[bold]Choice[/bold]", choices=["0", "1", "2", "3", "4"])
        if choice == "0":
            break

        lesson = LESSONS[choice]
        console.print(Panel(lesson["theory"], title=f"[bold yellow]Theory: {lesson['title']}[/bold yellow]",
                            border_style="yellow"))
        input("\n  Press ENTER to run the practical exercise...")

        if lesson["action"] == "port_scan":
            target = Prompt.ask("Target hostname or IP (e.g. scanme.nmap.org)")
            start = IntPrompt.ask("Start port", default=1)
            end = IntPrompt.ask("End port", default=1024)
            if CFG.get("safe_mode") and end - start > 10000:
                console.print("[red]Safe mode: max 10,000 ports per scan.[/red]")
                end = start + 10000
            open_ports = port_scan(target, (start, end))
            if open_ports:
                report = show_port_results(target, open_ports)
                path = save_report("network_portscan", report)
                console.print(f"\n[green]Report saved → {path}[/green]")
                log(f"Port scan on {target}: {len(open_ports)} open ports found.")
            else:
                console.print("[yellow]No open ports found in range.[/yellow]")

        elif lesson["action"] == "banner_grab":
            target = Prompt.ask("Target hostname or IP")
            port = IntPrompt.ask("Port to grab banner from", default=80)
            console.print(f"\n[yellow]Grabbing banner from {target}:{port}...[/yellow]")
            banner_text = banner_grab(target, port)
            console.print(Panel(banner_text or "[dim]Empty response[/dim]",
                                title="[bold cyan]Banner[/bold cyan]", border_style="cyan"))
            log(f"Banner grab on {target}:{port}")

        elif lesson["action"] == "ping_sweep":
            cidr = Prompt.ask("Network CIDR (e.g. 192.168.1.0/24)")
            alive = ping_sweep(cidr)
            console.print(f"\n[green]{len(alive)} host(s) alive.[/green]")
            if alive:
                report = f"Ping sweep: {cidr}\nDate: {datetime.now()}\n\nAlive hosts:\n"
                report += "\n".join(f"  {ip}" for ip in alive)
                path = save_report("network_pingsweep", report)
                console.print(f"[green]Report saved → {path}[/green]")

        elif lesson["action"] == "dns_enum":
            domain = Prompt.ask("Domain to enumerate (e.g. example.com)")
            results = dns_enum(domain)
            report = show_dns_results(domain, results)
            path = save_report("network_dns", report)
            console.print(f"\n[green]Report saved → {path}[/green]")
            log(f"DNS enumeration on {domain}")

        console.print("\n[dim]Press ENTER to continue...[/dim]")
        input()
