#!/usr/bin/env python3
"""
CyberForge Lab — Main Launcher
Professional hands-on cybersecurity training lab.
"""

import sys
import os
import json
from pathlib import Path
from datetime import datetime

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).parent))

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.prompt import Prompt
    from rich.columns import Columns
    from rich import box
    import pyfiglet
except ImportError:
    print("ERROR: Required packages not installed.")
    print("Run: pip install -r requirements.txt")
    sys.exit(1)

from core.engine import load_config, log, banner, timestamp, BASE_DIR, REPORT_DIR

console = Console()
CFG = load_config()

# ─── Progress / completion tracking ───────────────────────────────────────────

PROGRESS_FILE = BASE_DIR / "logs" / "progress.json"


def load_progress() -> dict:
    if PROGRESS_FILE.exists():
        try:
            return json.loads(PROGRESS_FILE.read_text())
        except Exception:
            pass
    return {
        "completed_modules": [],
        "total_sessions": 0,
        "first_run": timestamp(),
        "last_run": timestamp(),
        "reports_generated": 0,
    }


def save_progress(data: dict) -> None:
    data["last_run"] = timestamp()
    PROGRESS_FILE.write_text(json.dumps(data, indent=2))


# ─── Module registry ──────────────────────────────────────────────────────────

MODULES = {
    "1": {
        "name": "Network Reconnaissance",
        "description": "Port scanning, banner grabbing, ping sweep, DNS enumeration",
        "icon": "🔍",
        "difficulty": "Beginner",
        "skills": ["TCP/IP", "DNS", "Nmap concepts", "Network mapping"],
        "module": "modules.network_recon",
    },
    "2": {
        "name": "Web Application Security",
        "description": "HTTP headers, XSS, SQL injection, directory brute-force, cookie analysis",
        "icon": "🌐",
        "difficulty": "Intermediate",
        "skills": ["OWASP Top 10", "XSS", "SQLi", "Security Headers"],
        "module": "modules.web_security",
    },
    "3": {
        "name": "Cryptography",
        "description": "AES, RSA, hashing, TLS certificates, classical ciphers",
        "icon": "🔐",
        "difficulty": "Intermediate",
        "skills": ["AES-256", "RSA", "SHA-256", "TLS/SSL", "Key management"],
        "module": "modules.cryptography_lab",
    },
    "4": {
        "name": "Digital Forensics",
        "description": "File metadata, hash verification, magic bytes, steganography, log analysis",
        "icon": "🔬",
        "difficulty": "Intermediate",
        "skills": ["Chain of custody", "File carving", "Timeline analysis", "Steganalysis"],
        "module": "modules.forensics_lab",
    },
    "5": {
        "name": "OSINT",
        "description": "Email header analysis, IP intel, WHOIS, Google dorking, subdomain discovery",
        "icon": "🕵️",
        "difficulty": "Beginner",
        "skills": ["Reconnaissance", "Passive information gathering", "Threat intelligence"],
        "module": "modules.osint_lab",
    },
    "6": {
        "name": "Password Security",
        "description": "Strength analysis, dictionary attacks, breach check (HIBP), MFA, password generation",
        "icon": "🛡️",
        "difficulty": "Beginner",
        "skills": ["Password entropy", "Hashing", "MFA/TOTP", "Credential hygiene"],
        "module": "modules.password_lab",
    },
    "7": {
        "name": "Penetration Testing",
        "description": "Full pentest lifecycle: scoping, passive recon, active scanning, vuln enumeration, exploitation, post-ex, reporting",
        "icon": "⚡",
        "difficulty": "Advanced",
        "skills": ["Pentest methodology", "CVE analysis", "Exploitation", "Report writing"],
        "module": "modules.pentest_lab",
    },
    "8": {
        "name": "AI Red Teaming",
        "description": "Prompt injection (direct & indirect), system prompt leakage, tool abuse, LLM output attacks, layered defenses",
        "icon": "🤖",
        "difficulty": "Advanced",
        "skills": ["Prompt injection", "OWASP LLM Top 10", "MITRE ATLAS", "LLM output handling"],
        "module": "modules.ai_redteam",
    },
}

DIFFICULTY_COLOR = {
    "Beginner": "green",
    "Intermediate": "yellow",
    "Advanced": "red",
}

# ─── WELCOME SCREEN ───────────────────────────────────────────────────────────

def show_welcome(progress: dict) -> None:
    art = pyfiglet.figlet_format("CyberForge", font="slant")
    console.print(f"\n[bold cyan]{art}[/bold cyan]")
    console.print(Panel(
        f"[bold white]Professional Cybersecurity Training Lab[/bold white]  v{CFG['version']}\n\n"
        "[dim]Hands-on labs covering: Network Recon • Web Security • Cryptography\n"
        "Digital Forensics • OSINT • Password Security • Pentesting • AI Red Teaming[/dim]\n\n"
        f"[cyan]Sessions:[/cyan] {progress['total_sessions']}  "
        f"[cyan]Modules completed:[/cyan] {len(progress['completed_modules'])}/{len(MODULES)}  "
        f"[cyan]Reports:[/cyan] {progress['reports_generated']}",
        border_style="bright_blue", padding=(1, 4)
    ))


def show_module_menu(progress: dict) -> None:
    table = Table(
        title="[bold white]Available Modules[/bold white]",
        box=box.ROUNDED,
        header_style="bold magenta",
        show_lines=True,
        expand=True,
    )
    table.add_column("#", style="bold cyan", width=3)
    table.add_column("Module", style="bold white", min_width=28)
    table.add_column("Difficulty", justify="center", width=14)
    table.add_column("Key Skills", style="dim")
    table.add_column("Status", justify="center", width=10)

    for num, mod in MODULES.items():
        done = num in progress["completed_modules"]
        diff_color = DIFFICULTY_COLOR.get(mod["difficulty"], "white")
        table.add_row(
            num,
            f"{mod['icon']}  {mod['name']}\n[dim]{mod['description']}[/dim]",
            f"[{diff_color}]{mod['difficulty']}[/{diff_color}]",
            ", ".join(mod["skills"][:3]),
            "[green]✓ Done[/green]" if done else "[dim]○[/dim]",
        )

    console.print(table)
    console.print(Panel(
        "[cyan]8[/cyan]   View saved reports\n"
        "[cyan]9[/cyan]   Lab settings\n"
        "[cyan]10[/cyan]  About & Learning Path\n"
        "[cyan]0[/cyan]   Exit",
        title="[bold]Other Options[/bold]", border_style="dim", width=44
    ))


def show_reports() -> None:
    reports = sorted(REPORT_DIR.glob("*.txt"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not reports:
        console.print("[yellow]No reports saved yet.[/yellow]")
        return
    t = Table(title="Saved Reports", box=box.SIMPLE)
    t.add_column("#", width=4); t.add_column("File"); t.add_column("Size"); t.add_column("Date")
    for i, r in enumerate(reports[:20], 1):
        stat = r.stat()
        t.add_row(str(i), r.name, f"{stat.st_size} B",
                  datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"))
    console.print(t)
    choice = Prompt.ask("View a report? Enter # or press ENTER to skip", default="")
    if choice.isdigit() and 1 <= int(choice) <= len(reports):
        content = reports[int(choice)-1].read_text()
        console.print(Panel(content[:3000], title=reports[int(choice)-1].name, border_style="cyan"))


def show_settings() -> None:
    console.print(Panel(
        f"[cyan]Lab Name:[/cyan]   {CFG['lab_name']}\n"
        f"[cyan]Version:[/cyan]    {CFG['version']}\n"
        f"[cyan]Safe Mode:[/cyan]  {'[green]ON[/green]' if CFG['safe_mode'] else '[red]OFF[/red]'}\n"
        f"  (Safe mode limits scan port ranges and enforces ethical boundaries)\n"
        f"[cyan]CTF Mode:[/cyan]   {'[green]ON[/green]' if CFG['ctf_mode'] else '[dim]off[/dim]'}\n"
        f"[cyan]Log File:[/cyan]   {CFG['log_file']}\n"
        f"[cyan]Reports:[/cyan]    {REPORT_DIR}",
        title="[bold]Lab Settings[/bold]", border_style="blue"
    ))


def show_about() -> None:
    console.print(Panel(
        """[bold cyan]CyberForge Lab — Learning Path[/bold cyan]

[bold yellow]Recommended Order for Beginners:[/bold yellow]
  1. Password Security    — fundamentals everyone needs
  2. OSINT                — passive recon, no special tools needed
  3. Network Recon        — start active scanning
  4. Web Security         — OWASP Top 10 in practice
  5. Cryptography         — understanding the math behind security
  6. Digital Forensics    — incident response and evidence handling
  7. Penetration Testing  — tie everything together in a full engagement
  8. AI Red Teaming       — attack and defend LLM applications

[bold yellow]Certifications This Lab Prepares For:[/bold yellow]
  • CompTIA Security+
  • CEH (Certified Ethical Hacker)
  • eJPT (eLearnSecurity Junior Penetration Tester)
  • OSCP (Offensive Security Certified Professional) — beginner modules
  • Google Cybersecurity Certificate

[bold yellow]Practice Environments:[/bold yellow]
  • TryHackMe.com — guided labs, beginner-friendly
  • HackTheBox.com — CTF-style vulnerable machines
  • DVWA (Damn Vulnerable Web App) — local web vuln lab
  • VulnHub — downloadable vulnerable VMs
  • PentesterLab — web security focused

[bold green]Ethical Hacking Principles:[/bold green]
  Always obtain written permission before testing any system you don't own.
  Unauthorised access is a criminal offence in most jurisdictions.
  This lab uses only safe, controlled, or offline targets.
        """,
        title="[bold]About & Learning Path[/bold]", border_style="blue"
    ))


# ─── MAIN LOOP ────────────────────────────────────────────────────────────────

def run_module(key: str, progress: dict) -> None:
    mod_info = MODULES[key]
    import importlib
    try:
        module = importlib.import_module(mod_info["module"])
        module.run()
        if key not in progress["completed_modules"]:
            progress["completed_modules"].append(key)
        progress["reports_generated"] = len(list(REPORT_DIR.glob("*.txt")))
        save_progress(progress)
        log(f"Module {key} ({mod_info['name']}) completed")
    except KeyboardInterrupt:
        console.print("\n[yellow]Module interrupted. Returning to main menu.[/yellow]")
    except Exception as e:
        console.print(f"\n[red]Error in module: {e}[/red]")
        import traceback
        console.print(f"[dim]{traceback.format_exc()}[/dim]")


def main() -> None:
    progress = load_progress()
    progress["total_sessions"] += 1
    save_progress(progress)
    log(f"Session started — session #{progress['total_sessions']}")

    valid_choices = list(MODULES.keys()) + ["0", "9", "10", "11"]

    try:
        while True:
            console.clear()
            show_welcome(progress)
            show_module_menu(progress)

            choice = Prompt.ask("\n[bold cyan]Select a module[/bold cyan]",
                                choices=valid_choices)

            if choice == "0":
                console.print("\n[bold cyan]Stay curious. Stay ethical. Keep learning.[/bold cyan]\n")
                log("Session ended")
                break
            elif choice == "9":
                show_reports()
                input("\nPress ENTER to continue...")
            elif choice == "10":
                show_settings()
                input("\nPress ENTER to continue...")
            elif choice == "11":
                show_about()
                input("\nPress ENTER to continue...")
            elif choice in MODULES:
                run_module(choice, progress)

    except KeyboardInterrupt:
        console.print("\n\n[bold cyan]Goodbye![/bold cyan]\n")
        log("Session ended via KeyboardInterrupt")


if __name__ == "__main__":
    main()
