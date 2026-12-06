"""
CyberForge Lab — Module 4: Digital Forensics
Covers: file metadata, hash verification, steganography detection,
        log analysis, file signature (magic bytes) analysis.
"""

import os
import sys
import hashlib
import mimetypes
import struct
from pathlib import Path
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt
from rich import box

from core.engine import log, save_report, banner, hash_file

console = Console()

# ─── File signature (magic bytes) database ────────────────────────────────────

MAGIC_SIGNATURES = {
    b"\xff\xd8\xff": "JPEG Image",
    b"\x89PNG\r\n\x1a\n": "PNG Image",
    b"GIF87a": "GIF Image (87a)",
    b"GIF89a": "GIF Image (89a)",
    b"%PDF": "PDF Document",
    b"PK\x03\x04": "ZIP Archive (or DOCX/XLSX/PPTX)",
    b"PK\x05\x06": "ZIP Archive (empty)",
    b"\x1f\x8b": "GZIP Archive",
    b"BZh": "BZIP2 Archive",
    b"Rar!\x1a\x07": "RAR Archive",
    b"\x7fELF": "ELF Executable (Linux)",
    b"MZ": "PE Executable (Windows .exe/.dll)",
    b"\xca\xfe\xba\xbe": "Mach-O Executable (macOS)",
    b"OggS": "OGG Audio",
    b"fLaC": "FLAC Audio",
    b"ID3": "MP3 Audio (ID3 tag)",
    b"\xff\xfb": "MP3 Audio",
    b"RIFF": "WAV/AVI (RIFF format)",
    b"\x00\x00\x01\xba": "MPEG Video",
    b"\x00\x00\x01\xb3": "MPEG Video Stream",
    b"SQLite format 3": "SQLite Database",
    b"-----BEGIN": "PEM Certificate/Key",
    b"<?xml": "XML Document",
    b"<!DOCTYPE": "HTML Document",
    b"<html": "HTML Document",
    b"{": "Possible JSON",
}

# ─── LESSONS ──────────────────────────────────────────────────────────────────

LESSONS = {
    "1": {
        "title": "File Metadata & Timestamps",
        "theory": """
[bold cyan]File Metadata in Forensics[/bold cyan]
Every file carries metadata — data about the data. Forensic investigators
use metadata to reconstruct timelines of activity.

[bold yellow]Key Timestamps (MAC times):[/bold yellow]
  [cyan]mtime[/cyan] — Modified: last time content changed
  [cyan]atime[/cyan] — Accessed: last time file was read
  [cyan]ctime[/cyan] — Changed: last metadata change (Unix) / Created (Windows)

[bold yellow]Forensic Caution:[/bold yellow]
  Timestamps can be forged (timestomping). Anti-forensic tools deliberately
  alter MAC times to confuse investigators.

[bold yellow]Hidden Metadata:[/bold yellow]
  • EXIF data in images (GPS coordinates, camera model, date taken)
  • Author fields in Office documents
  • PDF creation software/author
  These have exposed criminals and whistleblowers alike.

[bold green]Tools:[/bold green]
  exiftool, stat, file, Autopsy, The Sleuth Kit
        """,
        "action": "file_metadata",
    },
    "2": {
        "title": "File Integrity & Hash Verification",
        "theory": """
[bold cyan]Hash-Based Integrity Verification[/bold cyan]
Cryptographic hashes provide a tamper-evident fingerprint for files.
Even a 1-bit change produces a completely different hash (avalanche effect).

[bold yellow]Forensic Use Cases:[/bold yellow]
  • Verify evidence wasn't altered since collection
  • Match files against known-bad hash databases (NSRL, VirusTotal)
  • Validate downloaded software signatures

[bold yellow]Chain of Custody:[/bold yellow]
  Hash the evidence at collection time. Hash again before examination.
  If hashes match — integrity maintained. If not — evidence may be compromised.

[bold green]Standard Practice:[/bold green]
  Hash with BOTH MD5 (legacy) AND SHA-256. MD5 for legacy tool compatibility;
  SHA-256 for actual integrity assurance.
        """,
        "action": "hash_verify",
    },
    "3": {
        "title": "File Signature Analysis (Magic Bytes)",
        "theory": """
[bold cyan]File Signatures — Magic Bytes[/bold cyan]
Operating systems use file extensions to identify file types, but these are
trivially changed. The true identity of a file lies in its magic bytes —
specific byte sequences at fixed offsets within the file.

[bold yellow]Forensic Significance:[/bold yellow]
  Attackers rename malware to .txt or .jpg to evade detection.
  File carving tools (Foremost, Scalpel) recover files from raw disk
  images by scanning for magic byte signatures.

[bold yellow]Common Mismatch Attacks:[/bold yellow]
  • .exe renamed to .pdf — file runs when opened
  • Polyglot files — valid as multiple formats simultaneously
  • Steganography — data hidden within valid image files

[bold green]Tools:[/bold green]
  file (Unix), TrID, ExifTool, Foremost, Binwalk
        """,
        "action": "magic_bytes",
    },
    "4": {
        "title": "Steganography Detection",
        "theory": """
[bold cyan]Steganography — Hidden in Plain Sight[/bold cyan]
Steganography conceals secret data within ordinary files (images, audio, text)
without visibly altering the carrier. Unlike cryptography (scrambles content),
steganography hides the existence of a message.

[bold yellow]Common Techniques:[/bold yellow]
  [cyan]LSB (Least Significant Bit)[/cyan] — replaces lowest bit of pixel values
    with message bits. Imperceptible to human eye; changes image statistics.
  
  [cyan]DCT coefficient manipulation[/cyan] — modifies JPEG compression coefficients
  
  [cyan]Metadata embedding[/cyan] — hides data in EXIF, comment fields

[bold yellow]Detection (Steganalysis):[/bold yellow]
  • Statistical analysis — chi-square test on pixel LSBs
  • Visual inspection of LSB plane
  • File size anomalies (larger than expected)
  • Known-cover comparison

[bold green]Tools:[/bold green]
  StegDetect, zsteg, stegoveritas, binwalk, steghide
        """,
        "action": "stego_detect",
    },
    "5": {
        "title": "Log Analysis",
        "theory": """
[bold cyan]Log Analysis in Incident Response[/bold cyan]
Logs are the forensic trail of digital activity. Skilled analysts extract
attack timelines, attacker IPs, and compromised accounts from log data.

[bold yellow]Key Log Sources:[/bold yellow]
  Web servers    → Apache access.log, nginx access.log
  Auth logs      → /var/log/auth.log, Windows Security Event Log
  System logs    → /var/log/syslog, Windows System Event Log
  Firewall logs  → iptables, pfSense, Palo Alto
  DNS logs       → Detect C2 beacon domains, DNS tunnelling

[bold yellow]Attack Patterns to Look For:[/bold yellow]
  • High request rate from single IP → scanning/brute-force
  • 404 storms → directory enumeration
  • Weird User-Agents → automated tools
  • After-hours logins → account compromise
  • Lateral movement → unusual internal connections

[bold green]SIEM Tools:[/bold green]
  Splunk, Elastic SIEM, Wazuh, Graylog
        """,
        "action": "log_analysis",
    },
}


# ─── ACTIONS ──────────────────────────────────────────────────────────────────

def get_file_metadata(filepath: str) -> dict:
    p = Path(filepath)
    if not p.exists():
        return {"error": "File not found"}
    stat = p.stat()
    mime, _ = mimetypes.guess_type(str(p))
    return {
        "path": str(p.resolve()),
        "size_bytes": stat.st_size,
        "size_human": _human_size(stat.st_size),
        "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        "accessed": datetime.fromtimestamp(stat.st_atime).isoformat(),
        "created": datetime.fromtimestamp(stat.st_ctime).isoformat(),
        "permissions": oct(stat.st_mode),
        "mime_by_extension": mime or "unknown",
        "extension": p.suffix.lower(),
    }


def _human_size(size: int) -> str:
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


def detect_magic_bytes(filepath: str) -> dict:
    p = Path(filepath)
    if not p.exists():
        return {"error": "File not found"}
    with open(p, "rb") as f:
        header = f.read(256)

    detected = []
    for sig, name in MAGIC_SIGNATURES.items():
        if header[:len(sig)] == sig:
            detected.append(name)

    extension = p.suffix.lower()
    mime_by_ext, _ = mimetypes.guess_type(str(p))

    return {
        "detected_type": detected[0] if detected else "Unknown",
        "all_matches": detected,
        "extension": extension,
        "header_hex": header[:16].hex(),
        "header_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in header[:16]),
        "mismatch_warning": len(detected) > 0 and extension not in _ext_for_type(detected[0]),
    }


def _ext_for_type(typename: str) -> list:
    mapping = {
        "JPEG Image": [".jpg", ".jpeg"],
        "PNG Image": [".png"],
        "GIF Image (87a)": [".gif"], "GIF Image (89a)": [".gif"],
        "PDF Document": [".pdf"],
        "ZIP Archive (or DOCX/XLSX/PPTX)": [".zip", ".docx", ".xlsx", ".pptx", ".jar"],
        "ELF Executable (Linux)": [".elf", ""],
        "PE Executable (Windows .exe/.dll)": [".exe", ".dll", ".sys"],
        "SQLite Database": [".db", ".sqlite", ".sqlite3"],
    }
    return mapping.get(typename, [])


def compute_all_hashes(filepath: str) -> dict:
    algorithms = ["md5", "sha1", "sha256", "sha512"]
    results = {}
    for algo in algorithms:
        try:
            results[algo] = hash_file(filepath, algo)
        except Exception as e:
            results[algo] = f"Error: {e}"
    return results


def detect_lsb_anomaly(filepath: str) -> dict:
    """Simple LSB statistical check on image files."""
    try:
        from PIL import Image
        import numpy as np
        img = Image.open(filepath).convert("RGB")
        arr = list(img.getdata())
        lsbs = [pixel[0] & 1 for pixel in arr]  # Red channel LSBs
        ones = sum(lsbs)
        total = len(lsbs)
        ratio = ones / total if total else 0
        # Natural images have ~50% LSB ones; steganography can skew this
        suspicious = abs(ratio - 0.5) < 0.01  # Too perfect → stego
        return {
            "total_pixels": total,
            "lsb_ones_ratio": round(ratio, 4),
            "expected_ratio": 0.5,
            "suspicious": suspicious,
            "note": "Ratio very close to 0.5 may indicate LSB steganography" if suspicious else "Looks natural",
        }
    except ImportError:
        return {"error": "Pillow (PIL) not installed"}
    except Exception as e:
        return {"error": str(e)}


def analyze_log_sample(log_text: str) -> dict:
    """Analyse a sample of Apache/nginx access log text."""
    lines = [l.strip() for l in log_text.strip().splitlines() if l.strip()]
    from collections import Counter
    import re

    ip_pattern = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})")
    status_pattern = re.compile(r'" (\d{3}) ')
    path_pattern = re.compile(r'"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS) ([^ ]+)')
    ua_pattern = re.compile(r'"([^"]+)"$')

    ips = []
    statuses = []
    paths = []
    for line in lines:
        m = ip_pattern.search(line)
        if m:
            ips.append(m.group(1))
        m = status_pattern.search(line)
        if m:
            statuses.append(m.group(1))
        m = path_pattern.search(line)
        if m:
            paths.append(m.group(1))

    ip_counts = Counter(ips).most_common(10)
    status_counts = Counter(statuses).most_common()
    path_counts = Counter(paths).most_common(10)

    alerts = []
    for ip, count in ip_counts:
        if count > 50:
            alerts.append(f"High request rate from {ip} ({count} reqs) — possible scan/brute-force")
    if status_counts:
        fours = sum(c for s, c in status_counts if s.startswith("4"))
        if fours > 20:
            alerts.append(f"{fours} 4xx errors detected — possible enumeration")

    return {
        "total_lines": len(lines),
        "top_ips": ip_counts,
        "status_distribution": status_counts,
        "top_paths": path_counts,
        "alerts": alerts,
    }


SAMPLE_LOG = """
192.168.1.100 - - [09/May/2026:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
192.168.1.100 - - [09/May/2026:10:00:02 +0000] "GET /admin HTTP/1.1" 403 512 "-" "Mozilla/5.0"
10.0.0.55 - - [09/May/2026:10:00:03 +0000] "GET /login HTTP/1.1" 200 890 "-" "sqlmap/1.7"
10.0.0.55 - - [09/May/2026:10:00:04 +0000] "GET /login?id=1' HTTP/1.1" 500 200 "-" "sqlmap/1.7"
10.0.0.55 - - [09/May/2026:10:00:05 +0000] "GET /login?id=1' OR 1=1-- HTTP/1.1" 200 4567 "-" "sqlmap/1.7"
172.16.0.1 - - [09/May/2026:10:00:10 +0000] "GET /.env HTTP/1.1" 404 0 "-" "Go-http-client/1.1"
172.16.0.1 - - [09/May/2026:10:00:11 +0000] "GET /wp-admin HTTP/1.1" 302 0 "-" "Go-http-client/1.1"
172.16.0.1 - - [09/May/2026:10:00:12 +0000] "GET /backup.zip HTTP/1.1" 404 0 "-" "Go-http-client/1.1"
172.16.0.1 - - [09/May/2026:10:00:13 +0000] "GET /config.php HTTP/1.1" 403 0 "-" "Go-http-client/1.1"
192.168.1.200 - - [09/May/2026:10:01:00 +0000] "POST /api/login HTTP/1.1" 401 100 "-" "curl/7.88"
192.168.1.200 - - [09/May/2026:10:01:01 +0000] "POST /api/login HTTP/1.1" 401 100 "-" "curl/7.88"
192.168.1.200 - - [09/May/2026:10:01:02 +0000] "POST /api/login HTTP/1.1" 401 100 "-" "curl/7.88"
""".strip()


# ─── MAIN MENU ────────────────────────────────────────────────────────────────

def run():
    banner("Forensics", "Module 4 — Digital Forensics")

    while True:
        console.print(Panel(
            "\n".join([
                "[bold white]Select a lesson:[/bold white]",
                "",
                "[cyan]1[/cyan]  File Metadata & Timestamps",
                "[cyan]2[/cyan]  File Integrity & Hash Verification",
                "[cyan]3[/cyan]  File Signature Analysis (Magic Bytes)",
                "[cyan]4[/cyan]  Steganography Detection",
                "[cyan]5[/cyan]  Log Analysis",
                "[cyan]0[/cyan]  Back to Main Menu",
            ]),
            title="[bold blue]Digital Forensics[/bold blue]",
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

        if lesson["action"] == "file_metadata":
            path = Prompt.ask("File path to inspect")
            data = get_file_metadata(path)
            if "error" in data:
                console.print(f"[red]{data['error']}[/red]")
            else:
                t = Table(title=f"Metadata: {Path(path).name}", box=box.ROUNDED)
                t.add_column("Property", style="cyan")
                t.add_column("Value", style="yellow")
                for k, v in data.items():
                    t.add_row(k, str(v))
                console.print(t)
                log(f"Metadata inspection: {path}")

        elif lesson["action"] == "hash_verify":
            path = Prompt.ask("File path to hash")
            if not Path(path).exists():
                console.print("[red]File not found.[/red]")
            else:
                console.print(f"\n[yellow]Computing hashes for {path}...[/yellow]")
                hashes = compute_all_hashes(path)
                t = Table(title="File Hashes", box=box.ROUNDED)
                t.add_column("Algorithm", style="cyan")
                t.add_column("Digest", style="yellow")
                for algo, digest in hashes.items():
                    t.add_row(algo.upper(), digest)
                console.print(t)

                reference = Prompt.ask("\nPaste known-good SHA-256 to verify (or press ENTER to skip)", default="")
                if reference:
                    match = hashes.get("sha256", "").lower() == reference.strip().lower()
                    if match:
                        console.print("[bold green]✓ HASH MATCH — File integrity verified![/bold green]")
                    else:
                        console.print("[bold red]✗ HASH MISMATCH — File may be tampered![/bold red]")
                log(f"Hash verification: {path}")

        elif lesson["action"] == "magic_bytes":
            path = Prompt.ask("File path to analyse")
            data = detect_magic_bytes(path)
            if "error" in data:
                console.print(f"[red]{data['error']}[/red]")
            else:
                mismatch = data["mismatch_warning"]
                console.print(Panel(
                    f"[cyan]Extension:[/cyan]     {data['extension']}\n"
                    f"[cyan]Detected Type:[/cyan] {data['detected_type']}\n"
                    f"[cyan]Header Hex:[/cyan]    {data['header_hex']}\n"
                    f"[cyan]Header ASCII:[/cyan]  {data['header_ascii']}\n"
                    f"{'[bold red]⚠ EXTENSION/TYPE MISMATCH — Possible disguised file![/bold red]' if mismatch else '[green]✓ Extension matches file type[/green]'}",
                    title="Magic Bytes Analysis", border_style="red" if mismatch else "green"
                ))
                log(f"Magic bytes analysis: {path}")

        elif lesson["action"] == "stego_detect":
            path = Prompt.ask("Image path to analyse (PNG/BMP recommended)")
            if not Path(path).exists():
                console.print("[red]File not found.[/red]")
            else:
                result = detect_lsb_anomaly(path)
                if "error" in result:
                    console.print(f"[red]{result['error']}[/red]")
                else:
                    console.print(Panel(
                        f"[cyan]Total pixels:[/cyan]    {result['total_pixels']}\n"
                        f"[cyan]LSB ones ratio:[/cyan]  {result['lsb_ones_ratio']} (expected ~0.5)\n"
                        f"[cyan]Suspicious:[/cyan]      {'[bold red]YES ⚠[/bold red]' if result['suspicious'] else '[green]No[/green]'}\n"
                        f"[cyan]Note:[/cyan]            {result['note']}",
                        title="Steganography LSB Analysis", border_style="yellow"
                    ))
                log(f"Stego detection: {path}")

        elif lesson["action"] == "log_analysis":
            console.print("\n[yellow]Using built-in sample Apache access log...[/yellow]")
            console.print(Panel(SAMPLE_LOG, title="Sample Log", border_style="dim"))
            result = analyze_log_sample(SAMPLE_LOG)

            console.print(f"\n  [cyan]Total log lines:[/cyan] {result['total_lines']}\n")

            t = Table(title="Top Source IPs", box=box.SIMPLE)
            t.add_column("IP", style="cyan"); t.add_column("Requests", style="yellow")
            for ip, count in result["top_ips"]:
                t.add_row(ip, str(count))
            console.print(t)

            t2 = Table(title="HTTP Status Distribution", box=box.SIMPLE)
            t2.add_column("Status", style="cyan"); t2.add_column("Count", style="yellow")
            for status, count in result["status_distribution"]:
                t2.add_row(status, str(count))
            console.print(t2)

            if result["alerts"]:
                console.print("\n[bold red]⚠ ALERTS:[/bold red]")
                for alert in result["alerts"]:
                    console.print(f"  [red]•[/red] {alert}")
            else:
                console.print("\n[green]No anomalies detected.[/green]")

            custom = Prompt.ask("\nAnalyse your own log? Paste path to log file (or ENTER to skip)", default="")
            if custom and Path(custom).exists():
                text = Path(custom).read_text(errors="replace")
                result2 = analyze_log_sample(text)
                report_content = f"Log Analysis: {custom}\nDate: {datetime.now()}\n\n"
                report_content += f"Total lines: {result2['total_lines']}\n"
                report_content += "Alerts:\n" + "\n".join(f"  {a}" for a in result2["alerts"])
                path = save_report("forensics_log", report_content)
                console.print(f"[green]Report saved → {path}[/green]")

        console.print("\n[dim]Press ENTER to continue...[/dim]")
        input()
