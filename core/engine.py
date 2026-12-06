"""
CyberForge Lab - Core Engine
Handles logging, reporting, config, and shared utilities.
"""

import json
import os
import logging
import hashlib
import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = BASE_DIR / "config.json"
LOG_DIR = BASE_DIR / "logs"
REPORT_DIR = BASE_DIR / "reports"

# ─── Bootstrap directories ────────────────────────────────────────────────────
LOG_DIR.mkdir(exist_ok=True)
REPORT_DIR.mkdir(exist_ok=True)


def load_config() -> dict:
    with open(CONFIG_PATH) as f:
        return json.load(f)


CFG = load_config()

# ─── Logger ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    filename=str(BASE_DIR / CFG["log_file"]),
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("cyberforge")


def log(msg: str, level: str = "info") -> None:
    getattr(logger, level)(msg)


# ─── Shared utilities ─────────────────────────────────────────────────────────

def hash_file(filepath: str, algorithm: str = "sha256") -> str:
    """Return hex digest of a file using the specified hash algorithm."""
    h = hashlib.new(algorithm)
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_string(data: str, algorithm: str = "sha256") -> str:
    """Return hex digest of a UTF-8 string."""
    h = hashlib.new(algorithm)
    h.update(data.encode())
    return h.hexdigest()


def timestamp() -> str:
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def save_report(module: str, content: str) -> str:
    """Save a text report and return the file path."""
    fname = REPORT_DIR / f"{module}_{timestamp()}.txt"
    fname.write_text(content, encoding="utf-8")
    log(f"Report saved: {fname}")
    return str(fname)


def banner(text: str, subtitle: str = "") -> None:
    """Print a styled ASCII art banner."""
    try:
        import pyfiglet
        from rich.console import Console
        from rich.panel import Panel
        console = Console()
        art = pyfiglet.figlet_format(text, font="slant")
        panel_content = f"[bold cyan]{art}[/bold cyan]"
        if subtitle:
            panel_content += f"\n[bold yellow]{subtitle}[/bold yellow]"
        console.print(Panel(panel_content, border_style="bright_blue"))
    except ImportError:
        print(f"\n{'='*60}\n  {text}\n  {subtitle}\n{'='*60}\n")


def confirm(prompt: str) -> bool:
    """Ask the user to confirm an action."""
    ans = input(f"[?] {prompt} (y/N): ").strip().lower()
    return ans == "y"
