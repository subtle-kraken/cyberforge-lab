"""
CyberForge Lab — Module 6: Password Security
Covers: password strength analysis, dictionary attacks, hash cracking simulation,
        MFA concepts, password policy generator, breach check (k-anonymity).
"""

import re
import hashlib
import secrets
import string
import math
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt
from rich.progress import track
from rich import box

try:
    import requests
    REQUESTS_OK = True
except ImportError:
    REQUESTS_OK = False

from core.engine import log, save_report, banner

console = Console()

# ─── Password analysis data ───────────────────────────────────────────────────

COMMON_PASSWORDS = [
    "password", "123456", "password123", "admin", "letmein", "qwerty",
    "monkey", "1234567890", "password1", "abc123", "superman", "batman",
    "iloveyou", "sunshine", "princess", "welcome", "shadow", "master",
    "dragon", "pass", "test", "123", "12345", "1111", "000000",
    "pass123", "login", "admin123", "root", "toor", "secret",
    "changeme", "default", "guest", "user", "temp", "temp123",
]

KEYBOARD_PATTERNS = [
    "qwerty", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx",
    "qazwsx", "1q2w3e", "zaq1xsw2", "iloveyou", "password",
]

LEET_MAP = str.maketrans("@30!|74", "aeoilta")

# ─── LESSONS ──────────────────────────────────────────────────────────────────

LESSONS = {
    "1": {
        "title": "Password Strength Analysis",
        "theory": """
[bold cyan]Password Strength — What Actually Matters[/bold cyan]

[bold yellow]The Math: Entropy[/bold yellow]
  Password strength is measured in bits of entropy: H = log₂(N^L)
  Where N = character set size, L = length

  [cyan]Lowercase only (26 chars):[/cyan]
    8 chars  → 37.6 bits  → cracked in minutes
    12 chars → 56.4 bits  → cracked in days (fast hardware)
    16 chars → 75.2 bits  → years

  [cyan]Mixed case + digits + symbols (95 chars):[/cyan]
    8 chars  → 52.6 bits  → hours (GPU cracking)
    12 chars → 78.9 bits  → centuries
    16 chars → 105 bits   → cosmologically secure

[bold yellow]Common Mistakes:[/bold yellow]
  • Predictable substitutions: P@ssw0rd → attackers include these in dictionaries
  • Names + year: John2024 → ruled-based mutations in hashcat
  • Sequential numbers: password123 → trivially in wordlists
  • Short passwords: anything < 12 chars is risky

[bold green]Best Practice:[/bold green]
  Use a passphrase: 4+ random words (XKCD method)
  "correct horse battery staple" → ~44 bits with 7776-word wordlist
  Use a password manager. Never reuse passwords.
        """,
        "action": "strength_check",
    },
    "2": {
        "title": "Dictionary Attack Simulation",
        "theory": """
[bold cyan]Dictionary Attacks[/bold cyan]
A dictionary attack tries a precompiled list of words, phrases, and common
passwords against a password hash or login form.

[bold yellow]How It Works:[/bold yellow]
  1. Attacker obtains password hash (from breach/dump)
  2. Hashes each word in the dictionary with matching algorithm
  3. Compares hash to target — match = password recovered

[bold yellow]Tools:[/bold yellow]
  [cyan]Hashcat[/cyan] — GPU-accelerated, industry standard
    Modes: Dictionary, Brute-force, Rule-based, Combinator
    Speed: Billions of SHA-256 hashes/second on modern GPU
  [cyan]John the Ripper[/cyan] — classic CPU-based cracker
  [cyan]Rainbow tables[/cyan] — precomputed hash chains (countered by salting)

[bold yellow]Rule-Based Attacks:[/bold yellow]
  Hashcat rules transform words: password → P@ssw0rd → Password1!
  The rockyou.txt wordlist (14M passwords from 2009 breach) + best64 rules
  cracks ~70% of typical enterprise password hashes.

[bold green]Defence:[/bold green]
  Argon2id, bcrypt, scrypt — slow by design, making dictionary attacks impractical.
  Salt prevents rainbow table attacks.
        """,
        "action": "dict_attack",
    },
    "3": {
        "title": "Have I Been Pwned — Breach Check",
        "theory": """
[bold cyan]Credential Breach Awareness[/bold cyan]
Data breaches have exposed billions of credentials. If an attacker obtains
your password from a breach where you reused it, they can access all accounts
sharing that password (credential stuffing).

[bold yellow]Breach Statistics:[/bold yellow]
  • LinkedIn 2012: 117M hashed passwords leaked
  • Adobe 2013: 153M accounts, encrypted (not hashed) passwords
  • Collection #1 (2019): 773M unique emails, 21M unique passwords
  • RockYou2021: 8.4 billion password entries compiled

[bold yellow]Have I Been Pwned (HIBP) — k-Anonymity:[/bold yellow]
  HIBP allows checking if a password appears in breach data WITHOUT
  sending the full password. This uses k-anonymity:
  1. SHA-1 hash the password
  2. Send only the first 5 characters to the API
  3. API returns all hashes matching that prefix
  4. Client checks locally for full hash match

  Your actual password NEVER leaves your machine!

[bold green]Action:[/bold green]
  Immediately change any breached passwords. Use unique passwords per site.
  Enable breach monitoring (HIBP, Google Password Checkup, Dashlane).
        """,
        "action": "breach_check",
    },
    "4": {
        "title": "Multi-Factor Authentication (MFA)",
        "theory": """
[bold cyan]Multi-Factor Authentication[/bold cyan]
MFA requires at least two of three factor categories:

  [cyan]Something you KNOW[/cyan]   — password, PIN, security question
  [cyan]Something you HAVE[/cyan]   — phone (TOTP app), hardware key, SMS OTP
  [cyan]Something you ARE[/cyan]    — fingerprint, face, retina

[bold yellow]MFA Types (weakest → strongest):[/bold yellow]
  SMS OTP         → SIM-swap vulnerable, phishable
  Email OTP       → Account takeover risk
  TOTP (RFC 6238) → Time-based one-time passwords (Google Auth, Authy)
                    30-second codes, algorithm: HMAC-SHA1
  Push notification → Fatigue attacks possible
  FIDO2 / WebAuthn → Hardware key (YubiKey), phishing-proof, gold standard
  Passkeys        → Platform-bound FIDO2, passwordless future

[bold yellow]Attacks on MFA:[/bold yellow]
  • MFA fatigue/bombing — spam approval requests until user accepts
  • Real-time phishing (EvilProxy, Modlishka) — proxied auth steals session
  • SS7 attacks — intercept SMS OTPs via telecom network

[bold green]Recommendation:[/bold green]
  FIDO2/WebAuthn for everything critical. TOTP as minimum. Avoid SMS for
  high-value accounts (banking, email, corporate).
        """,
        "action": "mfa_demo",
    },
    "5": {
        "title": "Password Generator",
        "theory": """
[bold cyan]Secure Password Generation[/bold cyan]
A cryptographically secure random password is generated from the OS's
CSPRNG (Cryptographically Secure Pseudo-Random Number Generator).

[bold yellow]Python's secrets module:[/bold yellow]
  secrets.token_bytes(n)     — n random bytes
  secrets.choice(sequence)   — cryptographically random selection
  secrets.randbelow(n)       — random int in [0, n)

[bold yellow]Passphrase Generation (XKCD Method):[/bold yellow]
  Select N words from a large wordlist randomly.
  4 words from 7776-word list (Diceware) → 51.7 bits entropy
  6 words → 77.5 bits entropy — highly memorable and secure

[bold yellow]Character-Based Password:[/bold yellow]
  16+ chars, mixed: upper, lower, digits, symbols
  Never use the same password twice.
  Store in a password manager (Bitwarden, 1Password, KeePass).
        """,
        "action": "password_gen",
    },
}


# ─── ACTIONS ──────────────────────────────────────────────────────────────────

def analyse_password_strength(pwd: str) -> dict:
    score = 0
    feedback = []
    issues = []

    length = len(pwd)
    has_upper = bool(re.search(r"[A-Z]", pwd))
    has_lower = bool(re.search(r"[a-z]", pwd))
    has_digit = bool(re.search(r"\d", pwd))
    has_symbol = bool(re.search(r"[^A-Za-z0-9]", pwd))

    # Charset size for entropy
    charset = 0
    if has_lower: charset += 26
    if has_upper: charset += 26
    if has_digit: charset += 10
    if has_symbol: charset += 32
    charset = max(charset, 1)

    entropy = math.log2(charset ** length) if length > 0 else 0

    # Common password check
    lower_pwd = pwd.lower()
    leet_version = pwd.lower().translate(LEET_MAP)
    is_common = lower_pwd in COMMON_PASSWORDS or leet_version in COMMON_PASSWORDS
    if is_common:
        issues.append("Found in common password list — will be guessed immediately")

    # Keyboard pattern
    for kp in KEYBOARD_PATTERNS:
        if kp in lower_pwd:
            issues.append(f"Keyboard pattern detected: '{kp}'")
            break

    # Length feedback
    if length < 8:
        issues.append("Too short (< 8 chars) — crack time: seconds")
    elif length < 12:
        issues.append("Short (< 12 chars) — crack time: hours with GPU")
    else:
        score += 2
        feedback.append("Good length")

    # Complexity
    if has_upper: score += 1
    if has_lower: score += 1
    if has_digit: score += 1
    if has_symbol: score += 2; feedback.append("Has special characters")
    if not has_upper: issues.append("No uppercase letters")
    if not has_digit: issues.append("No digits")
    if not has_symbol: issues.append("No special characters")

    # Repetition
    if re.search(r"(.)\1{2,}", pwd):
        issues.append("Repeated characters detected (aaa...)")
        score -= 1

    # Sequential
    for seq in ["abcdef", "abcde", "12345", "654321", "fedcba"]:
        if seq in lower_pwd:
            issues.append(f"Sequential pattern: '{seq}'")
            score -= 1
            break

    # Score cap
    score = max(0, min(score, 8))

    # Crack time estimate
    crack_time = _estimate_crack_time(entropy)

    strength_labels = {
        (0, 2): ("Very Weak", "red"),
        (2, 4): ("Weak", "red"),
        (4, 5): ("Fair", "yellow"),
        (5, 7): ("Strong", "green"),
        (7, 9): ("Very Strong", "bold green"),
    }
    strength, color = next(
        (v for (lo, hi), v in strength_labels.items() if lo <= score < hi),
        ("Very Strong", "bold green")
    )

    return {
        "length": length,
        "entropy_bits": round(entropy, 1),
        "charset_size": charset,
        "score": score,
        "strength": strength,
        "color": color,
        "crack_time_estimate": crack_time,
        "complexity": {
            "uppercase": has_upper, "lowercase": has_lower,
            "digits": has_digit, "symbols": has_symbol,
        },
        "is_common": is_common,
        "feedback": feedback,
        "issues": issues,
    }


def _estimate_crack_time(entropy_bits: float) -> str:
    # Assuming 100 billion hashes/second (high-end GPU cluster)
    hashes_per_sec = 1e11
    combinations = 2 ** entropy_bits
    seconds = combinations / hashes_per_sec / 2  # average case

    if seconds < 1:
        return "< 1 second"
    elif seconds < 60:
        return f"~{int(seconds)} seconds"
    elif seconds < 3600:
        return f"~{int(seconds/60)} minutes"
    elif seconds < 86400:
        return f"~{int(seconds/3600)} hours"
    elif seconds < 365.25*86400:
        return f"~{int(seconds/86400)} days"
    elif seconds < 1000*365.25*86400:
        return f"~{int(seconds/(365.25*86400))} years"
    else:
        return "Effectively uncrackable"


def dict_attack_sim(hash_hex: str, algorithm: str = "md5") -> tuple[str | None, int]:
    """Simulate dictionary attack against a hash using built-in wordlist."""
    attempts = 0
    for word in COMMON_PASSWORDS:
        for variant in _generate_variants(word):
            h = hashlib.new(algorithm)
            h.update(variant.encode())
            attempts += 1
            if h.hexdigest() == hash_hex.lower():
                return variant, attempts
    return None, attempts


def _generate_variants(word: str) -> list[str]:
    """Generate common mutations of a word."""
    variants = [
        word, word.capitalize(), word.upper(),
        word + "1", word + "123", word + "!",
        word + "2024", word + "2025", word + "2026",
        word[0].upper() + word[1:] + "1",
        word.replace("a", "@").replace("o", "0").replace("e", "3").replace("i", "1"),
    ]
    return variants


def check_breach_hibp(password: str) -> dict:
    """Check password against HIBP using k-anonymity (SHA-1 prefix)."""
    if not REQUESTS_OK:
        return {"error": "requests not installed"}
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix = sha1[:5]
    suffix = sha1[5:]
    try:
        resp = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}",
                            timeout=10, headers={"Add-Padding": "true"})
        if resp.status_code != 200:
            return {"error": f"API returned {resp.status_code}"}
        for line in resp.text.splitlines():
            h, _, count = line.partition(":")
            if h.strip() == suffix:
                return {"pwned": True, "count": int(count.strip()), "sha1_prefix": prefix}
        return {"pwned": False, "count": 0, "sha1_prefix": prefix}
    except Exception as e:
        return {"error": str(e)}


def generate_secure_password(length: int = 20, use_symbols: bool = True) -> str:
    chars = string.ascii_letters + string.digits
    if use_symbols:
        chars += "!@#$%^&*()-_=+[]{}|;:,.<>?"
    return "".join(secrets.choice(chars) for _ in range(length))


DICEWARE_WORDS = [
    "apple", "brave", "cloud", "dance", "eagle", "flame", "grace", "heart",
    "ivory", "joker", "karma", "lunar", "magic", "noble", "ocean", "pearl",
    "queen", "river", "storm", "tiger", "ultra", "vivid", "water", "xenon",
    "yacht", "zebra", "amber", "blaze", "crisp", "delta", "ember", "frost",
    "globe", "haven", "indie", "jewel", "knack", "lemon", "maple", "nerve",
    "olive", "pride", "quest", "rouge", "swift", "topaz", "under", "vapor",
    "wedge", "xylem", "young", "zonal",
]


def generate_passphrase(num_words: int = 5) -> str:
    return " ".join(secrets.choice(DICEWARE_WORDS) for _ in range(num_words))


def totp_demo() -> dict:
    """Demonstrate TOTP algorithm (RFC 6238)."""
    import struct
    import time
    import hmac

    secret = secrets.token_bytes(20)
    t = int(time.time()) // 30  # 30-second counter
    msg = struct.pack(">Q", t)
    h = hmac.new(secret, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code = struct.unpack(">I", h[offset:offset+4])[0] & 0x7FFFFFFF
    otp = code % 1000000

    return {
        "secret_hex": secret.hex(),
        "time_counter": t,
        "otp": f"{otp:06d}",
        "valid_for": f"{30 - int(time.time()) % 30} seconds",
        "algorithm": "HMAC-SHA1 (RFC 6238)",
    }


# ─── MAIN MENU ────────────────────────────────────────────────────────────────

def run():
    banner("Password", "Module 6 — Password Security")

    while True:
        console.print(Panel(
            "\n".join([
                "[bold white]Select a lesson:[/bold white]",
                "",
                "[cyan]1[/cyan]  Password Strength Analysis",
                "[cyan]2[/cyan]  Dictionary Attack Simulation",
                "[cyan]3[/cyan]  Have I Been Pwned — Breach Check",
                "[cyan]4[/cyan]  Multi-Factor Authentication (MFA)",
                "[cyan]5[/cyan]  Secure Password Generator",
                "[cyan]0[/cyan]  Back to Main Menu",
            ]),
            title="[bold blue]Password Security[/bold blue]",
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

        if lesson["action"] == "strength_check":
            pwd = Prompt.ask("Enter a password to analyse (input is not saved)")
            result = analyse_password_strength(pwd)

            console.print(Panel(
                f"[cyan]Length:[/cyan]     {result['length']} characters\n"
                f"[cyan]Entropy:[/cyan]    {result['entropy_bits']} bits\n"
                f"[cyan]Charset:[/cyan]    {result['charset_size']} characters\n"
                f"[cyan]Crack Time:[/cyan] {result['crack_time_estimate']}\n"
                f"[cyan]Strength:[/cyan]   [{result['color']}]{result['strength']}[/{result['color']}]\n"
                f"[cyan]Score:[/cyan]      {result['score']}/8",
                title="Password Analysis", border_style=result["color"]
            ))
            if result["is_common"]:
                console.print("[bold red]⚠ This is a COMMON PASSWORD — change immediately![/bold red]")
            if result["issues"]:
                console.print("\n[bold red]Issues:[/bold red]")
                for issue in result["issues"]:
                    console.print(f"  [red]•[/red] {issue}")
            if result["feedback"]:
                console.print("\n[bold green]Positives:[/bold green]")
                for fb in result["feedback"]:
                    console.print(f"  [green]✓[/green] {fb}")

        elif lesson["action"] == "dict_attack":
            console.print("\n[yellow]Choose a password to hash and attack:[/yellow]")
            console.print("  [cyan]1[/cyan] password  [cyan]2[/cyan] admin123  [cyan]3[/cyan] custom")
            sub = Prompt.ask("Choice", choices=["1", "2", "3"])
            targets = {"1": "password", "2": "admin123"}
            if sub == "3":
                target_pwd = Prompt.ask("Enter password (will be MD5 hashed)")
            else:
                target_pwd = targets[sub]

            algo = Prompt.ask("Hash algorithm", choices=["md5", "sha1", "sha256"], default="md5")
            h = hashlib.new(algo)
            h.update(target_pwd.encode())
            target_hash = h.hexdigest()

            console.print(f"\n  [cyan]Target Hash ({algo.upper()}):[/cyan] {target_hash}")
            console.print("\n[yellow]Running dictionary attack...[/yellow]")

            cracked, attempts = dict_attack_sim(target_hash, algo)
            if cracked:
                console.print(f"\n[bold red]⚠ CRACKED in {attempts} attempts![/bold red]")
                console.print(f"  [red]Password:[/red] [bold]{cracked}[/bold]")
                console.print("\n[yellow]Lesson: Never use common passwords. Salt + slow hash (Argon2) prevents this.[/yellow]")
            else:
                console.print(f"\n[green]Not found in {attempts}-word dictionary.[/green]")
                console.print("[green]Strong password resisted this attack![/green]")
            log(f"Dictionary attack simulation ({algo}): {'cracked' if cracked else 'not found'}")

        elif lesson["action"] == "breach_check":
            pwd = Prompt.ask("Password to check against breach database\n  [dim](k-anonymity: only first 5 chars of SHA-1 hash sent)[/dim]\n  Password")
            console.print(f"\n[yellow]Checking via HIBP k-anonymity API...[/yellow]")
            result = check_breach_hibp(pwd)
            if "error" in result:
                console.print(f"[red]Error: {result['error']}[/red]")
            elif result["pwned"]:
                console.print(Panel(
                    f"[bold red]⚠ FOUND IN {result['count']:,} BREACH RECORD(S)![/bold red]\n\n"
                    f"This password is known to attackers.\n"
                    f"Change it IMMEDIATELY on every site where you use it.",
                    title="[red]BREACHED[/red]", border_style="red"
                ))
            else:
                console.print(Panel(
                    "[bold green]✓ Not found in any known breach database.[/bold green]\n\n"
                    "Note: This does not guarantee safety — check regularly.",
                    title="[green]Not Breached[/green]", border_style="green"
                ))
            log("HIBP breach check performed")

        elif lesson["action"] == "mfa_demo":
            console.print("\n[yellow]Generating a live TOTP one-time password...[/yellow]")
            data = totp_demo()
            console.print(Panel(
                f"[cyan]Algorithm:[/cyan]    {data['algorithm']}\n"
                f"[cyan]Secret Key:[/cyan]   {data['secret_hex'][:32]}...\n"
                f"[cyan]Time Counter:[/cyan] {data['time_counter']} (Unix time // 30)\n"
                f"\n[bold green]Current OTP: {data['otp']}[/bold green]\n"
                f"[dim]Valid for: {data['valid_for']}[/dim]",
                title="TOTP Demo (RFC 6238)", border_style="cyan"
            ))
            console.print("\n[yellow]MFA Factor Comparison:[/yellow]")
            t = Table(box=box.SIMPLE)
            t.add_column("Method", style="cyan"); t.add_column("Phishing Resistant"); t.add_column("SIM-Swap Resistant"); t.add_column("Recommended")
            t.add_row("SMS OTP",      "[red]No[/red]",    "[red]No[/red]",  "[red]No[/red]")
            t.add_row("Email OTP",    "[red]No[/red]",    "[green]Yes[/green]", "[yellow]Low[/yellow]")
            t.add_row("TOTP App",     "[yellow]Partial[/yellow]", "[green]Yes[/green]", "[green]Yes[/green]")
            t.add_row("FIDO2/Passkey","[green]Yes[/green]","[green]Yes[/green]","[bold green]Best[/bold green]")
            console.print(t)

        elif lesson["action"] == "password_gen":
            console.print("\n[bold]Password Generation Options:[/bold]")
            length_str = Prompt.ask("Password length", default="24")
            try:
                length = int(length_str)
                length = max(12, min(128, length))
            except ValueError:
                length = 24

            symbols = Prompt.ask("Include symbols?", choices=["y", "n"], default="y") == "y"
            count = int(Prompt.ask("How many passwords to generate?", default="5"))

            console.print(f"\n[bold cyan]Generated Passwords ({length} chars):[/bold cyan]")
            for i in range(count):
                pwd = generate_secure_password(length, symbols)
                result = analyse_password_strength(pwd)
                console.print(f"  [white]{pwd}[/white]  "
                               f"[{result['color']}]{result['strength']}[/{result['color']}]  "
                               f"[dim]{result['entropy_bits']} bits[/dim]")

            console.print(f"\n[bold cyan]Generated Passphrases:[/bold cyan]")
            for i in range(3):
                pp = generate_passphrase(5)
                entropy = math.log2(len(DICEWARE_WORDS) ** 5)
                console.print(f"  [white]{pp}[/white]  [dim]{entropy:.1f} bits[/dim]")

            console.print("\n[dim]Tip: Use a password manager — you only need to remember one master password.[/dim]")

        console.print("\n[dim]Press ENTER to continue...[/dim]")
        input()
