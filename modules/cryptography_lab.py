"""
CyberForge Lab — Module 3: Cryptography & Encoding
Covers: symmetric encryption, asymmetric encryption, hashing, encoding/decoding,
        certificate inspection, classical ciphers.
"""

import base64
import hashlib
import secrets
import string
import ssl
import socket
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt
from rich import box

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding, hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa, padding as apadding
    from cryptography.hazmat.backends import default_backend
    from cryptography.x509 import load_pem_x509_certificate
    CRYPTO_OK = True
except ImportError:
    CRYPTO_OK = False

from core.engine import log, save_report, banner, hash_string

console = Console()

# ─── LESSONS ──────────────────────────────────────────────────────────────────

LESSONS = {
    "1": {
        "title": "Encoding vs Encryption",
        "theory": """
[bold cyan]Encoding vs Encryption vs Hashing[/bold cyan]

[cyan]Encoding[/cyan] transforms data into a different format for compatibility.
  • NO secret key required
  • Fully reversible by anyone
  • Examples: Base64, URL encoding, Hex
  • [red]NOT a security control[/red] — attackers can decode instantly

[cyan]Encryption[/cyan] uses a key to make data unreadable without that key.
  • Reversible WITH the correct key
  • Symmetric: same key for encrypt/decrypt (AES, ChaCha20)
  • Asymmetric: public/private key pair (RSA, ECC)

[cyan]Hashing[/cyan] is a one-way transformation producing a fixed-length digest.
  • NOT reversible (by design)
  • Same input → same hash (deterministic)
  • Used for: password storage, file integrity, digital signatures
  • Examples: SHA-256, SHA-3, bcrypt, Argon2

[bold yellow]Common Mistake:[/bold yellow]
  Storing passwords as MD5 or SHA-1 without salting. These are broken for passwords.
  Use bcrypt, scrypt, or Argon2 for password hashing.
        """,
        "action": "encode_decode",
    },
    "2": {
        "title": "AES Symmetric Encryption",
        "theory": """
[bold cyan]AES — Advanced Encryption Standard[/bold cyan]
AES is the gold standard for symmetric encryption, approved by NIST in 2001.
It operates on fixed 128-bit blocks with 128, 192, or 256-bit keys.

[bold yellow]Modes of Operation:[/bold yellow]
  [cyan]ECB[/cyan] (Electronic Code Book) — INSECURE: identical blocks → identical ciphertext
  [cyan]CBC[/cyan] (Cipher Block Chaining) — each block XOR'd with previous ciphertext
  [cyan]GCM[/cyan] (Galois/Counter Mode)  — authenticated encryption; detects tampering
  [cyan]CTR[/cyan] (Counter Mode)          — turns block cipher into stream cipher

[bold green]Best Practice:[/bold green]
  Always use AES-256-GCM. It provides both confidentiality AND authenticity.
  Never reuse IVs (Initialisation Vectors) with the same key.

[bold yellow]Key Sizes:[/bold yellow]
  128-bit → ~10²² years to brute-force  (secure)
  256-bit → ~10⁵⁷ years to brute-force  (quantum-resistant)
        """,
        "action": "aes_demo",
    },
    "3": {
        "title": "RSA Asymmetric Encryption",
        "theory": """
[bold cyan]RSA — Rivest–Shamir–Adleman[/bold cyan]
RSA is the most widely deployed public-key cryptosystem, based on the
computational difficulty of factoring large integers.

[bold yellow]How It Works:[/bold yellow]
  1. Generate two large primes p, q
  2. n = p × q  (public modulus)
  3. Public key: (n, e)   Private key: (n, d)
  4. Encrypt: c = m^e mod n
  5. Decrypt: m = c^d mod n

[bold yellow]Key Sizes:[/bold yellow]
  1024-bit → BROKEN (factorable in practice)
  2048-bit → Current minimum
  4096-bit → High-security use cases

[bold green]Use Cases:[/bold green]
  • TLS/HTTPS key exchange
  • SSH authentication
  • PGP/GPG email encryption
  • Code signing certificates

[bold yellow]Modern Alternative:[/bold yellow]
  Elliptic Curve Cryptography (ECDSA/ECDH) — same security with much smaller keys.
        """,
        "action": "rsa_demo",
    },
    "4": {
        "title": "Hashing & Password Cracking Awareness",
        "theory": """
[bold cyan]Cryptographic Hash Functions[/bold cyan]
A hash function maps arbitrary-length input to a fixed-length digest.

[bold yellow]Properties:[/bold yellow]
  Pre-image resistance   — can't reverse-compute input from hash
  Second pre-image res.  — can't find different input with same hash
  Collision resistance   — can't find ANY two inputs with same hash

[bold yellow]Common Hash Functions:[/bold yellow]
  MD5    → 128-bit  [red]BROKEN for security — collisions found[/red]
  SHA-1  → 160-bit  [red]BROKEN — SHAttered attack (2017)[/red]
  SHA-256→ 256-bit  [green]Secure — use for integrity checks[/green]
  SHA-3  → variable [green]Secure — structurally different from SHA-2[/green]
  bcrypt → 60-char  [green]Password hashing — slow by design (work factor)[/green]

[bold green]Password Storage:[/bold green]
  NEVER store plaintext. NEVER use MD5/SHA for passwords.
  Use Argon2id (winner of Password Hashing Competition 2015).
        """,
        "action": "hash_demo",
    },
    "5": {
        "title": "TLS/SSL Certificate Inspection",
        "theory": """
[bold cyan]TLS/SSL Certificates[/bold cyan]
TLS (Transport Layer Security) encrypts communications between clients and servers.
Digital certificates bind a public key to an identity, signed by a Certificate Authority.

[bold yellow]Certificate Fields:[/bold yellow]
  Subject     → Who the cert was issued to
  Issuer      → Which CA signed it
  Valid From/To → Expiry date
  SANs        → Subject Alternative Names (covered hostnames)
  Key Usage   → What operations the key can perform
  Signature   → CA's cryptographic signature

[bold yellow]Common Issues:[/bold yellow]
  • Expired certificate → Browser warning, service outage
  • Self-signed certificate → Untrusted by browsers
  • Weak cipher suites → Downgrade attacks (POODLE, BEAST, ROBOT)
  • SHA-1 signature → Replaced by SHA-256+

[bold green]Inspection Tools:[/bold green]
  openssl s_client -connect host:443
  SSL Labs ssllabs.com/ssltest (external)
        """,
        "action": "cert_inspect",
    },
    "6": {
        "title": "Classical Ciphers (Caesar / Vigenère)",
        "theory": """
[bold cyan]Classical Ciphers — Historical Context[/bold cyan]
Before modern cryptography, classical ciphers relied on substitution and transposition.
They are trivially breakable today but illustrate foundational concepts.

[bold yellow]Caesar Cipher:[/bold yellow]
  Each letter shifted by a fixed number (key).
  ROT13 is just Caesar-13. Used in ancient Rome.
  26 possible keys — brute-force in milliseconds.

[bold yellow]Vigenère Cipher:[/bold yellow]
  Uses a repeating keyword to apply multiple Caesar shifts.
  "Le Chiffre Indéchiffrable" — unbreakable for centuries.
  Broken by Kasiski test (1863): find repeated ciphertext → key length → frequency analysis.

[bold green]Lesson:[/bold green]
  Security through obscurity is not security. Even complex classical ciphers
  collapsed when the algorithm became known. Modern crypto is public by design —
  security comes from key secrecy, not algorithm secrecy (Kerckhoffs's Principle).
        """,
        "action": "classical_cipher",
    },
}


# ─── ACTIONS ──────────────────────────────────────────────────────────────────

def encode_decode_demo(text: str) -> dict:
    return {
        "original": text,
        "base64_encode": base64.b64encode(text.encode()).decode(),
        "base64_decode_check": base64.b64decode(base64.b64encode(text.encode())).decode(),
        "hex": text.encode().hex(),
        "url_encoded": text.replace(" ", "%20").replace("<", "%3C").replace(">", "%3E"),
        "md5": hash_string(text, "md5"),
        "sha1": hash_string(text, "sha1"),
        "sha256": hash_string(text, "sha256"),
        "sha3_256": hash_string(text, "sha3_256"),
    }


def aes_demo(plaintext: str) -> dict:
    if not CRYPTO_OK:
        return {"error": "cryptography package not installed"}
    key = secrets.token_bytes(32)      # AES-256
    iv = secrets.token_bytes(16)       # 128-bit IV for CBC

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())

    # Pad plaintext to block size
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode()) + padder.finalize()

    # Encrypt
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    # Decrypt
    decryptor = cipher.decryptor()
    padded_plain = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    recovered = unpadder.update(padded_plain) + unpadder.finalize()

    return {
        "key_hex": key.hex(),
        "iv_hex": iv.hex(),
        "ciphertext_hex": ciphertext.hex(),
        "decrypted": recovered.decode(),
        "match": recovered.decode() == plaintext,
    }


def rsa_demo(message: str) -> dict:
    if not CRYPTO_OK:
        return {"error": "cryptography package not installed"}
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )
    public_key = private_key.public_key()

    ciphertext = public_key.encrypt(
        message.encode(),
        apadding.OAEP(
            mgf=apadding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        )
    )
    plaintext = private_key.decrypt(
        ciphertext,
        apadding.OAEP(
            mgf=apadding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        )
    )
    pub_pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    return {
        "public_key": pub_pem,
        "ciphertext_b64": base64.b64encode(ciphertext).decode(),
        "decrypted": plaintext.decode(),
        "match": plaintext.decode() == message,
    }


def inspect_cert(hostname: str, port: int = 443) -> dict:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
        return {"cert": cert, "cipher": cipher, "tls_version": version, "error": None}
    except Exception as e:
        return {"error": str(e)}


def caesar_cipher(text: str, key: int, decrypt: bool = False) -> str:
    result = []
    shift = key if not decrypt else -key
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            result.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            result.append(ch)
    return "".join(result)


def vigenere_cipher(text: str, key: str, decrypt: bool = False) -> str:
    result = []
    key = key.lower()
    ki = 0
    for ch in text:
        if ch.isalpha():
            base = ord("A") if ch.isupper() else ord("a")
            k = ord(key[ki % len(key)]) - ord("a")
            shift = -k if decrypt else k
            result.append(chr((ord(ch) - base + shift) % 26 + base))
            ki += 1
        else:
            result.append(ch)
    return "".join(result)


# ─── MAIN MENU ────────────────────────────────────────────────────────────────

def run():
    banner("Cryptography", "Module 3 — Crypto & Encoding")

    while True:
        console.print(Panel(
            "\n".join([
                "[bold white]Select a lesson:[/bold white]",
                "",
                "[cyan]1[/cyan]  Encoding vs Encryption",
                "[cyan]2[/cyan]  AES Symmetric Encryption",
                "[cyan]3[/cyan]  RSA Asymmetric Encryption",
                "[cyan]4[/cyan]  Hashing & Password Cracking Awareness",
                "[cyan]5[/cyan]  TLS/SSL Certificate Inspection",
                "[cyan]6[/cyan]  Classical Ciphers (Caesar / Vigenère)",
                "[cyan]0[/cyan]  Back to Main Menu",
            ]),
            title="[bold blue]Cryptography[/bold blue]",
            border_style="blue",
        ))

        choice = Prompt.ask("[bold]Choice[/bold]", choices=["0","1","2","3","4","5","6"])
        if choice == "0":
            break

        lesson = LESSONS[choice]
        console.print(Panel(lesson["theory"],
                            title=f"[bold yellow]Theory: {lesson['title']}[/bold yellow]",
                            border_style="yellow"))
        input("\n  Press ENTER to run the practical exercise...")

        if lesson["action"] == "encode_decode":
            text = Prompt.ask("Enter text to encode/hash")
            d = encode_decode_demo(text)
            t = Table(title="Encoding & Hashing Results", box=box.ROUNDED)
            t.add_column("Method", style="cyan")
            t.add_column("Output", style="yellow", no_wrap=False)
            for k, v in d.items():
                if k != "original":
                    t.add_row(k, str(v)[:120])
            console.print(t)

        elif lesson["action"] == "aes_demo":
            text = Prompt.ask("Plaintext to encrypt")
            result = aes_demo(text)
            if "error" in result:
                console.print(f"[red]{result['error']}[/red]")
            else:
                console.print(Panel(
                    f"[cyan]Key (256-bit):[/cyan] {result['key_hex']}\n"
                    f"[cyan]IV (128-bit):[/cyan]  {result['iv_hex']}\n"
                    f"[cyan]Ciphertext:[/cyan]    {result['ciphertext_hex'][:80]}...\n"
                    f"[cyan]Decrypted:[/cyan]     {result['decrypted']}\n"
                    f"[green]Round-trip match: {'✓' if result['match'] else '✗'}[/green]",
                    title="AES-256-CBC Demo", border_style="green"
                ))

        elif lesson["action"] == "rsa_demo":
            msg = Prompt.ask("Message to encrypt (max ~245 bytes for RSA-2048)")
            if len(msg.encode()) > 245:
                console.print("[red]Message too long for RSA-2048 OAEP.[/red]")
            else:
                result = rsa_demo(msg)
                if "error" in result:
                    console.print(f"[red]{result['error']}[/red]")
                else:
                    console.print(Panel(
                        f"[cyan]Public Key:[/cyan]\n{result['public_key'][:200]}...\n"
                        f"[cyan]Ciphertext (b64):[/cyan] {result['ciphertext_b64'][:80]}...\n"
                        f"[cyan]Decrypted:[/cyan] {result['decrypted']}\n"
                        f"[green]Round-trip match: {'✓' if result['match'] else '✗'}[/green]",
                        title="RSA-2048 OAEP Demo", border_style="green"
                    ))

        elif lesson["action"] == "hash_demo":
            text = Prompt.ask("Text to hash")
            algorithms_list = ["md5", "sha1", "sha256", "sha512", "sha3_256", "sha3_512"]
            t = Table(title="Hash Comparison", box=box.ROUNDED)
            t.add_column("Algorithm", style="cyan")
            t.add_column("Digest Length")
            t.add_column("Hash", style="yellow")
            t.add_column("Status", style="green")
            status_map = {
                "md5": "[red]BROKEN[/red]", "sha1": "[red]BROKEN[/red]",
                "sha256": "[green]Secure[/green]", "sha512": "[green]Secure[/green]",
                "sha3_256": "[green]Secure[/green]", "sha3_512": "[green]Secure[/green]",
            }
            for algo in algorithms_list:
                digest = hash_string(text, algo)
                t.add_row(algo.upper(), f"{len(digest)*4} bits", digest[:64], status_map.get(algo, ""))
            console.print(t)

        elif lesson["action"] == "cert_inspect":
            host = Prompt.ask("Hostname to inspect (e.g. google.com)")
            console.print(f"\n[yellow]Connecting to {host}:443...[/yellow]")
            data = inspect_cert(host)
            if data.get("error"):
                console.print(f"[red]Error: {data['error']}[/red]")
            else:
                cert = data["cert"]
                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))
                console.print(Panel(
                    f"[cyan]TLS Version:[/cyan]  {data['tls_version']}\n"
                    f"[cyan]Cipher:[/cyan]       {data['cipher']}\n"
                    f"[cyan]Subject CN:[/cyan]   {subject.get('commonName', 'N/A')}\n"
                    f"[cyan]Issuer:[/cyan]       {issuer.get('organizationName', 'N/A')}\n"
                    f"[cyan]Valid From:[/cyan]   {cert.get('notBefore')}\n"
                    f"[cyan]Valid To:[/cyan]     {cert.get('notAfter')}\n"
                    f"[cyan]SANs:[/cyan]         {', '.join(s[1] for s in cert.get('subjectAltName', [])[:5])}",
                    title=f"Certificate: {host}", border_style="cyan"
                ))
                log(f"TLS cert inspection: {host}")

        elif lesson["action"] == "classical_cipher":
            console.print("\n  [cyan]1[/cyan] Caesar Cipher   [cyan]2[/cyan] Vigenère Cipher")
            sub = Prompt.ask("Choose", choices=["1", "2"])
            text = Prompt.ask("Text")
            op = Prompt.ask("Operation", choices=["encrypt", "decrypt"])
            decrypt = op == "decrypt"

            if sub == "1":
                key = int(Prompt.ask("Shift (0-25)", default="13"))
                result = caesar_cipher(text, key, decrypt)
                console.print(Panel(
                    f"[cyan]Input:[/cyan]  {text}\n"
                    f"[cyan]Key:[/cyan]    shift={key}\n"
                    f"[cyan]Output:[/cyan] {result}",
                    title="Caesar Cipher", border_style="cyan"
                ))
                # Brute force demo
                console.print("\n[bold yellow]Brute-force all 26 keys:[/bold yellow]")
                for k in range(26):
                    console.print(f"  [{k:2d}] {caesar_cipher(text if not decrypt else result, k)}")
            else:
                key = Prompt.ask("Keyword (letters only)")
                result = vigenere_cipher(text, key, decrypt)
                console.print(Panel(
                    f"[cyan]Input:[/cyan]   {text}\n"
                    f"[cyan]Keyword:[/cyan] {key}\n"
                    f"[cyan]Output:[/cyan]  {result}",
                    title="Vigenère Cipher", border_style="cyan"
                ))

        console.print("\n[dim]Press ENTER to continue...[/dim]")
        input()
