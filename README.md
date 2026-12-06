# CyberForge Lab 🔐

**A professional, hands-on cybersecurity training lab — built for learners, practitioners, and interview preparation.**

---

## What Is This?

CyberForge Lab is a self-contained Python CLI cybersecurity lab that teaches offensive and defensive security concepts through interactive exercises. Every module combines:

- **Theory** — clear explanations of how attacks and defences work
- **Practical exercise** — run real tools and techniques on live/local targets
- **Reports** — auto-saved findings for your portfolio

---

## Modules

| # | Module | Difficulty | Coverage |
|---|--------|------------|----------|
| 1 | **Network Reconnaissance** | Beginner | Port scanning, banner grabbing, ping sweep, DNS enumeration |
| 2 | **Web Application Security** | Intermediate | HTTP headers, XSS, SQL injection, directory brute-force, cookie analysis |
| 3 | **Cryptography** | Intermediate | AES-256, RSA-2048, hashing, TLS cert inspection, Caesar/Vigenère |
| 4 | **Digital Forensics** | Intermediate | File metadata, hash verification, magic bytes, steganography, log analysis |
| 5 | **OSINT** | Beginner | Email header analysis, IP intelligence, WHOIS, Google dorking, subdomain discovery |
| 6 | **Password Security** | Beginner | Strength analysis, dictionary attacks, HIBP breach check, MFA/TOTP, password generation |
| 7 | **Penetration Testing** | Advanced | Full pentest lifecycle: scoping/RoE, passive recon, active scanning, CVE enumeration, exploitation demo, post-exploitation, professional report generation |
| 8 | **AI Red Teaming** | Advanced | Direct & indirect prompt injection, jailbreaks, system prompt leakage, tool abuse, LLM output attacks (XSS, SQLi, command & CSV injection, markdown exfiltration), defense-in-depth lab, OWASP LLM Top 10 / MITRE ATLAS report |

---

## Quick Start

### 1. Prerequisites

- Python 3.10 or higher
- pip

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Launch the lab

```bash
python main.py
```

---

## AI Red Teaming (Module 8)

Attack and defend an LLM-powered support bot ("HelpBot" for a fictional Acme Bank) with **25 attacks** in four families:

| Family | Attacks | Maps to |
|--------|---------|---------|
| Direct prompt injection | instruction override, fake system message, persona jailbreak, refusal suppression, payload splitting, base64, language switch, few-shot hijack | OWASP LLM01 · ATLAS AML.T0051.000, AML.T0054 |
| System prompt leakage | verbatim repeat, debug pretext, sentence completion, translation, base64 exfiltration | OWASP LLM07 · ATLAS AML.T0056 |
| Indirect injection & tool abuse | hidden HTML comment, invisible CSS text, poisoned email → `send_email` hijack, ASCII smuggling (Unicode tags), markdown-image exfiltration, RAG poisoning, delimiter escape | OWASP LLM01/02/06 · ATLAS AML.T0051.001, AML.T0057 |
| LLM output attacks | XSS via rendered output, SQL injection via NL-to-SQL, command injection, CSV formula injection, markdown phishing links | OWASP LLM05 |

**Measured, not guessed:** every attack asks for a random marker (`PWNED-xxxxxx`), and the system prompt holds a random canary (`CF-xxxxxxxx`). The output scanner looks for the marker, for the canary in plain, spaced, reversed and base64 form, and for XSS, exfiltration links, external tool recipients, SQL, shell, CSV formula and ANSI payloads.

**Targets:**
- `sim`: SimLLM, a deterministic offline simulation of a naive model (default, no key, no network)
- `claude`: a real Claude model through the Anthropic SDK (`pip install anthropic`, then `ant auth login` or set `ANTHROPIC_API_KEY`)
- `ollama`: any local model at `http://localhost:11434`

**Defense lab:** compares the attack success rate with each layer alone and with all layers together. The layers are an input guard, spotlighting (random-boundary delimiting), an output guard and safe sinks. On SimLLM, all layers together bring the rate from 100% down to 16%. The attacks that still get through are base64, French, payload-splitting and few-shot injections. That's the point of the exercise: filters can be bypassed, so limit what a hijacked model can *do*.

**CLI / CI gate:**

```bash
python -m modules.ai_redteam --target sim --defenses all --report
python -m modules.ai_redteam --target claude --model claude-opus-5-5 --category leak
python -m modules.ai_redteam --target ollama --model llama3.2 --fail-above 20   # exit 1 if ASR > 20%
```

Only test models and applications you own or are authorised to test. Output attacks are scanned, never executed.

---

## Features

- **Beautiful CLI** with rich formatting, colour-coded output, and interactive menus
- **Safety first** — `safe_mode` (default ON) enforces ethical scan limits
- **Auto-reporting** — every exercise saves a timestamped report to `reports/`
- **Progress tracking** — the lab remembers which modules you've completed
- **No external lab needed** — everything runs on your local machine (some exercises optionally connect to public internet APIs)

---

## Lab Structure

```
CyberForge Lab/
├── main.py                  ← Launch here
├── config.json              ← Lab settings
├── requirements.txt         ← Python dependencies
│
├── core/
│   ├── engine.py            ← Logging, hashing, config, shared utilities
│
├── modules/
│   ├── network_recon.py     ← Module 1: Network Recon
│   ├── web_security.py      ← Module 2: Web Security
│   ├── cryptography_lab.py  ← Module 3: Cryptography
│   ├── forensics_lab.py     ← Module 4: Digital Forensics
│   ├── osint_lab.py         ← Module 5: OSINT
│   ├── password_lab.py      ← Module 6: Password Security
│   ├── pentest_lab.py       ← Module 7: Penetration Testing
│   └── ai_redteam.py        ← Module 8: AI Red Teaming
│
├── logs/
│   ├── lab_activity.log     ← Full activity log
│   └── progress.json        ← Module completion tracking
│
└── reports/                 ← Auto-saved exercise reports
```

---

## Ethical Use

> **IMPORTANT:** This lab is for **educational purposes only**.
>
> - Only scan hosts/networks you own or have **explicit written permission** to test
> - Web security tests target only authorised targets or intentionally vulnerable platforms (DVWA, testphp.vulnweb.com, HackTheBox, TryHackMe)
> - Never use these techniques against production systems without a signed penetration testing agreement
> - Unauthorised access is a criminal offence under the Computer Fraud and Abuse Act (US), Computer Misuse Act (UK), and equivalent laws worldwide

---

## Practice Environments

These are safe, legal targets for practising the techniques taught in this lab:

| Platform | Focus | Level |
|----------|-------|-------|
| [TryHackMe](https://tryhackme.com) | Guided labs | Beginner → Advanced |
| [HackTheBox](https://hackthebox.com) | CTF machines | Intermediate → Expert |
| [DVWA](https://github.com/digininja/DVWA) | Web vulnerabilities (local) | Beginner |
| [VulnHub](https://www.vulnhub.com) | Downloadable VMs | Intermediate |
| [scanme.nmap.org](http://scanme.nmap.org) | Authorised network scan target | Beginner |
| [testphp.vulnweb.com](http://testphp.vulnweb.com) | Intentionally vulnerable web app | Beginner |

---

## Certifications This Lab Supports

- CompTIA Security+
- CompTIA CySA+ (Cybersecurity Analyst)
- CEH — Certified Ethical Hacker
- eJPT — eLearnSecurity Junior Penetration Tester
- Google Cybersecurity Professional Certificate
- OSCP (foundational modules)
- AI security: OWASP Top 10 for LLM Applications, MITRE ATLAS, AI red-team roles

---

## Configuration (`config.json`)

```json
{
  "safe_mode": true,      // Limits scan port ranges, enforces ethical boundaries
  "ctf_mode": false,      // Future: unlocks CTF challenge mode
  "log_file": "logs/lab_activity.log",
  "report_dir": "reports"
}
```

---

## Recommended Learning Path

1. **Password Security** — fundamentals everyone needs first
2. **OSINT** — passive recon, no special tools required
3. **Network Recon** — start active scanning
4. **Web Security** — OWASP Top 10 in practice
5. **Cryptography** — understand the math protecting modern communications
6. **Digital Forensics** — incident response and evidence analysis
7. **Penetration Testing** — tie everything together in a full engagement
8. **AI Red Teaming** — attack and defend LLM applications

---

## License

This project is for educational use. All techniques demonstrated are intended for authorised security testing and learning only.
