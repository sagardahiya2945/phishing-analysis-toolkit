# Phishing Email Analysis Toolkit

A command-line tool that dissects a raw `.eml` file the way a SOC analyst
would: it checks the headers and authentication results, scores every URL
with phishing heuristics, inspects attachments down to their magic bytes,
extracts IOCs, and produces a report with a **0–100 risk score** and a
verdict — **Clean / Suspicious / Malicious**.

Everything runs **fully offline** using only the Python standard library.
No API keys, no network calls — you can run it on an air-gapped analysis
VM, which is exactly where tools like this belong.

## Why I built this

Phishing is still the #1 initial-access vector in incident reports, and
"look at the headers, hover the links, hash the attachment" is the daily
triage loop for a tier-1 analyst. I wanted to automate the checks I was
doing by hand and — more importantly — force myself to write down *why*
each signal matters, with weights, instead of relying on gut feeling.

## Features

**Header analysis**
- From vs Reply-To domain mismatch (you see one sender, replies go elsewhere)
- Return-Path (envelope sender) differing from the visible From
- Received-chain hop count and sending IPs
- Authentication-Results parsing: SPF / DKIM / DMARC pass–fail
- Display-name brand impersonation (`"PayPal Security" <x@random-domain>`)

**URL analysis** — every link is extracted (plain text + HTML anchors),
defanged for safe reporting, and scored for:
- IP-literal hosts (`http://185.220.x.x/login`)
- The `@` trick (`http://paypal.com@evil.com` really goes to `evil.com`)
- Anchor text that shows one domain but links to another
- Brand names hidden in subdomains (`paypal.secure-login.evil.top`)
- Punycode / homograph hosts (`xn--…`)
- Known URL shorteners, excessive subdomain depth, high-abuse TLDs

**Attachment analysis**
- SHA256 hash of every attachment (ready to look up / block)
- Magic-byte file-type detection vs the claimed extension
  (a "PDF" whose bytes start with `MZ` is not a PDF)
- Dangerous extensions (`.exe`, `.scr`, `.js`, `.iso`, `.lnk`, …)
- Double extensions (`invoice.pdf.exe`)

**IOC extraction** — defanged domains, IPs, URLs and SHA256 hashes in one
list, in both the Markdown and JSON reports.

## How the scoring works

Each finding contributes weighted points; the total is clamped to 0–100.

| Signal | Points |
|---|---|
| DMARC fail / SPF fail | +20 |
| DKIM fail | +15 |
| From/Reply-To mismatch | +20 |
| Return-Path mismatch | +10 |
| Display-name brand impersonation | +20 |
| Dangerous attachment type | +25 |
| Attachment magic/extension mismatch | +25 |
| Double extension | +20 |
| Suspicious URL | up to +30 (half its heuristic score, capped) |

**Verdicts:** `0–19 Clean` · `20–49 Suspicious` · `50+ Malicious`

The weights are deliberately conservative: no single weak signal (like an
odd TLD) can convict an email on its own — it takes a *combination*, which
is how real phishing actually looks.

## Installation

Nothing to install. Python 3.9+ and the standard library are all it needs.

```bash
git clone <this-repo>
cd phishing-toolkit
python3 phish_analyzer.py --help
```

(Only the test suite needs an extra package: `pip install pytest`.)

## Usage

```bash
# Markdown report (default)
python3 phish_analyzer.py samples/01-phishing-paypal.eml

# Machine-readable JSON — pipe it into jq, a SIEM, a notebook, anything
python3 phish_analyzer.py samples/01-phishing-paypal.eml --format json
```

## Demo

Three sample emails ship in `samples/` (full reports in `samples/output/`):

| Sample | Verdict | Score |
|---|---|---|
| `01-phishing-paypal.eml` | **Malicious** | 100/100 |
| `02-suspicious-bank.eml` | **Suspicious** | 37/100 |
| `03-legit-github.eml` | **Clean** | 0/100 |

Excerpt from the phishing sample's report:

```
# Phishing Analysis Report — samples/01-phishing-paypal.eml

**Verdict: Malicious**  |  **Risk score: 100/100**

## Message summary
- From: PayPal Security <security@secure-login-center.xyz>
- Subject: URGENT: Your account has been limited - verify within 24 hours
- Authentication: SPF=fail, DKIM=fail, DMARC=fail

## Findings
- [HIGH +30] Suspicious URL (75 pts): hxxp://paypal[.]com@185[.]220[.]101[.]47/secure/login
  — host is a raw IP address; '@' in URL; anchor text shows www.paypal.com
  but the link actually goes to 185.220.101.47
- [HIGH +25] Dangerous attachment type: PayPal_Invoice.pdf.exe
- [HIGH +20] From / Reply-To domain mismatch
- [HIGH +20] SPF fail
- [HIGH +20] DMARC fail
- [HIGH +20] Display name impersonates a brand
- [HIGH +20] Double-extension attachment: PayPal_Invoice.pdf.exe
- [HIGH +15] DKIM fail

## Attachments
- PayPal_Invoice.pdf.exe — detected: Windows executable (PE),
  sha256 6f2b01debb2d0a9fd0100aae1ea2091c77d4c0ef339a2cc5e96432cc7b9e4307
```

## Tests

```bash
python3 -m pytest tests/ -v
# 18 passed — including one test per sample pinning its expected verdict,
# so a heuristic change can't silently alter behaviour.
```

## What I learned / detection notes

- **Authentication results are the strongest header signal, but they're
  not the whole story.** Plenty of real phishing passes SPF/DKIM because
  attackers send from infrastructure they control — the checks prove the
  mail came from *that domain*, not that the domain is the brand it
  claims to be. That's why the display-name and brand-in-subdomain checks
  exist.
- **The `@` trick and anchor mismatch are pure parsing wins.** Both are
  invisible in a mail client and obvious the moment you parse the URL
  properly instead of reading it.
- **Magic bytes don't lie; extensions do.** Checking the first bytes of
  an attachment is a five-line function and it catches the oldest
  disguise in the book.
- **Scoring is a trade-off, not a truth machine.** My first weights
  flagged legitimate marketing mail (shorteners + tracking subdomains)
  as Malicious. Capping per-URL contribution and requiring combinations
  of signals fixed most false positives — tuning against samples taught
  me more about detection engineering than the parsing did.
- **Known limits:** no Public Suffix List (I approximate registrable
  domains), no sandboxing/detonation, no reputation lookups — by design,
  since the tool is offline. A natural next step is optional VirusTotal
  hash lookups and proper PSL handling.

## Project structure

```
phishing-toolkit/
├── phish_analyzer.py        # the whole toolkit (stdlib only)
├── samples/
│   ├── 01-phishing-paypal.eml
│   ├── 02-suspicious-bank.eml
│   ├── 03-legit-github.eml
│   └── output/              # saved demo reports (md + json)
└── tests/
    └── test_phish_analyzer.py
```

---

*Built by Sagar Dahiya — final-year BSc Cyber Security student.
Sample emails are hand-crafted fixtures; the "malicious" attachment is an
inert text payload with a fake PE header, not real malware.*
