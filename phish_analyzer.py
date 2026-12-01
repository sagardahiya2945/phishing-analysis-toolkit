#!/usr/bin/env python3
"""
phish_analyzer.py — Phishing Email Analysis Toolkit
====================================================

Parses a raw .eml file and produces an analyst-style report with:

  * Header analysis  — From / Reply-To / Return-Path consistency, the
                       Received chain, and SPF / DKIM / DMARC results.
  * URL analysis     — every link extracted, defanged for safe display,
                       and scored with heuristics (IP-literal hosts,
                       punycode, shorteners, '@' tricks, anchor-text vs
                       href mismatch, suspicious TLDs, brand-in-subdomain).
  * Attachment checks — SHA256 hashes, magic-byte vs extension mismatch,
                       dangerous / double extensions.
  * IOC extraction   — domains, IPs, URLs and hashes in one clean list.
  * A 0–100 risk score and a verdict: Clean / Suspicious / Malicious.

Everything runs offline with the Python standard library only — no API
keys, no network calls, nothing leaves the machine. That matters: you
should be able to run this on an air-gapped analysis VM.

Usage:
    python3 phish_analyzer.py sample.eml              # Markdown report
    python3 phish_analyzer.py sample.eml --format json

Author: Sagar Dahiya (BSc Cyber Security, final year)
"""

import argparse
import base64
import hashlib
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

# --------------------------------------------------------------------------
# Reference data used by the heuristics
# --------------------------------------------------------------------------

# Well-known URL shorteners: the real destination is hidden behind them.
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
    "tiny.cc", "s.id", "bl.ink", "short.io", "trib.al",
}

# TLDs that are cheap/free and therefore heavily abused in phishing kits.
# (Plenty of legitimate sites use them too — this is a weak signal only.)
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "buzz", "work",
    "live", "online", "site", "fun", "icu", "rest", "gq", "tk",
    "ml", "cf", "ga", "su", "pw", "cc",
}

# Brands most commonly impersonated in phishing. Used to spot the
# "brand name appears in the subdomain but the real domain is unrelated"
# pattern, e.g. paypal.secure-login.example.com.
BRANDS = {
    "paypal", "apple", "microsoft", "amazon", "google", "netflix",
    "facebook", "instagram", "chase", "wellsfargo", "bankofamerica",
    "hdfc", "sbi", "icici", "steam", "binance", "coinbase", "dhl",
    "fedex", "irs", "hmrc",
}

# Extensions that should never need to arrive by email for a normal user.
DANGEROUS_EXTENSIONS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs",
    "vbe", "wsf", "wsh", "ps1", "msi", "jar", "hta", "lnk", "iso",
    "img", "dmg", "reg", "cpl", "dll", "sys",
}

# Magic-byte signatures for the file types we can identify reliably.
# Maps the first bytes of a file to (type name, expected extensions).
MAGIC_SIGNATURES = [
    (b"\x7fELF",                 "ELF executable",        {"elf", "bin", ""}),
    (b"MZ",                      "Windows executable (PE)", {"exe", "dll", "scr", "com"}),
    (b"\xff\xd8\xff",            "JPEG image",            {"jpg", "jpeg"}),
    (b"\x89PNG\r\n\x1a\n",       "PNG image",             {"png"}),
    (b"GIF8",                    "GIF image",             {"gif"}),
    (b"%PDF",                    "PDF document",          {"pdf"}),
    (b"PK\x03\x04",              "ZIP archive",           {"zip", "docx", "xlsx", "pptx", "jar", "apk", "odt"}),
    (b"\x1f\x8b",                "GZIP archive",          {"gz", "tgz"}),
    (b"Rar!",                    "RAR archive",           {"rar"}),
    (b"7z\xbc\xaf\x27\x1c",      "7-Zip archive",         {"7z"}),
    (b"\xd0\xcf\x11\xe0",        "OLE2 (legacy Office)",  {"doc", "xls", "ppt", "msi"}),
    (b"#!",                      "Script (shebang)",      {"sh", "py", "pl", ""}),
]

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|in|info|biz|top|xyz|click|site|online|live|zip|tk|ml|cf|gq|ru|su|pw|icu|fun|buzz|work|rest|link|gov|edu|de|uk|jp|cn|br|au|ca|fr|it|es|nl|se|no|fi|dk|pl|cz|hu|ro|bg|hr|rs|ua|by|kz|uz|az|ge|am|md|al|mk|me|ba|si|sk|lt|lv|ee|gr|pt|ie|at|ch|be|lu|is|mt|cy|ad|mc|li|sm|va|gi|je|gg|im|fo|gl|ax|sj|bv|hm|aq|tf|gs|fk|io|sh|ac|ta)\b", re.IGNORECASE)


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def domain_of(address_header):
    """Pull the (lowercased) domain out of an address header value."""
    _, addr = parseaddr(address_header or "")
    if "@" in addr:
        return addr.rsplit("@", 1)[-1].strip().lower()
    return ""


def registrable_domain(hostname):
    """
    Very small 'registrable domain' approximation: last two labels,
    or last three for common second-level TLDs like co.uk / com.au.
    A real analyst would use the Public Suffix List; this is enough
    to compare 'is the brand actually the owner of this domain?'.
    """
    parts = [p for p in (hostname or "").lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    two_level = {"co.uk", "com.au", "co.in", "com.br", "co.jp", "co.nz",
                 "com.sg", "com.hk", "co.za", "com.mx", "com.ar"}
    if ".".join(parts[-2:]) in two_level:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def defang_url(url):
    """Make a URL safe to paste into a report: hxxp + dotted brackets."""
    out = re.sub(r"^https?", lambda m: "hxxps" if m.group(0).lower() == "https" else "hxxp",
                 url, flags=re.IGNORECASE)
    # Defang dots in the host part only (keep path readable).
    m = re.match(r"(hxxps?://)([^/]+)(.*)", out, flags=re.IGNORECASE | re.DOTALL)
    if m:
        out = m.group(1) + m.group(2).replace(".", "[.]") + m.group(3)
    return out


def defang_domain(domain):
    return domain.replace(".", "[.]")


# --------------------------------------------------------------------------
# Header analysis
# --------------------------------------------------------------------------

def analyse_headers(msg):
    """
    Returns (findings, auth_summary, ioc_domains, ioc_ips).
    Each finding is a dict: {severity, points, title, detail}.
    Severity is informational — the points drive the score.
    """
    findings = []

    def add(severity, points, title, detail):
        findings.append({"severity": severity, "points": points,
                         "title": title, "detail": detail})

    from_hdr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    from_domain = domain_of(from_hdr)
    reply_domain = domain_of(reply_to)
    return_domain = domain_of(return_path)

    # --- From vs Reply-To: a classic phish layout. The victim sees a
    # trusted From, but replies (and often the conversation) go elsewhere.
    if reply_to and reply_domain and from_domain and reply_domain != from_domain:
        add("high", 20, "From / Reply-To domain mismatch",
            f"From domain is {from_domain} but replies go to {reply_domain}. "
            "The visible sender is not who receives the reply.")

    # --- Return-Path mismatch: the bounce/envelope sender differs from
    # the visible From — common when mail is sent from unrelated infra.
    if return_path and return_domain and from_domain and return_domain != from_domain:
        add("medium", 10, "Return-Path domain differs from From",
            f"Envelope sender domain is {return_domain}, From domain is {from_domain}.")

    # --- Authentication-Results: SPF / DKIM / DMARC verdicts stamped by
    # the receiving server. These are the strongest header signals.
    auth_summary = {"spf": "not present", "dkim": "not present", "dmarc": "not present"}
    auth_raw = " ".join(msg.get_all("Authentication-Results", []) or [])
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(mech + r"=(pass|fail|softfail|neutral|none|temperror|permerror)",
                      auth_raw, re.IGNORECASE)
        if m:
            auth_summary[mech] = m.group(1).lower()

    if auth_summary["spf"] in ("fail", "softfail"):
        add("high", 20, f"SPF {auth_summary['spf']}",
            "The sending server was not authorised by the From domain's SPF record.")
    if auth_summary["dkim"] == "fail":
        add("high", 15, "DKIM fail",
            "The DKIM signature did not verify — the message was not signed "
            "by, or was altered after leaving, the claiming domain.")
    if auth_summary["dmarc"] == "fail":
        add("high", 20, "DMARC fail",
            "The message failed DMARC alignment — the From domain's own "
            "policy says this mail is not legitimately from them.")
    if auth_summary["dmarc"] == "not present" and auth_summary["spf"] == "not present":
        add("low", 5, "No SPF/DMARC results present",
            "The receiving server recorded no authentication results, so "
            "the sender's identity could not be verified from headers.")

    # --- Received chain: how many hops, and which IPs touched the mail.
    received = msg.get_all("Received", []) or []
    ioc_ips = set()
    for hop in received:
        for ip in re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", hop):
            ioc_ips.add(ip)
    if len(received) == 0:
        add("medium", 10, "No Received headers",
            "Legitimate mail accumulates Received headers at every hop. "
            "A message with none was likely crafted or injected locally.")

    # --- Display-name spoofing: 'PayPal Security <x@random-domain>' —
    # the brand is in the display name, not the actual domain.
    display_name, _ = parseaddr(from_hdr)
    if display_name and from_domain:
        name_l = display_name.lower()
        for brand in BRANDS:
            if brand in name_l and brand not in registrable_domain(from_domain):
                add("high", 20, "Display name impersonates a brand",
                    f"Display name claims '{display_name}' but the actual "
                    f"sending domain is {from_domain}.")
                break

    return findings, auth_summary, ioc_ips


# --------------------------------------------------------------------------
# URL analysis
# --------------------------------------------------------------------------

class AnchorParser(HTMLParser):
    """Collect (href, visible text) pairs from <a> tags in the HTML body."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href", "")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.anchors.append((self._href, " ".join("".join(self._text).split())))
            self._href = None
            self._text = []


def score_url(url, anchor_text=None):
    """
    Heuristic scoring for a single URL.
    Returns (points, reasons list).
    """
    points = 0
    reasons = []
    try:
        parsed = urlparse(url)
    except ValueError:
        return 15, ["URL could not be parsed cleanly"]
    host = (parsed.hostname or "").lower()
    if not host:
        return 0, reasons

    # IP-literal host: real services almost never link to raw IPs.
    if IPV4_RE.match(host) or ":" in host:  # ':' => IPv6 literal
        points += 25
        reasons.append("host is a raw IP address, not a domain")

    # Punycode: can be legitimate IDN, but in phishing it is the
    # homograph-attack workhorse (xn--pple-43d... pretending to be apple).
    if "xn--" in host:
        points += 20
        reasons.append("punycode host (possible homograph / IDN spoof)")

    reg = registrable_domain(host)

    # Known shortener: hides the real destination.
    if reg in URL_SHORTENERS or host in URL_SHORTENERS:
        points += 15
        reasons.append("URL shortener hides the real destination")

    # Deep subdomain chains: a.b.c.d.e.example.com style padding.
    labels = [p for p in host.split(".") if p]
    if len(labels) >= 5:
        points += 15
        reasons.append(f"excessive subdomains ({len(labels)} labels)")

    # The '@' trick: everything before @ is treated as 'userinfo' by
    # browsers, so http://trusted.com@evil.com really goes to evil.com.
    if "@" in parsed.netloc:
        points += 25
        reasons.append("'@' in URL — the real host is after the '@'")

    # Suspicious TLD (weak signal on its own).
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        points += 10
        reasons.append(f"suspicious / high-abuse TLD (.{tld})")

    # Brand in the subdomain chain but NOT the registrable domain:
    # paypal.com.malicious.top — the oldest trick in the book.
    subdomain_part = ".".join(labels[:-2]) if len(labels) > 2 else ""
    for brand in BRANDS:
        if brand in subdomain_part and brand not in reg:
            points += 25
            reasons.append(f"brand '{brand}' appears in subdomains but the "
                           f"real domain is {reg}")
            break
        if brand in reg.replace("-", "") and brand not in reg.split(".")[0]:
            points += 10
            reasons.append(f"brand-like string '{brand}' embedded in domain {reg}")
            break

    # Anchor text that *looks like* one URL but links somewhere else.
    if anchor_text:
        text_url = URL_RE.search(anchor_text)
        if text_url:
            text_host = (urlparse(text_url.group(0)).hostname or "").lower()
            if text_host and text_host != host:
                points += 25
                reasons.append(f"anchor text shows {text_host} but the link "
                               f"actually goes to {host}")
        elif "." in anchor_text and " " not in anchor_text.strip():
            # Anchor is a bare domain-like string, e.g. 'www.paypal.com'
            shown = anchor_text.strip().lower().lstrip("www.")
            if shown and shown != host and not host.endswith("." + shown):
                points += 15
                reasons.append(f"anchor text '{anchor_text.strip()}' does not "
                               f"match link host {host}")

    return points, reasons


def analyse_urls(msg):
    """Extract URLs from plain + HTML bodies, score them, collect IOCs."""
    plain_bodies, html_bodies = [], []
    if msg.is_multipart():
        parts = msg.walk()
    else:
        parts = [msg]
    for part in parts:
        ctype = part.get_content_type()
        if ctype == "text/plain":
            try:
                plain_bodies.append(part.get_content())
            except Exception:
                pass
        elif ctype == "text/html":
            try:
                html_bodies.append(part.get_content())
            except Exception:
                pass

    anchors = []          # (href, text)
    for html in html_bodies:
        parser = AnchorParser()
        try:
            parser.feed(html)
        except Exception:
            pass
        anchors.extend(parser.anchors)

    anchor_by_url = {}
    for href, text in anchors:
        if href and href.lower().startswith(("http://", "https://")):
            anchor_by_url.setdefault(href, text)

    found = set()
    for body in plain_bodies + html_bodies:
        for u in URL_RE.findall(body):
            found.add(u.rstrip(".,;"))
    found.update(anchor_by_url.keys())

    results = []
    findings = []
    for url in sorted(found):
        pts, reasons = score_url(url, anchor_by_url.get(url))
        results.append({"url": url, "defanged": defang_url(url),
                        "score": pts, "reasons": reasons})
        if pts >= 25:
            findings.append({
                "severity": "high" if pts >= 40 else "medium",
                "points": min(pts // 2, 30),   # cap per-URL contribution
                "title": f"Suspicious URL ({pts} pts): {defang_url(url)}",
                "detail": "; ".join(reasons),
            })
    return results, findings, plain_bodies, html_bodies


# --------------------------------------------------------------------------
# Attachment analysis
# --------------------------------------------------------------------------

def detect_magic(data):
    """Return (type_name, expected_extensions) from magic bytes, or (None, set())."""
    for signature, name, exts in MAGIC_SIGNATURES:
        if data.startswith(signature):
            return name, exts
    return None, set()


def analyse_attachments(msg):
    results, findings = [], []

    def add(severity, points, title, detail):
        findings.append({"severity": severity, "points": points,
                         "title": title, "detail": detail})

    for part in msg.walk():
        filename = part.get_filename()
        if not filename:
            continue
        payload = part.get_payload(decode=True) or b""
        sha256 = hashlib.sha256(payload).hexdigest()
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        magic_name, magic_exts = detect_magic(payload)

        issues = []

        # Dangerous extension arriving by email.
        if ext in DANGEROUS_EXTENSIONS:
            issues.append(f"dangerous file type (.{ext})")
            add("high", 25, f"Dangerous attachment type: {filename}",
                f".{ext} files are executable/scriptable and a top malware "
                "delivery vector.")

        # Double extension: invoice.pdf.exe — Explorer hides the last one
        # only if the user has extensions hidden, making it look like a PDF.
        name_parts = filename.lower().split(".")
        if len(name_parts) >= 3 and name_parts[-1] in DANGEROUS_EXTENSIONS:
            issues.append("double extension ending in an executable type")
            add("high", 20, f"Double-extension attachment: {filename}",
                "The real extension is the last one; the middle one is "
                "there to make the file look harmless.")

        # Magic bytes vs extension: the file is not what it claims to be.
        if magic_name and ext and ext not in magic_exts:
            issues.append(f"content is {magic_name} but extension is .{ext}")
            add("high", 25, f"Attachment type mismatch: {filename}",
                f"Magic bytes say '{magic_name}' but the file is named "
                f".{ext} — the extension is lying about the content.")

        results.append({
            "filename": filename,
            "size_bytes": len(payload),
            "sha256": sha256,
            "extension": ext,
            "detected_type": magic_name or "unknown",
            "issues": issues,
        })
    return results, findings


# --------------------------------------------------------------------------
# IOC extraction + scoring + report assembly
# --------------------------------------------------------------------------

def extract_iocs(msg, url_results, attachment_results, header_ips):
    domains, ips, urls, hashes = set(), set(header_ips), set(), set()
    for r in url_results:
        urls.add(r["defanged"])
        host = (urlparse(r["url"]).hostname or "").lower()
        if host:
            if IPV4_RE.match(host):
                ips.add(host)
            else:
                domains.add(defang_domain(host))
    for a in attachment_results:
        hashes.add(a["sha256"])
    for d in (domain_of(msg.get("From", "")),
              domain_of(msg.get("Reply-To", "")),
              domain_of(msg.get("Return-Path", ""))):
        if d:
            domains.add(defang_domain(d))
    return {"domains": sorted(domains), "ips": sorted(ips),
            "urls": sorted(urls), "sha256": sorted(hashes)}


def verdict_for(score):
    if score >= 50:
        return "Malicious"
    if score >= 20:
        return "Suspicious"
    return "Clean"


def analyse(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    header_findings, auth, header_ips = analyse_headers(msg)
    url_results, url_findings, _, _ = analyse_urls(msg)
    att_results, att_findings = analyse_attachments(msg)

    findings = header_findings + url_findings + att_findings
    score = max(0, min(100, sum(f["points"] for f in findings)))

    return {
        "file": path,
        "subject": str(msg.get("Subject", "(no subject)")),
        "from": str(msg.get("From", "")),
        "to": str(msg.get("To", "")),
        "date": str(msg.get("Date", "")),
        "authentication": auth,
        "received_hops": len(msg.get_all("Received", []) or []),
        "risk_score": score,
        "verdict": verdict_for(score),
        "findings": findings,
        "urls": url_results,
        "attachments": att_results,
        "iocs": extract_iocs(msg, url_results, att_results, header_ips),
    }


# --------------------------------------------------------------------------
# Report rendering
# --------------------------------------------------------------------------

def render_markdown(r):
    lines = []
    lines.append(f"# Phishing Analysis Report — {r['file']}")
    lines.append("")
    lines.append(f"**Verdict: {r['verdict']}**  |  **Risk score: {r['risk_score']}/100**")
    lines.append("")
    lines.append("## Message summary")
    lines.append(f"- From: {r['from']}")
    lines.append(f"- To: {r['to']}")
    lines.append(f"- Subject: {r['subject']}")
    lines.append(f"- Date: {r['date']}")
    lines.append(f"- Received hops: {r['received_hops']}")
    lines.append(f"- Authentication: SPF={r['authentication']['spf']}, "
                 f"DKIM={r['authentication']['dkim']}, DMARC={r['authentication']['dmarc']}")
    lines.append("")
    lines.append("## Findings")
    if not r["findings"]:
        lines.append("- None. No red flags were detected by the heuristics.")
    for f in sorted(r["findings"], key=lambda x: -x["points"]):
        lines.append(f"- **[{f['severity'].upper()} +{f['points']}] {f['title']}** — {f['detail']}")
    lines.append("")
    lines.append("## URLs (defanged)")
    if not r["urls"]:
        lines.append("- None found.")
    for u in r["urls"]:
        reasons = f" — {'; '.join(u['reasons'])}" if u["reasons"] else ""
        lines.append(f"- `{u['defanged']}` (score {u['score']}){reasons}")
    lines.append("")
    lines.append("## Attachments")
    if not r["attachments"]:
        lines.append("- None.")
    for a in r["attachments"]:
        issues = f" ⚠ {'; '.join(a['issues'])}" if a["issues"] else ""
        lines.append(f"- {a['filename']} — {a['size_bytes']} bytes, "
                     f"detected: {a['detected_type']}, sha256 `{a['sha256']}`{issues}")
    lines.append("")
    lines.append("## IOCs")
    for kind in ("domains", "ips", "urls", "sha256"):
        values = r["iocs"][kind]
        lines.append(f"- **{kind}**: {', '.join(values) if values else 'none'}")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Analyse a raw .eml file for phishing indicators (offline).")
    parser.add_argument("eml", help="Path to the .eml file to analyse")
    parser.add_argument("--format", choices=("md", "json"), default="md",
                        help="Report format (default: md)")
    args = parser.parse_args(argv)

    try:
        report = analyse(args.eml)
    except FileNotFoundError:
        print(f"error: no such file: {args.eml}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
