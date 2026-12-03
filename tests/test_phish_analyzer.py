"""
Tests for phish_analyzer.py — run with:  python3 -m pytest tests/ -v

The sample-based tests are the important ones: they pin the expected
verdict for each fixture email so a future heuristic tweak can't
silently change behaviour.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import phish_analyzer as pa

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


# ---------------------------------------------------------------- verdicts

def test_phishing_sample_is_malicious():
    r = pa.analyse(str(SAMPLES / "01-phishing-paypal.eml"))
    assert r["verdict"] == "Malicious"
    assert r["risk_score"] >= 50


def test_suspicious_sample_is_suspicious():
    r = pa.analyse(str(SAMPLES / "02-suspicious-bank.eml"))
    assert r["verdict"] == "Suspicious"
    assert 20 <= r["risk_score"] < 50


def test_legit_sample_is_clean():
    r = pa.analyse(str(SAMPLES / "03-legit-github.eml"))
    assert r["verdict"] == "Clean"
    assert r["risk_score"] < 20
    assert r["findings"] == []


# ---------------------------------------------------------------- headers

def test_phishing_auth_failures_detected():
    r = pa.analyse(str(SAMPLES / "01-phishing-paypal.eml"))
    assert r["authentication"] == {"spf": "fail", "dkim": "fail", "dmarc": "fail"}
    titles = " ".join(f["title"] for f in r["findings"])
    assert "Reply-To domain mismatch" in titles
    assert "Display name impersonates a brand" in titles


def test_legit_auth_all_pass():
    r = pa.analyse(str(SAMPLES / "03-legit-github.eml"))
    assert r["authentication"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


# ---------------------------------------------------------------- URLs

def test_ip_literal_host_scores():
    pts, reasons = pa.score_url("http://185.220.101.47/login")
    assert pts >= 25
    assert any("IP address" in x for x in reasons)


def test_at_sign_trick_scores():
    pts, reasons = pa.score_url("http://paypal.com@evil.example.com/")
    assert pts >= 25
    assert any("'@'" in x for x in reasons)


def test_brand_in_subdomain_scores():
    pts, reasons = pa.score_url("http://paypal.secure-login.example-top.com/")
    assert any("brand 'paypal'" in x for x in reasons)


def test_punycode_scores():
    pts, reasons = pa.score_url("http://xn--pple-43d.com/login")
    assert pts >= 20
    assert any("punycode" in x for x in reasons)


def test_shortener_scores():
    pts, reasons = pa.score_url("https://bit.ly/3abcXYZ")
    assert pts >= 15
    assert any("shortener" in x for x in reasons)


def test_anchor_text_mismatch_scores():
    pts, reasons = pa.score_url(
        "http://evil.example.com/login",
        anchor_text="https://www.paypal.com/account/verify")
    assert any("anchor text" in x for x in reasons)


def test_normal_url_is_zero():
    pts, reasons = pa.score_url("https://github.com/settings/security")
    assert pts == 0
    assert reasons == []


def test_defang():
    assert pa.defang_url("https://sub.example.com/path") == "hxxps://sub[.]example[.]com/path"
    assert pa.defang_url("http://1.2.3.4/x") == "hxxp://1[.]2[.]3[.]4/x"
    assert pa.defang_domain("example.com") == "example[.]com"


# ---------------------------------------------------------------- attachments

def test_phishing_attachment_flagged():
    r = pa.analyse(str(SAMPLES / "01-phishing-paypal.eml"))
    assert len(r["attachments"]) == 1
    att = r["attachments"][0]
    assert att["filename"] == "PayPal_Invoice.pdf.exe"
    assert att["detected_type"] == "Windows executable (PE)"
    assert len(att["sha256"]) == 64
    assert att["sha256"] in r["iocs"]["sha256"]
    assert any("dangerous" in i for i in att["issues"])
    assert any("double extension" in i for i in att["issues"])


def test_magic_mismatch_detected(tmp_path):
    """A file named .pdf whose bytes are a Windows executable must be caught."""
    import base64
    eml = tmp_path / "mismatch.eml"
    payload = base64.b64encode(b"MZ" + b"\x00" * 50).decode()
    eml.write_text(
        "From: a@b.com\nTo: c@d.com\nSubject: invoice\n"
        "MIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="B"\n\n'
        "--B\nContent-Type: application/pdf; name=\"invoice.pdf\"\n"
        "Content-Transfer-Encoding: base64\n"
        'Content-Disposition: attachment; filename="invoice.pdf"\n\n'
        f"{payload}\n\n--B--\n")
    r = pa.analyse(str(eml))
    assert any("type mismatch" in f["title"] for f in r["findings"])


# ---------------------------------------------------------------- misc

def test_registrable_domain():
    assert pa.registrable_domain("a.b.example.com") == "example.com"
    assert pa.registrable_domain("www.example.co.uk") == "example.co.uk"
    assert pa.registrable_domain("github.com") == "github.com"


def test_verdict_thresholds():
    assert pa.verdict_for(0) == "Clean"
    assert pa.verdict_for(19) == "Clean"
    assert pa.verdict_for(20) == "Suspicious"
    assert pa.verdict_for(49) == "Suspicious"
    assert pa.verdict_for(50) == "Malicious"
    assert pa.verdict_for(100) == "Malicious"


def test_missing_file_errors_cleanly():
    assert pa.main(["/nonexistent/nope.eml"]) == 2
