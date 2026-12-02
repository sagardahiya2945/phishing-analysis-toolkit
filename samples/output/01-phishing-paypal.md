# Phishing Analysis Report — samples/01-phishing-paypal.eml

**Verdict: Malicious**  |  **Risk score: 100/100**

## Message summary
- From: PayPal Security <security@secure-login-center.xyz>
- To: victim@example.com
- Subject: URGENT: Your account has been limited - verify within 24 hours
- Date: Thu, 26 Nov 2026 09:12:44 +0000
- Received hops: 2
- Authentication: SPF=fail, DKIM=fail, DMARC=fail

## Findings
- **[HIGH +30] Suspicious URL (75 pts): hxxp://paypal[.]com@185[.]220[.]101[.]47/secure/login** — host is a raw IP address, not a domain; '@' in URL — the real host is after the '@'; anchor text shows www.paypal.com but the link actually goes to 185.220.101.47
- **[HIGH +25] Dangerous attachment type: PayPal_Invoice.pdf.exe** — .exe files are executable/scriptable and a top malware delivery vector.
- **[HIGH +20] From / Reply-To domain mismatch** — From domain is secure-login-center.xyz but replies go to support-desk-mail.com. The visible sender is not who receives the reply.
- **[HIGH +20] SPF fail** — The sending server was not authorised by the From domain's SPF record.
- **[HIGH +20] DMARC fail** — The message failed DMARC alignment — the From domain's own policy says this mail is not legitimately from them.
- **[HIGH +20] Display name impersonates a brand** — Display name claims 'PayPal Security' but the actual sending domain is secure-login-center.xyz.
- **[HIGH +20] Double-extension attachment: PayPal_Invoice.pdf.exe** — The real extension is the last one; the middle one is there to make the file look harmless.
- **[HIGH +15] DKIM fail** — The DKIM signature did not verify — the message was not signed by, or was altered after leaving, the claiming domain.
- **[MEDIUM +10] Return-Path domain differs from From** — Envelope sender domain is bulk-mailer-send.net, From domain is secure-login-center.xyz.

## URLs (defanged)
- `hxxp://bit[.]ly/3xAmPle9` (score 15) — URL shortener hides the real destination
- `hxxp://paypal[.]com@185[.]220[.]101[.]47/secure/login` (score 75) — host is a raw IP address, not a domain; '@' in URL — the real host is after the '@'; anchor text shows www.paypal.com but the link actually goes to 185.220.101.47
- `hxxps://www[.]paypal[.]com/account/verify` (score 0)

## Attachments
- PayPal_Invoice.pdf.exe — 96 bytes, detected: Windows executable (PE), sha256 `6f2b01debb2d0a9fd0100aae1ea2091c77d4c0ef339a2cc5e96432cc7b9e4307` ⚠ dangerous file type (.exe); double extension ending in an executable type

## IOCs
- **domains**: bit[.]ly, bulk-mailer-send[.]net, secure-login-center[.]xyz, support-desk-mail[.]com, www[.]paypal[.]com
- **ips**: 103.75.190.12, 185.220.101.47
- **urls**: hxxp://bit[.]ly/3xAmPle9, hxxp://paypal[.]com@185[.]220[.]101[.]47/secure/login, hxxps://www[.]paypal[.]com/account/verify
- **sha256**: 6f2b01debb2d0a9fd0100aae1ea2091c77d4c0ef339a2cc5e96432cc7b9e4307

