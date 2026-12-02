# Phishing Analysis Report — samples/02-suspicious-bank.eml

**Verdict: Suspicious**  |  **Risk score: 37/100**

## Message summary
- From: HDFC Bank Alerts <alerts@hdfc-notifications.com>
- To: customer@example.com
- Subject: Action required: re-verify your netbanking profile
- Date: Wed, 25 Nov 2026 18:03:11 +0000
- Received hops: 1
- Authentication: SPF=pass, DKIM=pass, DMARC=not present

## Findings
- **[HIGH +20] From / Reply-To domain mismatch** — From domain is hdfc-notifications.com but replies go to hdfc-helpdesk-mail.com. The visible sender is not who receives the reply.
- **[MEDIUM +17] Suspicious URL (35 pts): hxxp://hdfc[.]netbanking[.]secure-update[.]xyz/verify** — suspicious / high-abuse TLD (.xyz); brand 'hdfc' appears in subdomains but the real domain is secure-update.xyz

## URLs (defanged)
- `hxxp://hdfc[.]netbanking[.]secure-update[.]xyz/verify` (score 35) — suspicious / high-abuse TLD (.xyz); brand 'hdfc' appears in subdomains but the real domain is secure-update.xyz

## Attachments
- None.

## IOCs
- **domains**: hdfc-helpdesk-mail[.]com, hdfc-notifications[.]com, hdfc[.]netbanking[.]secure-update[.]xyz
- **ips**: 203.0.113.88
- **urls**: hxxp://hdfc[.]netbanking[.]secure-update[.]xyz/verify
- **sha256**: none

