# Phishing Email Analyzer

Static analysis tool for phishing email triage. Parses raw `.eml` files, extracts and scores IOCs, checks email authentication headers, detects credential harvesting and urgency language, and produces a structured analyst report.

Built for SOC L1/L2 workflows — automates the manual header inspection and URL extraction steps that consume analyst time during phishing investigations.

---

## What it analyzes

**Email authentication** — SPF, DKIM, DMARC results parsed from headers; alignment check across all three

**Header anomalies** — Reply-To/From domain mismatch, display name spoofing, missing Message-ID/Date

**URL extraction & analysis** — pulls all URLs from body, checks against known phishing domains, flags suspicious TLDs, IP-as-host, typosquatting, URL shorteners, encoded characters

**Attachment analysis** — flags executable types (.exe, .ps1, .vbs, .js, .bat), macro-enabled documents (.docm, .xlsm), double extensions, unusually long filenames; MD5 hash of each attachment

**Language analysis** — credential phishing keywords, urgency/pressure language

**IOC extraction** — domains, URLs, attachment hashes, sender domain

**Phishing score** — 0–100 composite score with verdict: LIKELY CLEAN / SUSPICIOUS / LIKELY PHISHING / HIGH CONFIDENCE PHISH

---

## Quick start

```bash
git clone https://github.com/AhsenSiddique/phishing-analyzer
cd phishing-analyzer

# Generate a synthetic phishing sample
python generate_sample.py

# Analyze it
python phishing_analyzer.py samples/phishing_sample.eml
```

No external dependencies. Pure Python standard library.

---

## Example output

```
============================================================
  VERDICT : HIGH CONFIDENCE PHISH
  SCORE   : 87/100
  SUBJECT : [URGENT] Your PayPal account has been limited
  FROM    : "PayPal Security" <security@paypa1-secure-verify.com>
  SPF/DKIM/DMARC: fail / fail / fail
  RISK FACTORS:
    - SPF fail
    - DKIM fail
    - Reply-To domain differs from sender domain
    - 3 suspicious URL(s)
    - Suspicious attachment: Invoice_Nov2024.xlsm
    - Credential phishing language (4 matches)
============================================================
```

---

## Extending

**Live URL reputation check:**
```python
import requests

def check_url_vt(url: str, api_key: str) -> dict:
    import base64
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    r = requests.get(
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        headers={"x-apikey": api_key}
    )
    stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0)}
```

**SIEM integration** — pipe JSON output to Splunk HEC or Sentinel ingest endpoint for centralized phishing tracking

---

## Skills demonstrated

- Email header forensics (SPF/DKIM/DMARC, Received chain analysis)
- IOC extraction from email artifacts
- Phishing indicator scoring and triage
- Attachment threat analysis
- Structured analyst output for SOC documentation

---

*Built by Ahsen Siddique — [github.com/AhsenSiddique](https://github.com/AhsenSiddique)*
