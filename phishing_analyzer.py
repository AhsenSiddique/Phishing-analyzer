"""
Phishing Email Analyzer
========================
Parses raw .eml files, extracts headers, URLs, attachments,
and IOCs, scores phishing likelihood, and outputs a structured
analyst report. No external dependencies.
"""

import re
import json
import email
import hashlib
import urllib.parse
from email import policy
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional


# ---------------------------------------------------------------------------
# Threat intel (simulated — plug in real feeds)
# ---------------------------------------------------------------------------

KNOWN_PHISHING_DOMAINS = {
    "paypa1.com", "secure-login-verify.com", "amazon-security-alert.net",
    "microsoft-account-verify.info", "appleid-locked.com", "bank0famerica.com",
    "signin-google-verify.com", "docusign-secure.net", "dropbox-shared.info",
}

SUSPICIOUS_TLDS = {".xyz", ".top", ".cc", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw"}

CREDENTIAL_KEYWORDS = [
    "verify your account", "confirm your identity", "update your password",
    "unusual sign-in", "account suspended", "click here to restore",
    "your account will be closed", "immediate action required",
    "validate your email", "login attempt", "security alert",
    "your password has expired", "unlock your account",
]

URGENCY_KEYWORDS = [
    "urgent", "immediate", "act now", "limited time", "expires today",
    "within 24 hours", "as soon as possible", "final notice", "last chance",
]

SUSPICIOUS_ATTACHMENT_TYPES = {
    ".exe", ".bat", ".ps1", ".vbs", ".js", ".jar", ".hta", ".scr",
    ".cmd", ".com", ".pif", ".msi", ".dll", ".iso", ".img",
}

MACRO_EXTENSIONS = {".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm"}


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class PhishingReport:
    file: str
    analyzed_at: str
    sender: str
    sender_domain: str
    reply_to: Optional[str]
    subject: str
    date: str
    received_hops: int
    spf_result: str
    dkim_result: str
    dmarc_result: str
    auth_alignment: bool
    urls: list[str]
    suspicious_urls: list[str]
    attachments: list[dict]
    credential_keywords: list[str]
    urgency_keywords: list[str]
    iocs: dict
    phishing_score: int          # 0–100
    verdict: str
    risk_factors: list[str]
    analyst_notes: str


# ---------------------------------------------------------------------------
# Header analysis
# ---------------------------------------------------------------------------

def extract_auth_results(msg) -> dict:
    auth = {"spf": "none", "dkim": "none", "dmarc": "none"}
    header = msg.get("Authentication-Results", "") or msg.get("ARC-Authentication-Results", "")
    header = header.lower()
    for proto in ("spf", "dkim", "dmarc"):
        for result in ("pass", "fail", "neutral", "none", "softfail", "permerror"):
            if f"{proto}={result}" in header:
                auth[proto] = result
                break
    return auth


def check_header_anomalies(msg) -> list[str]:
    anomalies = []
    sender = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")

    # Reply-To differs from sender domain
    if reply_to:
        sender_domain = re.search(r"@([\w.-]+)", sender)
        reply_domain  = re.search(r"@([\w.-]+)", reply_to)
        if sender_domain and reply_domain:
            if sender_domain.group(1).lower() != reply_domain.group(1).lower():
                anomalies.append(f"Reply-To domain ({reply_domain.group(1)}) differs from sender domain ({sender_domain.group(1)})")

    # Display name spoofing
    display = re.search(r'"?([^"<]+)"?\s*<', sender)
    addr    = re.search(r"<([^>]+)>", sender)
    if display and addr:
        name = display.group(1).strip().lower()
        domain = addr.group(1).split("@")[-1].lower() if "@" in addr.group(1) else ""
        for brand in ("paypal", "amazon", "microsoft", "apple", "google", "bank", "chase", "wells fargo"):
            if brand in name and brand not in domain:
                anomalies.append(f"Display name spoofing: '{display.group(1).strip()}' from unrelated domain '{domain}'")

    # Missing standard headers
    for h in ("Message-ID", "Date"):
        if not msg.get(h):
            anomalies.append(f"Missing header: {h}")

    return anomalies


# ---------------------------------------------------------------------------
# URL analysis
# ---------------------------------------------------------------------------

def extract_urls(text: str) -> list[str]:
    return re.findall(r"https?://[^\s\">\'<\)]+", text)


def analyze_url(url: str) -> dict:
    flags = []
    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()

        if domain in KNOWN_PHISHING_DOMAINS:
            flags.append("known phishing domain")

        tld = "." + domain.rsplit(".", 1)[-1] if "." in domain else ""
        if tld in SUSPICIOUS_TLDS:
            flags.append(f"suspicious TLD: {tld}")

        # IP address as host
        if re.match(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain):
            flags.append("IP address used as host")

        # Homograph / typosquatting indicators
        for brand in ("paypal", "amazon", "microsoft", "apple", "google", "linkedin", "dropbox"):
            if brand in domain and not domain.endswith(f"{brand}.com"):
                flags.append(f"possible typosquatting of '{brand}'")

        # Excessive subdomains
        if domain.count(".") > 3:
            flags.append("excessive subdomains")

        # URL shortener
        if any(s in domain for s in ("bit.ly", "tinyurl", "t.co", "ow.ly", "goo.gl")):
            flags.append("URL shortener detected")

        # Encoded characters
        if "%" in url and any(c in url for c in ("%40", "%2F", "%3A")):
            flags.append("URL contains encoded characters")

    except Exception:
        flags.append("malformed URL")

    return {"url": url, "flags": flags, "suspicious": len(flags) > 0}


# ---------------------------------------------------------------------------
# Attachment analysis
# ---------------------------------------------------------------------------

def analyze_attachments(msg) -> list[dict]:
    results = []
    for part in msg.walk():
        if part.get_content_disposition() in ("attachment", "inline"):
            filename = part.get_filename() or "unknown"
            ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
            payload = part.get_payload(decode=True) or b""
            md5 = hashlib.md5(payload).hexdigest() if payload else "N/A"

            flags = []
            if ext in SUSPICIOUS_ATTACHMENT_TYPES:
                flags.append(f"executable attachment type: {ext}")
            if ext in MACRO_EXTENSIONS:
                flags.append(f"potential macro-enabled document: {ext}")
            if filename.count(".") > 1:
                flags.append("double extension detected")
            if len(filename) > 60:
                flags.append("unusually long filename")

            results.append({
                "filename": filename,
                "extension": ext,
                "size_bytes": len(payload),
                "md5": md5,
                "flags": flags,
                "suspicious": len(flags) > 0,
            })
    return results


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def score_email(auth: dict, anomalies: list, urls: list, attachments: list,
                cred_hits: list, urgency_hits: list, body: str) -> tuple[int, list[str]]:
    score = 0
    factors = []

    # Auth failures
    if auth["spf"] in ("fail", "softfail"):
        score += 20; factors.append(f"SPF {auth['spf']}")
    if auth["dkim"] == "fail":
        score += 20; factors.append("DKIM fail")
    if auth["dmarc"] == "fail":
        score += 15; factors.append("DMARC fail")
    if auth["spf"] == "none" and auth["dkim"] == "none":
        score += 10; factors.append("No email authentication")

    # Header anomalies
    score += min(len(anomalies) * 10, 20)
    factors.extend(anomalies[:2])

    # Suspicious URLs
    susp_urls = [u for u in urls if u["suspicious"]]
    if susp_urls:
        score += min(len(susp_urls) * 12, 24)
        factors.append(f"{len(susp_urls)} suspicious URL(s)")

    # Dangerous attachments
    susp_att = [a for a in attachments if a["suspicious"]]
    if susp_att:
        score += min(len(susp_att) * 15, 30)
        factors.append(f"Suspicious attachment: {susp_att[0]['filename']}")

    # Credential harvesting language
    if len(cred_hits) >= 2:
        score += 15; factors.append(f"Credential phishing language ({len(cred_hits)} matches)")
    elif len(cred_hits) == 1:
        score += 8

    # Urgency language
    if len(urgency_hits) >= 2:
        score += 10; factors.append(f"Urgency language ({len(urgency_hits)} matches)")
    elif len(urgency_hits) == 1:
        score += 4

    return min(score, 100), factors


def verdict(score: int) -> str:
    if score >= 75: return "HIGH CONFIDENCE PHISH"
    if score >= 50: return "LIKELY PHISHING"
    if score >= 25: return "SUSPICIOUS"
    return "LIKELY CLEAN"


# ---------------------------------------------------------------------------
# Main analyzer
# ---------------------------------------------------------------------------

def analyze_email(eml_path: str) -> PhishingReport:
    with open(eml_path, "rb") as f:
        msg = email.message_from_bytes(f.read(), policy=policy.default)

    sender     = str(msg.get("From", ""))
    reply_to   = str(msg.get("Reply-To", "")) or None
    subject    = str(msg.get("Subject", ""))
    date       = str(msg.get("Date", ""))
    sender_domain = re.search(r"@([\w.-]+)", sender)
    sender_domain = sender_domain.group(1) if sender_domain else "unknown"

    received = msg.get_all("Received") or []

    # Body extraction
    body = ""
    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                body += part.get_content() or ""
            except Exception:
                pass
    body_lower = body.lower()

    auth      = extract_auth_results(msg)
    anomalies = check_header_anomalies(msg)

    raw_urls     = extract_urls(body)
    analyzed_urls = [analyze_url(u) for u in set(raw_urls)]
    suspicious_urls = [u["url"] for u in analyzed_urls if u["suspicious"]]

    attachments = analyze_attachments(msg)

    cred_hits    = [k for k in CREDENTIAL_KEYWORDS if k in body_lower]
    urgency_hits = [k for k in URGENCY_KEYWORDS if k in body_lower]

    score, factors = score_email(auth, anomalies, analyzed_urls, attachments, cred_hits, urgency_hits, body_lower)

    iocs = {
        "domains": list({urllib.parse.urlparse(u).netloc for u in raw_urls if u}),
        "urls": raw_urls[:20],
        "attachment_hashes": [a["md5"] for a in attachments if a["md5"] != "N/A"],
        "sender_domain": sender_domain,
    }

    notes = f"Phishing score {score}/100 — {verdict(score)}. "
    if factors:
        notes += "Key risk factors: " + "; ".join(factors[:3]) + "."

    return PhishingReport(
        file             = eml_path,
        analyzed_at      = datetime.now(timezone.utc).isoformat(),
        sender           = sender,
        sender_domain    = sender_domain,
        reply_to         = reply_to,
        subject          = subject,
        date             = date,
        received_hops    = len(received),
        spf_result       = auth["spf"],
        dkim_result      = auth["dkim"],
        dmarc_result     = auth["dmarc"],
        auth_alignment   = all(v == "pass" for v in auth.values()),
        urls             = raw_urls,
        suspicious_urls  = suspicious_urls,
        attachments      = attachments,
        credential_keywords = cred_hits,
        urgency_keywords = urgency_hits,
        iocs             = iocs,
        phishing_score   = score,
        verdict          = verdict(score),
        risk_factors     = factors,
        analyst_notes    = notes,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys, os

    if len(sys.argv) < 2:
        # Demo mode with synthetic email
        sample = "samples/phishing_sample.eml"
        if not os.path.exists(sample):
            print("Usage: python phishing_analyzer.py <email.eml>")
            print("No sample found — run: python generate_sample.py")
            sys.exit(1)
        path = sample
    else:
        path = sys.argv[1]

    report = analyze_email(path)
    out = asdict(report)
    print(json.dumps(out, indent=2))

    print(f"\n{'='*60}")
    print(f"  VERDICT : {report.verdict}")
    print(f"  SCORE   : {report.phishing_score}/100")
    print(f"  SUBJECT : {report.subject}")
    print(f"  FROM    : {report.sender}")
    print(f"  SPF/DKIM/DMARC: {report.spf_result} / {report.dkim_result} / {report.dmarc_result}")
    if report.risk_factors:
        print(f"  RISK FACTORS:")
        for f in report.risk_factors:
            print(f"    - {f}")
    print(f"{'='*60}")
