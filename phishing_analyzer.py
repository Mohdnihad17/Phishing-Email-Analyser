"""
Phishing Email Analyzer
-----------------------
Reads an email (.eml file) or plain details (sender, subject, body) and
checks it for common phishing signs. Prints the indicators it found and a
risk score from 0 to 100.

Uses only the Python standard library (Python 3.8+). No pip install needed.

Usage:
    python phishing_analyzer.py samples/phishing_microsoft.eml
    python phishing_analyzer.py samples/phishing_microsoft.eml --json
"""

import argparse
import json
import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Settings you can edit
# ---------------------------------------------------------------------------

# Brand name -> domains that are really theirs.
BRANDS = {
    "microsoft": ["microsoft.com", "office.com", "office365.com", "outlook.com",
                  "live.com", "microsoftonline.com"],
    "office 365": ["microsoft.com", "office.com", "office365.com", "outlook.com",
                   "microsoftonline.com"],
    "paypal": ["paypal.com"],
    "google": ["google.com", "gmail.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "apple": ["apple.com", "icloud.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "facebookmail.com"],
    "instagram": ["instagram.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com", "hdfcbank.net"],
    "icici": ["icicibank.com"],
}

URGENT_WORDS = [
    "urgent", "immediately", "high-severity", "high severity", "act now",
    "within 24 hours", "final notice", "account suspended", "will be closed",
    "verify now", "limited time", "action required", "security alert",
]

CREDENTIAL_WORDS = [
    "password", "verify your account", "confirm your identity", "login",
    "log in", "sign in", "otp", "pin", "bank details", "card number", "cvv",
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear sir", "dear madam", "dear member",
    "dear account holder", "valued customer", "hello user", "dear client",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly",
}

DANGEROUS_EXTENSIONS = {
    "exe", "scr", "js", "bat", "cmd", "vbs", "jar", "msi", "ps1", "html",
    "htm", "iso", "lnk", "zip", "rar",
}

# How many risk points each type of indicator adds (final score is capped at 100).
WEIGHTS = {
    "Brand impersonation": 30,
    "Lookalike link domain": 25,
    "Link text hides real address": 25,
    "Dangerous attachment": 25,
    "Failed email authentication": 25,
    "Reply-To mismatch": 15,
    "Return-Path mismatch": 10,
    "Link goes to unrelated domain": 15,
    "Raw IP address link": 20,
    "@ symbol hides link host": 20,
    "Punycode link": 15,
    "URL shortener": 10,
    "Too many subdomains": 10,
    "Unencrypted link (http)": 5,
    "Urgent language": 15,
    "Asks for credentials": 15,
    "Generic greeting": 10,
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

class Indicator:
    """One suspicious sign: what it is, why it matters, and its points."""

    def __init__(self, name, detail):
        self.name = name
        self.detail = detail
        self.points = WEIGHTS.get(name, 10)

    def to_dict(self):
        return {"indicator": self.name, "detail": self.detail, "points": self.points}


class _LinkParser(HTMLParser):
    """Collects (href, visible text) for every <a> tag in an HTML email."""

    def __init__(self):
        super().__init__()
        self.links = []
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def get_domain(address):
    """'Microsoft <microsoft@email-records.com>' -> 'email-records.com'"""
    email_address = parseaddr(address or "")[1].lower()
    return email_address.split("@")[-1] if "@" in email_address else ""


def matches_domain(host, legit_domains):
    """True if host is a legit domain or a subdomain of one."""
    host = (host or "").lower()
    return any(host == d or host.endswith("." + d) for d in legit_domains)


def find_urls(text):
    return re.findall(r"https?://[^\s<>\"')]+", text or "", flags=re.IGNORECASE)


def lookalike_versions(text):
    """
    Undo common character swaps so 'micr0soft' -> 'microsoft' and
    'paypa1' -> 'paypal'. '1' can stand for 'l' or 'i', so we try both.
    """
    base = text.lower().translate(str.maketrans("034$5", "oeass"))
    return {base, base.replace("1", "l"), base.replace("1", "i")}


# ---------------------------------------------------------------------------
# The checks (each returns a list of Indicator objects)
# ---------------------------------------------------------------------------

def find_claimed_brands(sender, subject, body):
    """Brands the email talks about or pretends to be."""
    text = " ".join([sender or "", subject or "", body or ""]).lower()
    return [b for b in BRANDS if re.search(r"\b" + re.escape(b) + r"\b", text)]


def check_sender(sender, claimed_brands):
    found = []
    sender_domain = get_domain(sender)
    for brand in claimed_brands:
        if sender_domain and not matches_domain(sender_domain, BRANDS[brand]):
            found.append(Indicator(
                "Brand impersonation",
                f"Email mentions '{brand}' but the sender domain is "
                f"'{sender_domain}', not one of: {', '.join(BRANDS[brand])}."))
            break  # one finding is enough
    return found


def check_text(subject, body):
    found = []
    text = f"{subject or ''} {body or ''}".lower()

    hits = [w for w in URGENT_WORDS if w in text]
    if hits:
        found.append(Indicator("Urgent language",
                               f"Pressure words used: {', '.join(hits[:5])}."))

    hits = [w for w in CREDENTIAL_WORDS if re.search(r"\b" + re.escape(w) + r"\b", text)]
    if hits:
        found.append(Indicator("Asks for credentials",
                               f"Mentions: {', '.join(hits[:5])}."))

    start = (body or "").lower()[:200]
    greet = [g for g in GENERIC_GREETINGS if g in start]
    if greet:
        found.append(Indicator("Generic greeting",
                               f"Opens with '{greet[0]}' instead of your name."))
    return found


def check_link(url, shown_text, sender_domain, claimed_brands):
    found = []
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return found

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        found.append(Indicator("Raw IP address link", f"{url} uses an IP, not a domain name."))
    if "@" in parsed.netloc:
        found.append(Indicator("@ symbol hides link host", f"{url} has '@' before the real host."))
    if "xn--" in host:
        found.append(Indicator("Punycode link", f"{host} uses look-alike international characters."))
    if host in URL_SHORTENERS:
        found.append(Indicator("URL shortener", f"{host} hides the real destination."))
    if host.count(".") >= 4:
        found.append(Indicator("Too many subdomains", f"{host} has a very long subdomain chain."))
    if parsed.scheme == "http":
        found.append(Indicator("Unencrypted link (http)", f"{url} does not use HTTPS."))

    # Visible text looks like a URL but the real link goes somewhere else.
    shown_urls = find_urls(shown_text) or (
        [("http://" + shown_text)] if re.fullmatch(r"(www\.)?[\w-]+(\.[\w-]+)+", shown_text or "") else [])
    for shown in shown_urls:
        shown_host = (urlparse(shown).hostname or "").lower()
        if shown_host and not (shown_host == host or host.endswith("." + shown_host)
                               or shown_host.endswith("." + host)):
            found.append(Indicator(
                "Link text hides real address",
                f"Link shows '{shown_host}' but really goes to '{host}'."))

    # Lookalike: brand name inside the domain, but not the real domain.
    versions = lookalike_versions(host) | {host}
    for brand, legit in BRANDS.items():
        key = brand.replace(" ", "")
        if any(key in v for v in versions) and not matches_domain(host, legit):
            found.append(Indicator("Lookalike link domain",
                                   f"'{host}' imitates {brand} but is not an official {brand} domain."))
            break
    else:
        # Email claims a brand, link goes somewhere unrelated.
        for brand in claimed_brands:
            if not matches_domain(host, BRANDS[brand]) and host != sender_domain:
                found.append(Indicator(
                    "Link goes to unrelated domain",
                    f"Email claims to be {brand} but link goes to '{host}'."))
                break
    return found


def check_attachments(filenames):
    found = []
    for name in filenames or []:
        parts = name.lower().split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        double = len(parts) > 2 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}
        if ext in DANGEROUS_EXTENSIONS or double:
            found.append(Indicator("Dangerous attachment",
                                   f"'{name}' is a risky file type"
                                   + (" (double extension)." if double else ".")))
    return found


def check_headers(sender, reply_to, return_path, auth_results):
    found = []
    from_domain = get_domain(sender)
    reply_domain = get_domain(reply_to)
    return_domain = get_domain(return_path)

    if reply_domain and from_domain and reply_domain != from_domain:
        found.append(Indicator("Reply-To mismatch",
                               f"From is '{from_domain}' but replies go to '{reply_domain}'."))
    if return_domain and from_domain and return_domain != from_domain:
        found.append(Indicator("Return-Path mismatch",
                               f"From is '{from_domain}' but Return-Path is '{return_domain}'."))
    fails = re.findall(r"\b(spf|dkim|dmarc)=(fail|softfail|none)\b", (auth_results or "").lower())
    if fails:
        text = ", ".join(f"{k.upper()}={v}" for k, v in fails)
        found.append(Indicator("Failed email authentication", text))
    return found


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------

def analyze(sender="", subject="", body="", links=None, attachments=None,
            reply_to="", return_path="", auth_results=""):
    """
    links: list of (url, visible_text) pairs. URLs inside the body text are
    also found automatically.
    Returns a dict: score (0-100), level, indicators (list of dicts).
    """
    links = list(links or [])
    known = {u for u, _ in links}
    for url in find_urls(body):
        if url not in known:
            links.append((url, ""))

    claimed = find_claimed_brands(sender, subject, body)
    sender_domain = get_domain(sender)

    indicators = []
    indicators += check_sender(sender, claimed)
    indicators += check_text(subject, body)
    for url, shown in links:
        indicators += check_link(url, shown, sender_domain, claimed)
    indicators += check_attachments(attachments)
    indicators += check_headers(sender, reply_to, return_path, auth_results)

    # Remove duplicate findings (same name + detail).
    seen, unique = set(), []
    for ind in indicators:
        key = (ind.name, ind.detail)
        if key not in seen:
            seen.add(key)
            unique.append(ind)

    # Count each indicator type once so one repeated sign can't max the score.
    per_type = {}
    for ind in unique:
        per_type[ind.name] = ind.points
    score = min(100, sum(per_type.values()))
    level = "LOW" if score < 25 else "MEDIUM" if score < 55 else "HIGH"

    return {
        "sender": sender,
        "subject": subject,
        "score": score,
        "level": level,
        "indicators": [i.to_dict() for i in unique],
    }


def analyze_eml(path):
    """Read a .eml file and analyze it."""
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    body_part = msg.get_body(preferencelist=("html", "plain"))
    raw_body = body_part.get_content() if body_part else ""
    links = []
    if body_part is not None and body_part.get_content_type() == "text/html":
        parser = _LinkParser()
        parser.feed(raw_body)
        links = parser.links
        text_body = re.sub(r"<[^>]+>", " ", raw_body)  # strip tags for text checks
    else:
        text_body = raw_body

    attachments = [p.get_filename() for p in msg.iter_attachments() if p.get_filename()]

    return analyze(
        sender=str(msg.get("From", "")),
        subject=str(msg.get("Subject", "")),
        body=text_body,
        links=links,
        attachments=attachments,
        reply_to=str(msg.get("Reply-To", "")),
        return_path=str(msg.get("Return-Path", "")),
        auth_results=str(msg.get("Authentication-Results", "")),
    )


def print_report(result):
    print("=" * 60)
    print("PHISHING EMAIL ANALYSIS")
    print("=" * 60)
    print(f"From    : {result['sender']}")
    print(f"Subject : {result['subject']}")
    print(f"Risk    : {result['score']}/100  ({result['level']})")
    print("-" * 60)
    if not result["indicators"]:
        print("No phishing indicators found. (Still be careful: this tool is not perfect.)")
    for i, ind in enumerate(result["indicators"], 1):
        print(f"{i}. {ind['indicator']}  (+{ind['points']})")
        print(f"   {ind['detail']}")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="Check an email for phishing indicators.")
    parser.add_argument("eml_file", help="path to a .eml file")
    parser.add_argument("--json", action="store_true", help="print result as JSON")
    args = parser.parse_args()

    try:
        result = analyze_eml(args.eml_file)
    except FileNotFoundError:
        sys.exit(f"File not found: {args.eml_file}")

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_report(result)


if __name__ == "__main__":
    main()
