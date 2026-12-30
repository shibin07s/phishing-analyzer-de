PHISHING_KEYWORDS = [
    "dringend",
    "sofort",
    "konto gesperrt",
    "konto wurde gesperrt",
    "bestätigen sie",
    "passwort ändern",
    "letzte warnung",
    "zahlung erforderlich",
    "konto verifizieren"
]


def detect_keywords(email_data):
    text = (
        str(email_data["subject"]) + " " +
        email_data["body"]
    ).lower()

    detected_keywords = []

    for keyword in PHISHING_KEYWORDS:
        if keyword in text:
            detected_keywords.append(keyword)

    return detected_keywords

BRAND_DOMAINS = {
    "dhl": ["dhl.de", "dhl.com"],
    "sparkasse": ["sparkasse.de"],
    "paypal": ["paypal.com", "paypal.de"],
    "amazon": ["amazon.de", "amazon.com"],
    "deutsche bank": ["db.com", "deutsche-bank.de"]
}


def detect_brand_impersonation(email_data):
    from email.utils import parseaddr

    sender = str(email_data["sender"])
    sender_address = parseaddr(sender)[1]
    sender_domain = sender_address.split("@")[-1].lower()

    warnings = []

    for brand, domains in BRAND_DOMAINS.items():
        if brand in sender.lower():
            if not any(
                sender_domain == domain
                or sender_domain.endswith("." + domain)
                for domain in domains
            ):
                warnings.append(
                    f"Possible {brand} impersonation"
                )

    return warnings

def detect_suspicious_urls(email_data):
    from urllib.parse import urlparse
    import ipaddress

    warnings = []

    for url in email_data["urls"]:
        parsed = urlparse(url)
        domain = parsed.hostname or ""

        if parsed.scheme == "http":
            warnings.append(f"Insecure HTTP URL: {url}")

        try:
            ipaddress.ip_address(domain)
            warnings.append(f"IP address in URL: {url}")
        except ValueError:
            pass

        if len(url) > 100:
            warnings.append(f"Long URL: {url}")

        if domain in ["bit.ly", "tinyurl.com", "t.co"]:
            warnings.append(f"Shortened URL: {url}")

        if domain.endswith(".invalid"):
            warnings.append(f"Simulated suspicious URL: {url}")

    return warnings

def detect_suspicious_attachments(email_data):
    warnings = []

    dangerous_extensions = [
        ".exe",
        ".bat",
        ".cmd",
        ".js",
        ".vbs",
        ".scr",
        ".ps1",
        ".msi",
        ".docm",
        ".xlsm"
    ]

    for attachment in email_data["attachments"]:
        if attachment.lower().endswith(
            tuple(dangerous_extensions)
        ):
            warnings.append(
                f"Suspicious attachment: {attachment}"
            )

    return warnings

def detect_authentication_failures(email_data):
    import re

    authentication = str(
        email_data["authentication"]
    ).lower()

    warnings = []

    for method in ["spf", "dkim", "dmarc"]:
        if re.search(
            rf"\b{method}\s*=\s*fail\b",
            authentication
        ):
            warnings.append(
                f"{method.upper()} authentication failed"
            )

    return warnings