
KEYWORD_POINTS = {
    "dringend": 8,
    "konto wurde gesperrt": 25,
    "bestätigen sie": 15,
}

DEFAULT_KEYWORD_POINTS = 10
KEYWORD_CAP = 40
URL_CAP = 3
COMBO_BONUS = 15


def score_breakdown(
    keywords,
    brand_warnings,
    url_warnings,
    attachment_warnings,
    auth_warnings
):
    """Return a list of risk indicators and their points."""

    parts = []

    # German phishing keywords
    unique_keywords = {
        keyword.strip().lower()
        for keyword in keywords
    }

    keyword_score = sum(
        KEYWORD_POINTS.get(keyword, DEFAULT_KEYWORD_POINTS)
        for keyword in unique_keywords
    )

    if keyword_score:
        parts.append(
            ("German phishing keywords",
             min(keyword_score, KEYWORD_CAP))
        )

    # Brand impersonation
    if brand_warnings:
        parts.append(("Brand impersonation", 25))

    # Count unique suspicious URLs
    unique_urls = set()

    for warning in url_warnings:
        _, separator, url = warning.partition(": ")

        if separator:
            unique_urls.add(url.strip())
        else:
            unique_urls.add(warning.strip())

    if unique_urls:
        parts.append(
            ("Suspicious URLs",
             min(len(unique_urls), URL_CAP) * 10)
        )

    # Suspicious attachments
    if attachment_warnings:
        parts.append(("Risky attachment", 20))

    # Authentication failures
    auth_methods = set()

    for warning in auth_warnings:
        text = warning.upper()

        if "DMARC" in text:
            auth_methods.add("DMARC")
        elif "SPF" in text:
            auth_methods.add("SPF")
        elif "DKIM" in text:
            auth_methods.add("DKIM")

    auth_points = {
        "DMARC": 20,
        "SPF": 15,
        "DKIM": 15
    }

    for method in auth_points:
        if method in auth_methods:
            parts.append(
                (f"{method} authentication failure",
                 auth_points[method])
            )

    # Correlation-based risk bonus
    if brand_warnings and unique_urls:
        parts.append(
            ("Brand impersonation + suspicious URL",
             COMBO_BONUS)
        )

    return parts


def calculate_risk_score(
    keywords,
    brand_warnings,
    url_warnings,
    attachment_warnings,
    auth_warnings
):
    parts = score_breakdown(
        keywords,
        brand_warnings,
        url_warnings,
        attachment_warnings,
        auth_warnings
    )

    score = min(sum(points for _, points in parts), 100)

    if score >= 60:
        risk_level = "HIGH"
    elif score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return score, risk_level


def map_mitre_attack(
    score,
    brand_warnings,
    url_warnings,
    attachment_warnings
):
    techniques = []

    if score >= 30:
        techniques.append(
            "T1566 - Phishing"
        )

    if attachment_warnings:
        techniques.append(
            "T1566.001 - Spearphishing Attachment"
        )

    if url_warnings:
        techniques.append(
            "T1566.002 - Spearphishing Link"
        )

    if brand_warnings:
        techniques.append(
            "T1656 - Impersonation"
        )

    return techniques
