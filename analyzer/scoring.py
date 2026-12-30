def calculate_risk_score(
    keywords,
    brand_warnings,
    url_warnings,
    attachment_warnings,
    auth_warnings
):
    score = 0

    keyword_points = {
        "dringend": 8,
        "konto wurde gesperrt": 25,
        "bestätigen sie": 15
    }

    for keyword in keywords:
        score += keyword_points.get(keyword, 10)

    score += len(brand_warnings) * 25
    score += len(url_warnings) * 10
    score += len(attachment_warnings) * 20

    for warning in auth_warnings:
        if "DMARC" in warning:
            score += 20
        elif "SPF" in warning:
            score += 15
        elif "DKIM" in warning:
            score += 15

    score = min(score, 100)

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