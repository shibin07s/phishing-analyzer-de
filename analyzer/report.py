from pathlib import Path
from html import escape
from analyzer.scoring import map_mitre_attack
from analyzer.scoring import score_breakdown


def generate_report(
    email_data,
    keywords,
    brand_warnings,
    url_warnings,
    attachment_warnings,
    auth_warnings,
    score,
    risk_level,
    email_path
):
    colors = {
        "LOW": "#2e7d32",
        "MEDIUM": "#ef6c00",
        "HIGH": "#c62828"
    }

    color = colors[risk_level]

    mitre_techniques = map_mitre_attack(
        score,
        brand_warnings,
        url_warnings,
        attachment_warnings
    )

    breakdown = score_breakdown(
        keywords,
        brand_warnings,
        url_warnings,
        attachment_warnings,
        auth_warnings
    )

    raw_score = sum(
        points for _, points in breakdown
    )

    def safe(value):
        return escape(str(value))

    def make_list(items):
        if not items:
            return "<p>No findings detected.</p>"

        return "<ul>" + "".join(
            f"<li>{safe(item)}</li>"
            for item in items
        ) + "</ul>"

    # Generate risk score breakdown rows

    if breakdown:
        breakdown_rows = "".join(
            f"""
            <tr>
                <td>{safe(indicator)}</td>
                <td>+{safe(points)}</td>
            </tr>
            """
            for indicator, points in breakdown
        )
    else:
        breakdown_rows = """
        <tr>
            <td>No risk indicators detected.</td>
            <td>0</td>
        </tr>
        """

    if raw_score > 100:
        cap_message = (
            "The raw score exceeds 100. "
            "The final risk score is capped at 100."
        )
    else:
        cap_message = (
            "The final risk score is based on "
            "the combined risk indicators."
        )

    # Defang URLs for safer report display

    safe_urls = [
        url.replace("https://", "hxxps://")
           .replace("http://", "hxxp://")
        for url in email_data["urls"]
    ]

    safe_url_warnings = [
        warning.replace("https://", "hxxps://")
               .replace("http://", "hxxp://")
        for warning in url_warnings
    ]

    html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport"
          content="width=device-width, initial-scale=1">
    <title>Phishing Analysis Report</title>

    <style>
        body {{
            font-family: Arial, sans-serif;
            background: #f1f5f9;
            color: #1e293b;
            max-width: 1000px;
            margin: auto;
            padding: 25px;
            overflow-wrap: anywhere;
        }}

        header {{
            background: #14243a;
            color: white;
            padding: 25px;
            border-radius: 10px;
        }}

        section {{
            background: white;
            padding: 20px;
            margin-top: 20px;
            border-radius: 10px;
        }}

        .risk {{
            color: {color};
            font-size: 32px;
            font-weight: bold;
        }}

        .progress {{
            background: #e2e8f0;
            border-radius: 10px;
            overflow: hidden;
        }}

        .bar {{
            width: {score}%;
            height: 15px;
            background: {color};
        }}

        h2 {{
            border-bottom: 1px solid #ddd;
            padding-bottom: 10px;
        }}

        li {{
            margin-bottom: 8px;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}

        th {{
            background: #14243a;
            color: white;
            padding: 12px;
            text-align: left;
        }}

        td {{
            padding: 12px;
            border-bottom: 1px solid #e2e8f0;
        }}

        tbody tr:nth-child(even) {{
            background: #f8fafc;
        }}

        th:last-child,
        td:last-child {{
            text-align: right;
        }}

        .total-row {{
            font-weight: bold;
            background: #e2e8f0;
        }}

        .final-score {{
            color: {color};
            font-weight: bold;
        }}

        .note {{
            color: #64748b;
            font-size: 14px;
            line-height: 1.5;
        }}

        .mitre {{
            border-left: 5px solid #14243a;
        }}

        footer {{
            text-align: center;
            color: #64748b;
            margin-top: 25px;
        }}
    </style>
</head>

<body>

<header>
    <h1>German Phishing Email Analyzer</h1>
    <p>Email Security Investigation Report</p>
</header>

<section>
    <h2>Risk Assessment</h2>

    <p class="risk">{score}/100 - {safe(risk_level)}</p>

    <div class="progress">
        <div class="bar"></div>
    </div>

    <p>Rule-based risk assessment.</p>

    <p class="note">
        This score is a heuristic risk indicator,
        not a probability of phishing.
    </p>
</section>

<section>
    <h2>Risk Score Breakdown</h2>

    <table>
        <thead>
            <tr>
                <th scope="col">Risk Indicator</th>
                <th scope="col">Points</th>
            </tr>
        </thead>

        <tbody>
            {breakdown_rows}
        </tbody>

        <tfoot>
            <tr class="total-row">
                <td>Raw Score</td>
                <td>{raw_score} points</td>
            </tr>

            <tr class="total-row">
                <td>Final Risk Score</td>
                <td class="final-score">
                    {score}/100
                </td>
            </tr>
        </tfoot>
    </table>

    <p class="note">{safe(cap_message)}</p>

    <p class="note">
        Scoring caps and duplicate indicator protection
        are applied to reduce score inflation.
    </p>
</section>

<section>
    <h2>Email Information</h2>

    <p><strong>Sender:</strong>
    {safe(email_data["sender"])}</p>

    <p><strong>Recipient:</strong>
    {safe(email_data["recipient"])}</p>

    <p><strong>Subject:</strong>
    {safe(email_data["subject"])}</p>

    <p><strong>Date:</strong>
    {safe(email_data["date"])}</p>
</section>

<section>
    <h2>Detected Phishing Keywords</h2>
    {make_list(keywords)}
</section>

<section>
    <h2>Brand Impersonation</h2>
    {make_list(brand_warnings)}
</section>

<section>
    <h2>Extracted URLs</h2>
    {make_list(safe_urls)}
</section>

<section>
    <h2>Suspicious URLs</h2>
    {make_list(safe_url_warnings)}
</section>

<section>
    <h2>Extracted Attachments</h2>
    {make_list(email_data["attachments"])}
</section>

<section>
    <h2>Suspicious Attachments</h2>
    {make_list(attachment_warnings)}
</section>

<section>
    <h2>Authentication Failures</h2>
    {make_list(auth_warnings)}

    <p>Results are based on email headers
    and are not independently verified.</p>
</section>

<section class="mitre">
    <h2>MITRE ATT&amp;CK Mapping</h2>

    {make_list(mitre_techniques)}

    <p>Potential attack techniques identified
    through rule-based analysis.</p>

    <p>These mappings do not confirm that
    an actual attack occurred.</p>
</section>

<footer>
    German Phishing Email Analyzer |
    Educational Cybersecurity Project
</footer>

</body>
</html>
"""

    reports_folder = Path("reports")
    reports_folder.mkdir(exist_ok=True)

    report_path = (
        reports_folder /
        f"{Path(email_path).stem}_report.html"
    )

    report_path.write_text(
        html_content,
        encoding="utf-8"
    )

    return report_path