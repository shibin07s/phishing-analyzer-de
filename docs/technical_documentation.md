# German Phishing Email Analyzer — Technical Documentation

## 1. Project Overview

The German Phishing Email Analyzer is a Python-based defensive cybersecurity tool designed to identify potential phishing indicators in German-language emails.

The tool analyzes `.eml` files, extracts relevant information, applies detection rules, calculates an explainable risk score, maps findings to MITRE ATT&CK techniques, and generates structured HTML reports.

The scoring engine combines weighted indicators, duplicate indicator protection, scoring caps and correlation-based scoring.

## 2. Project Objectives

- Detect German-language phishing indicators.
- Identify potential brand impersonation.
- Analyze suspicious URLs and attachment filenames.
- Examine email authentication headers.
- Calculate an explainable phishing risk score.
- Reduce score inflation caused by duplicate indicators.
- Identify combinations of suspicious indicators.
- Generate structured HTML reports.
- Integrate external threat intelligence through VirusTotal.
- Provide example Sigma detection rules.
- Validate scoring behavior through automated testing.

## 3. System Architecture

The analyzer follows a modular architecture.

| Module | Responsibility |
|---|---|
| main.py | Command-line interface and analysis workflow |
| parser.py | Email parsing and information extraction |
| rules.py | Phishing indicator detection |
| scoring.py | Weighted risk scoring, score breakdown and MITRE ATT&CK mapping |
| report.py | HTML security report generation |
| vt.py | Optional VirusTotal URL reputation lookup |
| test_scoring.py | Automated risk scoring tests |

### Architecture Diagram

```text
Email File (.eml)
        |
        v
    Email Parser
        |
        v
    Detection Rules
        |
        +-- German Keywords
        +-- Brand Impersonation
        +-- Suspicious URLs
        +-- Attachment Filenames
        +-- Authentication Headers
        |
        v
    Risk Scoring Engine
        |
        +-- Weighted Indicators
        +-- Duplicate Protection
        +-- Scoring Caps
        +-- Correlation Bonus
        +-- Score Breakdown
        |
        v
    Risk Classification
        |
        v
    MITRE ATT&CK Mapping
        |
        v
    HTML Security Report
        |
        v
    Optional VirusTotal Lookup
```

## 4. Analysis Workflow

1. Receive an email file through the command-line interface.
2. Validate the file path and extension.
3. Extract email headers, body, URLs and attachment filenames.
4. Apply phishing detection rules.
5. Calculate individual risk indicator contributions.
6. Apply duplicate indicator protection and scoring caps.
7. Apply the correlation bonus when applicable.
8. Calculate the raw risk score.
9. Cap the final risk score at 100.
10. Assign a risk classification.
11. Display the detailed scoring breakdown in the terminal.
12. Map relevant MITRE ATT&CK techniques.
13. Generate an HTML report.
14. Perform optional VirusTotal URL reputation checks with user consent.

## 5. Detection Mechanisms

### 5.1 German Phishing Keywords

The analyzer searches email subjects and bodies for suspicious German phrases.

Supported keywords include:

- dringend
- sofort
- konto gesperrt
- konto wurde gesperrt
- bestätigen sie
- passwort ändern
- letzte warnung
- zahlung erforderlich
- konto verifizieren

These phrases may indicate urgency, social engineering or attempts to obtain sensitive information.

Keyword matching is case-insensitive.

The presence of a keyword alone does not establish that an email is malicious.

### 5.2 Brand Impersonation

The analyzer checks for possible impersonation of commonly targeted brands.

| Brand | Configured Legitimate Domains |
|---|---|
| DHL | dhl.de, dhl.com |
| Sparkasse | sparkasse.de |
| PayPal | paypal.com, paypal.de |
| Amazon | amazon.de, amazon.com |
| Deutsche Bank | db.com, deutsche-bank.de |

When a configured brand name appears in the sender information, the sender domain is compared against the corresponding domain allowlist.

Exact domain matches and legitimate subdomains are accepted by the current rule.

The allowlists are limited and are not exhaustive lists of authorized sender domains.

### 5.3 Suspicious URL Detection

The analyzer identifies potential URL indicators, including:

- Unencrypted HTTP links
- IP-based URLs
- URLs longer than 100 characters
- Known URL shortening services
- Reserved .invalid domains used in simulated test emails

Multiple warnings may be generated for an individual URL.

The scoring engine attempts to count each distinct suspicious URL string only once.

The analyzer does not directly visit suspicious websites.

### 5.4 Attachment Analysis

Attachment filenames are examined for potentially dangerous file extensions.

Supported extensions include:

- .exe
- .bat
- .cmd
- .js
- .vbs
- .scr
- .ps1
- .msi
- .docm
- .xlsm

This mechanism does not execute attachments or perform malware scanning.

A file extension alone does not establish whether an attachment is malicious.

### 5.5 Email Authentication

The analyzer examines available Authentication-Results headers for reported failures involving:

- SPF — Sender Policy Framework
- DKIM — DomainKeys Identified Mail
- DMARC — Domain-based Message Authentication, Reporting and Conformance

The analyzer reads existing authentication results rather than independently verifying them.

Each reported authentication failure method contributes to the risk score only once.

Missing authentication headers do not establish that an email is legitimate.

## 6. Risk Scoring Engine

The analyzer calculates a rule-based risk score between 0 and 100.

The scoring engine is implemented in `analyzer/scoring.py`.

### 6.1 Scoring Weights

| Risk Indicator | Points |
|---|---:|
| Keyword: dringend | 8 |
| Keyword: konto wurde gesperrt | 25 |
| Keyword: bestätigen sie | 15 |
| Other detected phishing keywords | 10 each |
| Brand impersonation | 25 |
| Unique suspicious URL | 10 each |
| Risky attachment indicator | 20 |
| SPF authentication failure | 15 |
| DKIM authentication failure | 15 |
| DMARC authentication failure | 20 |
| Brand impersonation combined with suspicious URL | 15 |

### 6.2 Duplicate Indicator Protection

The scoring engine applies the following controls:

- Duplicate keywords are counted only once after normalization.
- Multiple warnings for the same extracted URL string are counted once.
- Brand impersonation contributes a fixed 25 points.
- Risky attachments contribute a fixed 20 points.
- Each authentication failure method is counted once.
- The correlation bonus is applied once.

These controls reduce excessive score inflation caused by repeated indicators.

### 6.3 Scoring Caps

| Scoring Component | Maximum Contribution |
|---|---:|
| German phishing keywords | 40 points |
| Suspicious URLs | 30 points |
| Brand impersonation | 25 points |
| Risky attachments | 20 points |
| Authentication failures | 50 points |
| Correlation bonus | 15 points |
| Final risk score | 100 points |

A maximum of three unique suspicious URLs contributes to the risk score.

### 6.4 Correlation-Based Scoring

The scoring engine adds a 15-point bonus when both of the following indicators are detected:

- Brand impersonation
- At least one suspicious URL

This combination increases the investigation priority of emails containing potentially related phishing indicators.

The correlation bonus is a heuristic design choice and has not been statistically calibrated against a large email dataset.

### 6.5 Risk Score Calculation

The raw risk score is calculated by adding all applicable indicator contributions after applying component-level scoring controls.

```text
Raw Score =
    Keyword Score
    + Brand Impersonation Score
    + Suspicious URL Score
    + Attachment Score
    + Authentication Failure Score
    + Correlation Bonus

Final Score = min(Raw Score, 100)
```

### 6.6 Risk Classification

| Final Risk Score | Classification |
|---|---|
| 0–29 | LOW |
| 30–59 | MEDIUM |
| 60–100 | HIGH |

The score represents a heuristic assessment, not a statistically calibrated probability of phishing.

A LOW classification does not guarantee that an email is safe.

### 6.7 Explainable Risk Scoring

The `score_breakdown()` function returns individual risk indicator descriptions and their point contributions.

The `calculate_risk_score()` function uses these contributions to calculate the final score and risk classification.

The breakdown is displayed in both the terminal and the HTML report.

This allows an analyst to understand which indicators contributed to the final classification.

### 6.8 Example: Simulated DHL Email

| Risk Indicator | Points |
|---|---:|
| German phishing keywords | 23 |
| Brand impersonation | 25 |
| Suspicious URL | 10 |
| Correlation bonus | 15 |
| Raw Score | 73 |
| Final Risk Score | 73/100 |

Final classification: HIGH.

The previous scoring implementation assigned this sample a score of 58/100 and classified it as MEDIUM.

The updated correlation bonus increases the score to 73/100.

### 6.9 Example: Simulated Sparkasse Email

| Risk Indicator | Points |
|---|---:|
| German phishing keywords | 40 |
| Brand impersonation | 25 |
| Suspicious URL | 10 |
| DMARC authentication failure | 20 |
| SPF authentication failure | 15 |
| DKIM authentication failure | 15 |
| Correlation bonus | 15 |
| Raw Score | 140 |
| Final Risk Score | 100/100 |

Final classification: HIGH.

The raw score exceeds 100, so the final score is capped at 100.

The terminal and HTML report both explain this scoring cap.

## 7. MITRE ATT&CK Mapping

| Technique ID | Technique | Mapping Condition |
|---|---|---|
| T1566 | Phishing | Final risk score of at least 30 |
| T1566.001 | Spearphishing Attachment | Suspicious attachment indicator |
| T1566.002 | Spearphishing Link | Suspicious URL indicator |
| T1656 | Impersonation | Brand impersonation indicator |

Technique mappings describe potential attack behaviors associated with detected indicators.

They do not prove that an attack has occurred.

## 8. VirusTotal Integration

The analyzer supports optional URL reputation lookups using the VirusTotal API v3.

Features include:

- API key configuration through the VT_API_KEY environment variable.
- Explicit user consent before external URL lookups.
- Retrieval of existing URL reputation reports.
- Handling of connection errors and API rate limits.
- Skipping simulated .invalid URLs.

VirusTotal checks are disabled by default.

### 8.1 Secure API Key Configuration

Windows PowerShell:

```powershell
$env:VT_API_KEY = [System.Net.NetworkCredential]::new("", (Read-Host "Enter VirusTotal API key" -AsSecureString)).Password
```

The API key must never be stored in source code or committed to GitHub.

Exposed or compromised credentials should be revoked and replaced.

### 8.2 Usage

```bash
python main.py sample_emails/virustotal_test.eml --virustotal
```

The analyzer requests user consent before performing an external lookup.

### 8.3 Reputation Results

Reputation results include:

- Malicious
- Suspicious
- Harmless
- Undetected

The integration retrieves existing reputation information rather than requesting a new URL scan.

VirusTotal results are currently displayed in the terminal and do not modify the local risk score or HTML report.

Private or sensitive URLs should not be shared with external services.

Users must comply with VirusTotal API usage restrictions and rate limits.

## 9. HTML Reporting

The analyzer generates individual HTML reports for analyzed emails.

### 9.1 Report Components

- Color-coded risk classification
- Visual risk progress bar
- Detailed risk score breakdown table
- Individual indicator contributions
- Raw risk score
- Final capped risk score
- Score cap explanation
- Email metadata
- German phishing keyword findings
- Brand impersonation findings
- Extracted URLs
- Suspicious URL findings
- Extracted attachment filenames
- Suspicious attachment findings
- Authentication failure findings
- MITRE ATT&CK mappings

### 9.2 Report Security

Untrusted email-derived text is escaped before insertion into the HTML report.

HTTP and HTTPS URLs in the URL sections are displayed in defanged format to reduce accidental interaction.

Example:

```text
Original: https://delivery.example.invalid
Defanged: hxxps://delivery.example.invalid
```

Reports include disclaimers explaining the limitations of heuristic scoring, authentication header analysis and MITRE ATT&CK mappings.

### 9.3 Report Storage

Reports are generated in the `reports/` directory.

Example filenames:

```text
fake_dhl_report.html
fake_sparkasse_report.html
normal_mail_report.html
virustotal_test_report.html
```

The directory is created automatically when required.

Generated reports are excluded from Git version control because they may contain sensitive email information.

## 10. Sigma Detection Rules

The project includes two example Sigma rules:

- german_phishing_keywords.yml
- brand_impersonation.yml

These rules demonstrate how phishing detection logic may be adapted for security monitoring environments.

They require validation and adaptation before production SIEM deployment.

Integration with Wazuh is planned but has not yet been implemented or tested.

## 11. Testing Results

### 11.1 Sample Email Analysis

| Sample Email | Raw Score | Final Risk Score | Risk Level |
|---|---:|---:|---|
| fake_dhl.eml | 73 | 73/100 | HIGH |
| fake_sparkasse.eml | 140 | 100/100 | HIGH |
| normal_mail.eml | 0 | 0/100 | LOW |
| virustotal_test.eml | 0 | 0/100 | LOW |

All four synthetic sample emails passed manual regression testing.

### 11.2 Before-and-After Scoring Comparison

| Sample Email | Previous Score | Updated Score |
|---|---|---|
| Fake DHL | 58/100 - MEDIUM | 73/100 - HIGH |
| Fake Sparkasse | 100/100 - HIGH | 100/100 - HIGH |
| Normal email | 0/100 - LOW | 0/100 - LOW |
| VirusTotal sample | 0/100 - LOW | 0/100 - LOW |

The updated scoring engine increases the priority of the simulated DHL phishing email while preserving the expected classifications of the remaining samples.

### 11.3 Automated Unit Testing

The automated test suite contains 16 risk scoring tests.

| Test | Result |
|---|---|
| Low-risk classification | Passed |
| Medium-risk classification | Passed |
| Fake DHL high-risk classification | Passed |
| Fake Sparkasse high-risk classification | Passed |
| Correlation bonus | Passed |
| Duplicate keywords | Passed |
| Duplicate URLs | Passed |
| Duplicate brand warnings | Passed |
| Duplicate attachment warnings | Passed |
| Duplicate authentication failures | Passed |
| Keyword scoring cap | Passed |
| URL scoring cap | Passed |
| Maximum score enforcement | Passed |
| Medium-risk boundary | Passed |
| High-risk boundary | Passed |
| Score breakdown | Passed |

Run the automated tests:

```bash
python -m unittest discover -s tests -v
```

Observed result:

```text
----------------------------------------------------------------------
Ran 16 tests in 0.003s

OK
```

Result: 16 out of 16 automated tests passed.

### 11.4 HTML Report Testing

| Report | Verification Result |
|---|---|
| Fake DHL | Passed |
| Fake Sparkasse | Passed |
| Normal email | Passed |
| VirusTotal sample | Passed |

All four reports were generated successfully and visually verified.

The following report behaviors were checked:

- Correct risk classifications
- Correct score breakdowns
- Maximum score cap display
- Empty risk indicator handling
- Risk progress bar
- Defanged URL display
- MITRE ATT&CK mapping display

### 11.5 VirusTotal Testing

The following integration scenarios were previously tested:

- Missing API key handling
- Live API connection
- Disabled-by-default operation
- Optional command-line activation
- Simulated URL exclusion
- User consent and live URL reputation lookup

The updated scoring regression tests were performed with VirusTotal disabled.

### 11.6 Testing Limitations

The current results demonstrate the implemented behavior of the analyzer.

They do not establish real-world phishing detection accuracy.

Precision, recall, false-positive rates and false-negative rates have not yet been measured using a representative labeled dataset.

## 12. Security and Privacy Considerations

- Suspicious attachments are not executed.
- Suspicious websites are not directly visited by the analyzer.
- External reputation checks require explicit user consent.
- API credentials must remain outside the source code.
- Exposed API credentials should be revoked and replaced.
- Sample phishing emails are synthetic and use reserved test domains.
- Private or sensitive URLs should not be shared with external services.
- Generated reports are excluded from Git version control.
- Non-sample .eml files are excluded through Git ignore rules.
- Email-derived text is escaped in HTML reports.
- Displayed URLs are defanged in report URL sections.

Git ignore rules reduce accidental publication risks but do not replace credential scanning and repository security reviews.

## 13. Known Limitations

- Keyword-based detection may produce false positives and false negatives.
- Brand domain lists are limited and require regular updates.
- Brand detection relies on sender information.
- Sender and link domain mismatch detection is not yet implemented.
- Authentication headers may be missing, forged or untrusted.
- Attachment analysis is based on filenames rather than file contents.
- URL detection relies on a limited set of heuristic rules.
- Duplicate URL protection relies on extracted URL string matching.
- Scoring weights have not been statistically calibrated.
- Correlation bonuses may increase false positives.
- VirusTotal results depend on available reputation data and API limits.
- VirusTotal findings are not included in the local risk score or HTML report.
- Sigma rules have not been validated in a production SIEM.
- Wazuh integration has not yet been implemented.
- Testing uses a limited number of synthetic emails.
- The analyzer is not a replacement for enterprise email security systems.

## 14. Future Improvements

- Expand German phishing keyword coverage.
- Improve URL and domain analysis.
- Implement sender and link domain mismatch detection.
- Add attachment hash reputation checks.
- Expand automated parser and detection rule testing.
- Integrate VirusTotal findings into HTML reports.
- Validate Sigma rules against security monitoring platforms.
- Integrate the analyzer with a Wazuh SOC lab.
- Evaluate detection accuracy using a larger labeled email dataset.
- Measure precision, recall and false-positive rates.
- Add professional project screenshots.
- Create a project demonstration video.
- Publish a versioned GitHub release.

## 15. Conclusion

The German Phishing Email Analyzer demonstrates practical cybersecurity skills in:

- Email security analysis
- Phishing indicator detection
- Python security automation
- Weighted risk scoring
- Explainable security decisions
- Threat intelligence integration
- MITRE ATT&CK mapping
- Detection engineering
- Sigma rule development
- Automated testing
- Regression testing
- Security report generation
- Secure credential handling practices

The improved scoring engine incorporates weighted indicators, duplicate protection, scoring caps and correlation-based scoring.

All 16 automated risk scoring tests passed, and all four synthetic sample emails and HTML reports were successfully tested.

The project is intended for educational purposes, defensive cybersecurity research and portfolio demonstration.