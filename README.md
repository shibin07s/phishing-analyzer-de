# German Phishing Email Analyzer

A Python-based defensive cybersecurity tool for analyzing German-language emails, identifying phishing indicators, calculating explainable risk scores and mapping findings to MITRE ATT&CK.

![Python](https://img.shields.io/badge/Python-3-blue)
![Tests](https://img.shields.io/badge/Tests-16%20Passed-brightgreen)
![Cybersecurity](https://img.shields.io/badge/Focus-Blue%20Team-blue)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![Sigma](https://img.shields.io/badge/Detection-Sigma-orange)

## Project Overview

Phishing remains a major cybersecurity threat targeting individuals and organizations. This project focuses on detecting suspicious patterns in German-language emails, including brand impersonation, social engineering, suspicious URLs and reported email authentication failures.

The analyzer uses a rule-based scoring engine with weighted indicators, correlation bonuses, duplicate indicator protection and scoring caps.

The project demonstrates practical skills relevant to SOC analysis, threat detection, email security, detection engineering and security automation.

## Key Features

- German-language phishing keyword detection
- Email header and body analysis
- DHL, Sparkasse, PayPal, Amazon and Deutsche Bank impersonation detection
- Suspicious URL detection
- Potentially dangerous attachment filename detection
- SPF, DKIM and DMARC header analysis
- Weighted risk scoring from 0 to 100
- LOW, MEDIUM and HIGH risk classifications
- Correlation-based risk scoring bonus
- Duplicate indicator protection
- Keyword and URL scoring caps
- Explainable risk score breakdown
- Raw and final risk score calculation
- MITRE ATT&CK technique mapping
- Individual HTML security reports
- Optional VirusTotal API integration
- Example Sigma detection rules
- 16 automated risk scoring tests

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core analysis and automation |
| HTML and CSS | Security report generation |
| VirusTotal API v3 | URL reputation intelligence |
| MITRE ATT&CK | Threat behavior mapping |
| Sigma and YAML | Detection rule development |
| unittest | Automated testing |
| Git and GitHub | Version control |
| Visual Studio Code | Development environment |

## System Architecture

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
    MITRE ATT&CK Mapping
        |
        v
    HTML Security Report
        |
        v
    Optional VirusTotal Lookup
```

## Project Structure

```text
phishing-analyzer-de/
|
|-- analyzer/
|   |-- __init__.py
|   |-- parser.py
|   |-- rules.py
|   |-- scoring.py
|   |-- report.py
|   |-- vt.py
|
|-- docs/
|   |-- technical_documentation.md
|
|-- reports/
|
|-- sample_emails/
|   |-- fake_dhl.eml
|   |-- fake_sparkasse.eml
|   |-- normal_mail.eml
|   |-- virustotal_test.eml
|
|-- sigma/
|   |-- german_phishing_keywords.yml
|   |-- brand_impersonation.yml
|
|-- tests/
|   |-- test_scoring.py
|
|-- .gitignore
|-- LICENSE
|-- main.py
|-- README.md
|-- requirements.txt
```

The reports directory is created automatically when an email is analyzed. Generated reports are excluded from Git version control to reduce the risk of publishing sensitive email information.

## Installation

Clone the repository:

```bash
git clone https://github.com/shibin07s/phishing-analyzer-de.git
cd phishing-analyzer-de
```

Create a Python virtual environment:

```bash
python -m venv venv
```

Activate the virtual environment on Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Install requirements:

```bash
python -m pip install -r requirements.txt
```

The current implementation uses Python's standard library and does not require third-party Python packages.

## Usage

Analyze the simulated DHL phishing email:

```bash
python main.py sample_emails/fake_dhl.eml
```

Analyze the simulated Sparkasse phishing email:

```bash
python main.py sample_emails/fake_sparkasse.eml
```

Analyze a normal email:

```bash
python main.py sample_emails/normal_mail.eml
```

Analyze the VirusTotal sample without external lookups:

```bash
python main.py sample_emails/virustotal_test.eml
```

Display available command-line options:

```bash
python main.py --help
```

## Risk Scoring Engine

The analyzer calculates a heuristic risk score by combining multiple phishing indicators.

### Scoring Weights

| Risk Indicator | Points |
|---|---:|
| Keyword: dringend | 8 |
| Keyword: Konto wurde gesperrt | 25 |
| Keyword: Bestätigen Sie | 15 |
| Other detected phishing keywords | 10 each |
| Brand impersonation | 25 |
| Unique suspicious URL | 10 each |
| Risky attachment indicator | 20 |
| SPF authentication failure | 15 |
| DKIM authentication failure | 15 |
| DMARC authentication failure | 20 |
| Brand impersonation combined with suspicious URL | 15 |

### Scoring Protection

The scoring engine applies several controls to reduce excessive score inflation:

- Duplicate keywords are counted only once after normalization.
- Keyword contributions are capped at 40 points.
- Multiple warnings for the same URL are counted once.
- A maximum of three unique suspicious URLs contribute to the score.
- URL contributions are capped at 30 points.
- Brand impersonation contributes a fixed 25 points.
- Risky attachments contribute a fixed 20 points.
- Each authentication failure method is counted only once.
- The correlation bonus is applied once.
- The final risk score is capped at 100.

### Correlation-Based Scoring

When brand impersonation and suspicious URL indicators are both detected, the analyzer adds a 15-point correlation bonus.

This increases the priority of emails containing a combination of potentially related phishing indicators.

The bonus is a heuristic design choice and has not been statistically calibrated against a large email dataset.

### Risk Classification

| Risk Score | Classification |
|---|---|
| 0–29 | LOW |
| 30–59 | MEDIUM |
| 60–100 | HIGH |

The risk score is a rule-based indicator, not a probability that an email is phishing.

## Sample Analysis Results

| Sample Email | Raw Score | Final Risk Score | Risk Level |
|---|---:|---:|---|
| Fake DHL email | 73 | 73/100 | HIGH |
| Fake Sparkasse email | 140 | 100/100 | HIGH |
| Normal email | 0 | 0/100 | LOW |
| VirusTotal test email | 0 | 0/100 | LOW |

All four synthetic sample emails passed regression testing after the scoring engine improvements.

These results demonstrate the behavior of the scoring system rather than real-world detection accuracy.

## Scoring Engine Improvements

| Sample Email | Previous Score | Updated Score |
|---|---|---|
| Fake DHL email | 58/100 - MEDIUM | 73/100 - HIGH |
| Fake Sparkasse email | 100/100 - HIGH | 100/100 - HIGH |
| Normal email | 0/100 - LOW | 0/100 - LOW |
| VirusTotal test email | 0/100 - LOW | 0/100 - LOW |

The updated scoring engine increases the priority of the simulated DHL phishing email while preserving the expected classifications of the other sample emails.

## Example Detection Output

The following example demonstrates the analysis of the simulated DHL phishing email.

```text
Detected Phishing Keywords:
dringend
bestätigen sie

Brand Impersonation:
Possible dhl impersonation

Suspicious URLs:
Simulated suspicious URL: https://delivery.example.invalid

Risk Score Breakdown:
------------------------------------------
German phishing keywords: +23 points
Brand impersonation: +25 points
Suspicious URLs: +10 points
Brand impersonation + suspicious URL: +15 points
------------------------------------------
Raw Score: 73 points

Risk Assessment:
------------------------------------------
Risk Score: 73/100
Risk Level: HIGH

MITRE ATT&CK Mapping:
------------------------------------------
T1566 - Phishing
T1566.002 - Spearphishing Link
T1656 - Impersonation
```

### Example Score Calculation

| Risk Indicator | Points |
|---|---:|
| German phishing keywords | 23 |
| Brand impersonation | 25 |
| Suspicious URL | 10 |
| Correlation bonus | 15 |
| Total | 73 |
## Project Screenshots

### 1. DHL Phishing Detection — HIGH Risk

The simulated DHL phishing email receives a risk score of 73/100, including a correlation bonus for brand impersonation and a suspicious URL.

![DHL phishing analysis](docs/screenshots/dhl_high_risk.png)

### 2. Sparkasse Phishing Detection — HIGH Risk

The simulated Sparkasse phishing email receives a final risk score of 100/100, with reported SPF, DKIM and DMARC authentication failures.

![Sparkasse phishing analysis](docs/screenshots/sparkasse_high_risk.png)

### 3. Normal Email Analysis — LOW Risk

The synthetic normal email receives a risk score of 0/100, with no detected phishing indicators.

![Normal email analysis](docs/screenshots/normal_low_risk.png)

### 4. Automated Unit Testing

All 16 automated risk scoring tests passed successfully.

![Automated unit testing](docs/screenshots/unit_tests.png)
## HTML Security Reports

The analyzer automatically generates an individual HTML security report for each analyzed email.

Reports include:

- Color-coded risk classification
- Visual risk progress bar
- Detailed risk score breakdown table
- Individual risk indicator contributions
- Raw and final risk scores
- Maximum score cap explanation
- Email metadata
- Detected phishing keywords
- Brand impersonation findings
- Extracted and suspicious URLs
- Attachment analysis
- Authentication failure findings
- MITRE ATT&CK mappings

Generated reports are stored in the `reports/` directory.

Example report filenames:

```text
reports/fake_dhl_report.html
reports/fake_sparkasse_report.html
reports/normal_mail_report.html
reports/virustotal_test_report.html
```

Open the DHL report using Windows PowerShell:

```powershell
start .\reports\fake_dhl_report.html
```

All four sample HTML reports were generated successfully and visually verified.

### Report Security

- Email-derived text is escaped before being inserted into HTML.
- HTTP and HTTPS URLs in the URL sections are displayed in defanged format.
- Generated reports are excluded from Git version control.
- Authentication findings include a verification disclaimer.
- MITRE ATT&CK mappings include an interpretation disclaimer.
- Risk scores are identified as heuristic indicators rather than probabilities.

## MITRE ATT&CK Mapping

| Technique ID | Technique Name |
|---|---|
| T1566 | Phishing |
| T1566.001 | Spearphishing Attachment |
| T1566.002 | Spearphishing Link |
| T1656 | Impersonation |

Mappings represent potential attack behaviors associated with detected indicators, not confirmed attacks.

## VirusTotal Integration

VirusTotal provides optional external URL reputation intelligence.

Create an account at:

https://www.virustotal.com/

Configure your API key securely in Windows PowerShell:

```powershell
$env:VT_API_KEY = [System.Net.NetworkCredential]::new("", (Read-Host "Enter VirusTotal API key" -AsSecureString)).Password
```

Run the VirusTotal integration test:

```bash
python main.py sample_emails/virustotal_test.eml --virustotal
```

The analyzer requests user consent before performing an external URL lookup.

The integration retrieves existing URL reputation information without requesting a new URL scan.

Example observed reputation result:

```text
malicious: 0
suspicious: 0
harmless: 62
undetected: 31
```

VirusTotal results may change over time.

### Security Precautions

- Never hardcode API keys.
- Never commit credentials to GitHub.
- Rotate exposed or compromised API keys.
- Avoid looking up private or sensitive URLs.
- VirusTotal checks are disabled by default.
- Simulated .invalid URLs are skipped.
- VirusTotal results are displayed separately from the local risk score and HTML report.
- Follow VirusTotal API usage restrictions and rate limits.

## Sigma Detection Rules

The project includes example Sigma rules for:

- German phishing keywords
- Brand impersonation

These rules demonstrate detection engineering concepts and require further validation and adaptation before production SIEM deployment.

## Automated Testing

Run the unit tests:

```bash
python -m unittest discover -s tests -v
```

### Test Coverage

| Test | Status |
|---|---|
| LOW-risk classification | Passed |
| MEDIUM-risk classification | Passed |
| Fake DHL HIGH-risk classification | Passed |
| Fake Sparkasse HIGH-risk classification | Passed |
| Correlation bonus | Passed |
| Duplicate keyword protection | Passed |
| Duplicate URL protection | Passed |
| Duplicate authentication failure protection | Passed |
| Duplicate brand warning protection | Passed |
| Duplicate attachment warning protection | Passed |
| Keyword scoring cap | Passed |
| URL scoring cap | Passed |
| Maximum score cap | Passed |
| MEDIUM-risk boundary | Passed |
| HIGH-risk boundary | Passed |
| Risk score breakdown | Passed |

### Observed Test Result

```text
----------------------------------------------------------------------
Ran 16 tests in 0.003s

OK
```

All 16 automated risk scoring tests passed.

Additional manual regression testing was performed using all four synthetic sample emails.

All four updated HTML reports were generated and visually verified.

The VirusTotal integration was previously tested successfully using a public URL and explicit user consent.

Passing these tests verifies the implemented scoring behavior but does not establish real-world detection accuracy.

## Cybersecurity Skills Demonstrated

- Phishing email analysis
- Email security fundamentals
- Indicator identification and analysis
- Threat intelligence integration
- SOC analysis workflows
- MITRE ATT&CK mapping
- Detection engineering
- Sigma rule development
- Python security automation
- Weighted risk scoring
- Explainable security decisions
- Security report generation
- Automated unit testing
- Regression testing
- Secure credential handling practices
- Git version control

## Known Limitations

- Rule-based detection can produce false positives and false negatives.
- Risk scores are heuristic and do not represent phishing probabilities.
- Scoring weights have not been statistically calibrated.
- Brand impersonation detection uses sender information and a limited domain allowlist.
- Authentication headers are analyzed but not independently verified.
- Missing authentication headers do not establish that an email is legitimate.
- Attachment detection is based on filenames rather than malware scanning.
- Suspicious URL detection uses limited rule-based indicators.
- Duplicate URL protection relies on matching extracted URL strings.
- VirusTotal reputation data may be incomplete.
- VirusTotal findings do not currently influence the local risk score.
- Sigma rules have not been validated in a production SIEM.
- Wazuh integration has not yet been implemented or tested.
- Testing is limited to synthetic sample emails.

## Future Improvements

- Expand German phishing keyword coverage.
- Improve URL and domain analysis.
- Add sender and link domain mismatch detection.
- Add attachment hash reputation checks.
- Integrate VirusTotal findings into HTML reports.
- Expand automated parser and detection rule testing.
- Validate Sigma rules against SIEM platforms.
- Integrate the analyzer with a Wazuh SOC lab.
- Evaluate detection accuracy using a larger labeled dataset.
- Measure false-positive and false-negative rates.
- Add report screenshots and a project demonstration video.

## Technical Documentation

Detailed technical documentation is available here:

[Technical Documentation](docs/technical_documentation.md)

## Disclaimer

This project is intended for educational purposes, defensive cybersecurity research and portfolio demonstration.

All included sample phishing emails are synthetic. Simulated phishing links use reserved test domains.

The analyzer is not a replacement for enterprise email security solutions.

## License

See the [LICENSE](LICENSE) file for licensing information.