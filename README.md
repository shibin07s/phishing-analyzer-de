# German Phishing Email Analyzer

A Python-based defensive cybersecurity tool for analyzing German-language emails, identifying phishing indicators, calculating risk scores and mapping findings to MITRE ATT&CK.

## Project Overview

Phishing remains a major cybersecurity threat targeting individuals and organizations. This project focuses on detecting suspicious patterns in German-language emails, including brand impersonation, social engineering, suspicious URLs and reported email authentication failures.

The project demonstrates practical skills relevant to SOC analysis, threat detection, email security and security automation.

## Key Features

- German-language phishing keyword detection
- Email header and body analysis
- DHL, Sparkasse and PayPal impersonation detection
- Suspicious URL detection
- Potentially dangerous attachment filename detection
- SPF, DKIM and DMARC header analysis
- Rule-based risk scoring from 0 to 100
- LOW, MEDIUM and HIGH risk classifications
- MITRE ATT&CK technique mapping
- Individual HTML security reports
- Optional VirusTotal API integration
- Example Sigma detection rules
- Automated unit testing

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
    Risk Scoring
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

Display available command-line options:

```bash
python main.py --help
```

## Sample Analysis Results

| Sample Email | Risk Score | Risk Level |
|---|---:|---|
| Fake DHL email | 58/100 | MEDIUM |
| Fake Sparkasse email | 100/100 | HIGH |
| Normal email | 0/100 | LOW |
| VirusTotal test email | 0/100 | LOW |

These results were obtained using synthetic test emails. They demonstrate the behavior of the scoring system rather than real-world detection accuracy.

## Example Detection Output

```text
Detected Phishing Keywords:
dringend
bestätigen sie

Brand Impersonation:
Possible dhl impersonation

Suspicious URLs:
Simulated suspicious URL:
https://delivery.example.invalid

Risk Assessment:
Risk Score: 58/100
Risk Level: MEDIUM

MITRE ATT&CK Mapping:
T1566 - Phishing
T1566.002 - Spearphishing Link
T1656 - Impersonation
```

## HTML Security Reports

The analyzer automatically generates an individual HTML report for each analyzed email.

Reports include:

- Email metadata
- Detected phishing indicators
- Suspicious URLs and attachments
- Authentication findings
- Risk score and classification
- MITRE ATT&CK mappings

Generated reports are stored in the `reports/` directory.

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
- Avoid submitting private or sensitive URLs.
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

Observed result:

```text
test_high_risk ... ok
test_low_risk ... ok
test_maximum_score ... ok
test_medium_risk ... ok

Ran 4 tests

OK
```

All four automated risk scoring tests passed.

The VirusTotal integration was also tested successfully using a public URL and explicit user consent.

## Cybersecurity Skills Demonstrated

- Phishing email analysis
- Email security fundamentals
- Indicator of Compromise identification
- Threat intelligence integration
- SOC analysis workflows
- MITRE ATT&CK mapping
- Detection engineering
- Sigma rule development
- Python security automation
- Security report generation
- Automated testing
- Secure credential handling
- Git version control

## Known Limitations

- Rule-based detection can produce false positives and false negatives.
- Risk scores are heuristic and do not represent phishing probabilities.
- Authentication headers are analyzed but not independently verified.
- Attachment detection is based on filenames rather than malware scanning.
- VirusTotal reputation data may be incomplete.
- Sigma rules have not been validated in a production SIEM.
- Testing is limited to synthetic sample emails.

## Future Improvements

- Expand German phishing keyword coverage.
- Improve URL and domain analysis.
- Add attachment hash reputation checks.
- Integrate VirusTotal findings into HTML reports.
- Expand automated testing.
- Validate Sigma rules against SIEM platforms.
- Evaluate detection accuracy using a larger labeled dataset.

## Technical Documentation

Detailed technical documentation is available here:

[Technical Documentation](docs/technical_documentation.md)

## Disclaimer

This project is intended for educational purposes, defensive cybersecurity research and portfolio demonstration.

All included sample phishing emails are synthetic. Simulated phishing links use reserved test domains.

The analyzer is not a replacement for enterprise email security solutions.

## License

See the [LICENSE](LICENSE) file for licensing information.