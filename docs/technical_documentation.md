# German Phishing Email Analyzer — Technical Documentation

## 1. Project Overview

The German Phishing Email Analyzer is a Python-based cybersecurity tool designed to identify potential phishing indicators in German-language emails.

The tool analyzes `.eml` files, extracts relevant information, applies detection rules, calculates a risk score, maps findings to MITRE ATT&CK techniques, and generates HTML reports.

## 2. Project Objectives

- Detect German-language phishing indicators.
- Identify potential brand impersonation.
- Analyze suspicious URLs and attachment filenames.
- Examine email authentication headers.
- Calculate an explainable phishing risk score.
- Generate structured HTML reports.
- Integrate external threat intelligence through VirusTotal.
- Provide example Sigma detection rules.

## 3. System Architecture

The analyzer follows a modular architecture.

| Module | Responsibility |
|---|---|
| main.py | Command-line interface and analysis workflow |
| parser.py | Email parsing and information extraction |
| rules.py | Phishing indicator detection |
| scoring.py | Risk scoring and MITRE ATT&CK mapping |
| report.py | HTML report generation |
| vt.py | Optional VirusTotal URL reputation lookup |
| test_scoring.py | Automated risk scoring tests |

## 4. Analysis Workflow

1. Receive an email file through the command-line interface.
2. Validate the file path and extension.
3. Extract email headers, body, URLs and attachment filenames.
4. Apply phishing detection rules.
5. Calculate the risk score.
6. Assign a risk classification.
7. Map relevant MITRE ATT&CK techniques.
8. Generate an HTML report.
9. Perform optional VirusTotal URL reputation checks with user consent.

## 5. Detection Mechanisms

### 5.1 German Phishing Keywords

The analyzer searches email subjects and bodies for suspicious German phrases.

Examples include:

- dringend
- bestätigen sie
- konto wurde gesperrt

These phrases may indicate urgency, social engineering or attempts to obtain sensitive information.

### 5.2 Brand Impersonation

The analyzer checks for possible impersonation of commonly targeted brands, including:

- DHL
- Sparkasse
- PayPal

Sender domains are compared against predefined legitimate domain lists.

### 5.3 Suspicious URL Detection

The analyzer identifies potential URL indicators, including:

- Unencrypted HTTP links
- IP-based URLs
- Unusually long URLs
- URL shortening services
- Reserved .invalid domains used in simulated test emails

### 5.4 Attachment Analysis

Attachment filenames are examined for potentially dangerous file extensions.

Examples include:

- .exe
- .bat
- .cmd
- .js
- .vbs
- .ps1
- .docm
- .xlsm

This mechanism does not execute attachments or perform malware scanning.

### 5.5 Email Authentication

The analyzer examines available Authentication-Results headers for reported failures involving:

- SPF — Sender Policy Framework
- DKIM — DomainKeys Identified Mail
- DMARC — Domain-based Message Authentication, Reporting and Conformance

The analyzer reads existing authentication results rather than independently verifying them.

## 6. Risk Scoring

The analyzer calculates a rule-based risk score between 0 and 100.

Emails are classified into three risk levels:

- LOW
- MEDIUM
- HIGH

The score is based on detected phishing indicators and is capped at 100.

The score represents a heuristic assessment, not a statistically calibrated probability of phishing.

## 7. MITRE ATT&CK Mapping

| Technique ID | Technique |
|---|---|
| T1566 | Phishing |
| T1566.001 | Spearphishing Attachment |
| T1566.002 | Spearphishing Link |
| T1656 | Impersonation |

Technique mappings describe potential attack behaviors associated with detected indicators. They do not prove that an attack has occurred.

## 8. VirusTotal Integration

The analyzer supports optional URL reputation lookups using the VirusTotal API v3.

Features include:

- API key configuration through an environment variable.
- Explicit user consent before external URL lookups.
- Retrieval of existing URL reputation reports.
- Handling of connection errors and API rate limits.
- Skipping simulated .invalid URLs.

VirusTotal checks are disabled by default.

Reputation results include malicious, suspicious, harmless and undetected classifications.

The API key must never be stored in source code or committed to GitHub.

VirusTotal results are currently displayed in the terminal and do not modify the local risk score or HTML report.

## 9. HTML Reporting

The analyzer generates individual HTML reports for analyzed emails.

Reports contain email information, detected indicators, risk assessment and relevant MITRE ATT&CK mappings.

Untrusted email content is escaped, and displayed URLs are defanged to reduce accidental interaction.

## 10. Sigma Detection Rules

The project includes two example Sigma rules:

- german_phishing_keywords.yml
- brand_impersonation.yml

These rules demonstrate how phishing detection logic may be adapted for security monitoring environments.

They require validation and adaptation before production SIEM deployment.

## 11. Testing Results

### Sample Email Analysis

| Sample Email | Risk Score | Risk Level |
|---|---:|---|
| fake_dhl.eml | 58/100 | MEDIUM |
| fake_sparkasse.eml | 100/100 | HIGH |
| normal_mail.eml | 0/100 | LOW |
| virustotal_test.eml | 0/100 | LOW |

### Automated Unit Testing

Four automated risk scoring tests were executed successfully:

- Low-risk scoring
- Medium-risk scoring
- High-risk scoring
- Maximum score enforcement

Result: 4 out of 4 tests passed.

### VirusTotal Testing

The following integration scenarios were tested successfully:

- Missing API key handling
- Live API connection
- Disabled-by-default operation
- Optional command-line activation
- Simulated URL exclusion
- User consent and live URL reputation lookup

## 12. Security and Privacy Considerations

- Suspicious attachments are not executed.
- Suspicious websites are not directly visited by the analyzer.
- External reputation checks require explicit user consent.
- API credentials are stored outside the source code.
- Sample phishing emails are synthetic and use reserved test domains.
- Private or sensitive URLs should not be shared with external services.

## 13. Known Limitations

- Keyword-based detection may produce false positives and false negatives.
- Brand domain lists require regular updates.
- Authentication headers may be missing, forged or untrusted.
- Attachment analysis is based on filenames rather than file contents.
- VirusTotal results depend on available reputation data and API limits.
- Sigma rules have not been validated in a production SIEM.
- Testing uses a limited number of synthetic emails.
- The analyzer is not a replacement for enterprise email security systems.

## 14. Future Improvements

- Expand German phishing keyword coverage.
- Improve URL and domain analysis.
- Add attachment hash reputation checks.
- Expand automated test coverage.
- Integrate VirusTotal findings into HTML reports.
- Validate Sigma rules against security monitoring platforms.
- Evaluate detection accuracy using a larger labeled email dataset.

## 15. Conclusion

The German Phishing Email Analyzer demonstrates practical cybersecurity skills in email analysis, phishing detection, Python programming, threat intelligence integration, risk assessment, security reporting and MITRE ATT&CK mapping.

The project is intended for educational purposes and defensive cybersecurity research.