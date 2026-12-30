import argparse
from pathlib import Path

from analyzer.parser import parse_email
from analyzer.rules import detect_keywords
from analyzer.rules import detect_brand_impersonation
from analyzer.rules import detect_suspicious_urls
from analyzer.rules import detect_suspicious_attachments
from analyzer.rules import detect_authentication_failures
from analyzer.scoring import calculate_risk_score
from analyzer.scoring import map_mitre_attack
from analyzer.report import generate_report
from analyzer.vt import check_url
argument_parser = argparse.ArgumentParser(
    description="German Phishing Email Analyzer"
)

argument_parser.add_argument(
    "email_file",
    help="Path to the .eml email file"
)
argument_parser.add_argument(
    "--virustotal",
    action="store_true",
    help="Enable external VirusTotal URL reputation checks"
)
args = argument_parser.parse_args()

email_path = Path(args.email_file)

if not email_path.is_file():
    argument_parser.error("Email file not found.")

if email_path.suffix.lower() != ".eml":
    argument_parser.error("Please select a .eml file.")

print("Welcome to German Phishing Email Analyzer!")
print("------------------------------------------")
print("Analyzing file:", email_path)

email_data = parse_email(email_path)

print("Sender:", email_data["sender"])
print("Recipient:", email_data["recipient"])
print("Subject:", email_data["subject"])
print("Date:", email_data["date"])

print("\nEmail Body:")
print("------------------------------------------")
print(email_data["body"])

print("\nExtracted URLs:")
print("------------------------------------------")

for url in email_data["urls"]:
    print(url)

print("\nExtracted Attachments:")
print("------------------------------------------")

if email_data["attachments"]:
    for attachment in email_data["attachments"]:
        print(attachment)
else:
    print("No attachments found.")

print("\nEmail Authentication:")
print("------------------------------------------")
print(email_data["authentication"])

print("\nDetected Phishing Keywords:")
print("------------------------------------------")

keywords = detect_keywords(email_data)

if keywords:
    for keyword in keywords:
        print(keyword)
else:
    print("No suspicious keywords found.")

print("\nBrand Impersonation:")
print("------------------------------------------")

brand_warnings = detect_brand_impersonation(email_data)

if brand_warnings:
    for warning in brand_warnings:
        print(warning)
else:
    print("No brand impersonation detected.")

print("\nSuspicious URLs:")
print("------------------------------------------")

url_warnings = detect_suspicious_urls(email_data)

if url_warnings:
    for warning in url_warnings:
        print(warning)
else:
    print("No suspicious URLs detected.")

print("\nSuspicious Attachments:")
print("------------------------------------------")

attachment_warnings = detect_suspicious_attachments(email_data)

if attachment_warnings:
    for warning in attachment_warnings:
        print(warning)
else:
    print("No suspicious attachments detected.")

print("\nAuthentication Failures:")
print("------------------------------------------")

auth_warnings = detect_authentication_failures(email_data)

if auth_warnings:
    for warning in auth_warnings:
        print(warning)
else:
    print("No authentication failures detected.")

print("\nRisk Assessment:")
print("------------------------------------------")

score, risk_level = calculate_risk_score(
    keywords,
    brand_warnings,
    url_warnings,
    attachment_warnings,
    auth_warnings
)

print(f"Risk Score: {score}/100")
print(f"Risk Level: {risk_level}")

print("\nMITRE ATT&CK Mapping:")
print("------------------------------------------")

mitre_techniques = map_mitre_attack(
    score,
    brand_warnings,
    url_warnings,
    attachment_warnings
)

if mitre_techniques:
    for technique in mitre_techniques:
        print(technique)
else:
    print("No MITRE ATT&CK techniques mapped.")

print("\nHTML Report:")
print("------------------------------------------")

report_path = generate_report(
    email_data,
    keywords,
    brand_warnings,
    url_warnings,
    attachment_warnings,
    auth_warnings,
    score,
    risk_level,
    email_path
)

print(f"Report generated successfully: {report_path}")

print("\nVirusTotal URL Reputation:")
print("------------------------------------------")

if args.virustotal:
    print("Warning: URL lookups share data with VirusTotal.")

    if email_data["urls"]:
        for url in email_data["urls"]:
            if ".invalid" in url:
                print("Skipping simulated test URL:", url)
                continue

            print("URL:", url)

            consent = input("Check this URL? (y/n): ")

            if consent.strip().lower() == "y":
                result = check_url(url)
                print("VirusTotal Result:", result)
            else:
                print("URL lookup skipped.")
    else:
        print("No URLs available for checking.")
else:
    print("VirusTotal checks disabled.")
    print("Use --virustotal to enable checks.")