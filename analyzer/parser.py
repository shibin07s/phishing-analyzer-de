import re
from email import policy
from email.parser import BytesParser


def parse_email(file_path):
    with open(file_path, "rb") as file:
        email_message = BytesParser(
            policy=policy.default
        ).parse(file)

    body = email_message.get_body(
        preferencelist=("plain", "html")
    )

    body_text = body.get_content() if body else ""

    urls = re.findall(r'https?://[^\s<>"\']+', body_text)

    attachments = []

    for part in email_message.iter_attachments():
        filename = part.get_filename()

        if filename:
            attachments.append(filename)

    authentication = email_message.get(
        "Authentication-Results", "Not available"
    )

    return {
        "sender": email_message.get("From", ""),
        "recipient": email_message.get("To", ""),
        "subject": email_message.get("Subject", ""),
        "date": email_message.get("Date", ""),
        "body": body_text,
        "urls": urls,
        "attachments": attachments,
        "authentication": authentication
    }