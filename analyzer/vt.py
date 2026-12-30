import os
import json
import base64
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


def check_url(url):
    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        return "VirusTotal API key not configured."

    url_id = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("ascii").rstrip("=")

    api_url = (
        "https://www.virustotal.com/api/v3/urls/"
        + url_id
    )

    request = Request(
        api_url,
        headers={"x-apikey": api_key}
    )

    try:
        with urlopen(request, timeout=15) as response:
            data = json.loads(response.read())

        stats = data["data"]["attributes"][
            "last_analysis_stats"
        ]

        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except HTTPError as error:
        if error.code == 404:
            return "URL not found in VirusTotal."

        if error.code == 429:
            return "VirusTotal API rate limit reached."

        return f"VirusTotal HTTP error: {error.code}"

    except (URLError, TimeoutError):
        return "Unable to connect to VirusTotal."