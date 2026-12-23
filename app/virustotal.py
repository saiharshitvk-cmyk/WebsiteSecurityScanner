
import base64
import os

import requests


VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/urls"


def check_virustotal(url):
    """Look up an existing URL reputation report on VirusTotal."""

    api_key = os.getenv("VIRUSTOTAL_API_KEY")

    if not api_key:
        return {
            "status": "Unavailable",
            "message": "VirusTotal API key is not configured.",
            "findings": [],
            "stats": None,
        }

    url_id = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("utf-8").rstrip("=")

    try:
        response = requests.get(
            f"{VIRUSTOTAL_URL}/{url_id}",
            headers={"x-apikey": api_key},
            timeout=(5, 15),
        )

        if response.status_code == 404:
            return {
                "status": "Not Found",
                "message": "No existing VirusTotal report was found for this URL.",
                "findings": [],
                "stats": None,
            }

        if response.status_code == 429:
            return {
                "status": "Unavailable",
                "message": "VirusTotal API rate limit reached.",
                "findings": [],
                "stats": None,
            }

        response.raise_for_status()

        data = response.json().get("data", {})
        attributes = data.get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        findings = []

        if malicious > 0:
            findings.append({
                "title": "URL flagged as malicious by VirusTotal",
                "category": "URL Reputation",
                "severity": "High",
                "description": (
                    "One or more security vendors flagged this URL "
                    "as malicious."
                ),
                "evidence": f"Malicious detections: {malicious}",
                "impact": (
                    "The URL may lead to malicious or harmful content."
                ),
                "recommendation": (
                    "Avoid visiting the URL and investigate the "
                    "reported detections."
                ),
                "source": "VirusTotal",
            })

        if suspicious > 0:
            findings.append({
                "title": "URL flagged as suspicious by VirusTotal",
                "category": "URL Reputation",
                "severity": "Medium",
                "description": (
                    "One or more security vendors flagged this URL "
                    "as suspicious."
                ),
                "evidence": f"Suspicious detections: {suspicious}",
                "impact": (
                    "The URL may contain suspicious or potentially "
                    "unsafe content."
                ),
                "recommendation": (
                    "Review the URL and its reputation before "
                    "interacting with it."
                ),
                "source": "VirusTotal",
            })

        return {
            "status": "Completed",
            "message": "VirusTotal reputation lookup completed.",
            "findings": findings,
            "stats": stats,
        }

    except requests.Timeout:
        return {
            "status": "Unavailable",
            "message": "VirusTotal request timed out.",
            "findings": [],
            "stats": None,
        }

    except requests.RequestException:
        return {
            "status": "Unavailable",
            "message": "VirusTotal service could not be reached.",
            "findings": [],
            "stats": None,
        }

    except (ValueError, TypeError, AttributeError):
        return {
            "status": "Unavailable",
            "message": "Invalid response received from VirusTotal.",
            "findings": [],
            "stats": None,
        }
