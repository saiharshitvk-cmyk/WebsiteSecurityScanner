
from app.checks import (
    check_cookie_security,
    check_https,
    check_mixed_content,
    check_security_headers,
    check_suspicious_url,
    check_phishing_indicators,
    check_certificate,
    fetch_public_page,
    check_tls_configuration,
    check_dns_records,
    check_dnssec,
    check_email_security,
    fetch_public_page,
    check_certificate_transparency,
    check_urlscan,
    check_redirect_analysis,
    check_external_resources,
    check_public_metadata,
)

from app.virustotal import check_virustotal

from app.screenshots import capture_screenshot

SEVERITY_POINTS = {
    "Critical": 30,
    "High": 20,
    "Medium": 10,
    "Low": 5,
    "Informational": 0,
}


def calculate_security_score(findings):
    deductions = sum(
        SEVERITY_POINTS.get(finding.get("severity"), 0)
        for finding in findings
    )

    return max(0, 100 - deductions)


def calculate_verdict(score):
    if score >= 85:
        return "Good"
    if score >= 70:
        return "Moderate"
    if score >= 40:
        return "Poor"
    return "Critical"



def run_scan(url):
    """Run passive website checks and VirusTotal reputation lookup."""

    findings = []

    # Local URL analysis.
    findings.extend(check_suspicious_url(url))
    findings.extend(check_phishing_indicators(url))
    findings.extend(check_https(url))

    # HTTPS certificate and TLS configuration analysis.
    findings.extend(check_certificate(url))
    findings.extend(check_tls_configuration(url))

    # DNS and email security analysis.
    findings.extend(check_dns_records(url))
    findings.extend(check_dnssec(url))
    findings.extend(check_email_security(url))
    findings.extend(check_certificate_transparency(url))
    findings.extend(check_urlscan(url))

    # VirusTotal reputation lookup.
    virustotal_result = check_virustotal(url)
    findings.extend(virustotal_result["findings"])

    # Fetch the publicly accessible webpage.
    response, error = fetch_public_page(url)

    if response is None:
        return {
            "status": "Incomplete",
            "url": url,
            "findings": findings,
            "security_score": None,
            "verdict": "Inconclusive",
            "virustotal": virustotal_result,
            "error": error,
            "screenshot_path": None,
            "screenshot_error": "Screenshot unavailable because the webpage could not be fetched.",
        }

    # Initialize screenshot values for every content type.
    screenshot_path = None
    screenshot_error = "Screenshot skipped because the response is not HTML."

    try:
        findings.extend(check_security_headers(response))
        findings.extend(check_cookie_security(response))
        findings.extend(check_redirect_analysis(response, url))
        findings.extend(check_external_resources(response, url))
        findings.extend(check_public_metadata(response))

        content_type = response.headers.get("Content-Type", "").lower()

        if "text/html" in content_type:
            findings.extend(check_mixed_content(response, url))
            screenshot_path, screenshot_error = capture_screenshot(url)

        score = calculate_security_score(findings)
        verdict = calculate_verdict(score)

        return {
            "status": "Completed",
            "url": url,
            "findings": findings,
            "security_score": score,
            "verdict": verdict,
            "virustotal": virustotal_result,
            "error": None,
            "screenshot_path": screenshot_path,
            "screenshot_error": screenshot_error,
        }

    finally:
        response.close()
