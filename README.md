# Website Security Scanner

A Flask-based passive website security scanner that evaluates publicly accessible websites and generates security reports with findings, severity levels, risk scores, and remediation recommendations.

## Project Overview

Website Security Scanner helps identify common website security misconfigurations and publicly exposed security information through automated passive analysis.

It combines URL reputation checks, HTTPS and TLS analysis, DNS and email security checks, HTTP security headers, cookie analysis, and webpage inspection.

## Features

### URL and Threat Detection
1. VirusTotal URL reputation checking.
2. Suspicious URL detection.
3. Phishing indicator detection.

### HTTPS and Infrastructure Security
4. HTTPS certificate analysis.
5. TLS configuration analysis.
6. HTTP security headers analysis.
7. Public webpage analysis.
8. Cookie security analysis.
9. Mixed content detection.
10. DNS records analysis.
11. DNSSEC checking.
12. Email security analysis (SPF, DKIM and DMARC).
13. Certificate Transparency checks.
14. urlscan.io integration.
15. Redirect analysis.
16. External resource analysis.
17. Browser screenshot capture.

### Information Exposure
18. Public metadata exposure analysis.

### Security Reporting
19. Overall security verdict.
20. Severity classification.
21. Technical evidence for findings.
22. Remediation recommendations.
23. Incomplete scan reporting.
24. Security score out of 100.
25. Admin-authenticated report history and management API.
26. Delete saved reports.
27. Download PDF security reports.

## Technology Stack

- Python
- Flask
- Flask-SQLAlchemy
- SQLite
- Requests
- BeautifulSoup
- dnspython
- Cryptography
- ReportLab
- Playwright

## Project Structure

```text
WebsiteSecurityScanner/
│
├── app/
│   ├── __init__.py
│   ├── models.py
│   ├── routes.py
│   ├── scanner.py
│   ├── checks.py
│   └── virustotal.py
│
├── tests/
├── instance/
├── .venv/
├── .env
├── .env.example
├── .gitignore
├── config.py
├── requirements.txt
└── run.py
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd WebsiteSecurityScanner
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure environment variables

Create a `.env` file using `.env.example` as a template.

Configure your own secret key, access code, administrator credentials, and VirusTotal API key.

Never publish your actual `.env` file.

For HTTPS deployments, configure:

```env
SESSION_COOKIE_SECURE=true
```

### 6. Start the application

```bash
python run.py
```

The application runs on:

http://127.0.0.1:5000

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/scan` | Scan a website |
| POST | `/api/admin/login` | Administrator login |
| POST | `/api/admin/logout` | Administrator logout |
| GET | `/api/scans` | View saved reports |
| GET | `/api/scans/<id>` | View a specific report |
| DELETE | `/api/scans/<id>` | Delete a saved report |
| GET | `/api/scans/<id>/pdf` | Download PDF report |

Administrator authentication is required for report management and PDF downloads.

### Example Scan Request

POST `/api/scan`

```json
{
    "url": "https://example.com"
}
```

## Security Assessment Methodology

The scanner performs passive security assessments using publicly accessible information and external security services.

Results include:

- Overall security score.
- Security verdict.
- Individual findings.
- Severity classifications.
- Technical evidence.
- Potential impact.
- Remediation recommendations.
- Scan completion status.

## Important Limitations

- This project performs passive security assessments and is not a replacement for a professional penetration test.
- VirusTotal and urlscan.io integrations depend on their API availability and configured credentials.
- urlscan.io integration uses search functionality rather than submitting URLs for new scans.
- DKIM checking looks up configured selector records; it does not verify email signatures.
- Certificate inspection and TLS configuration checks have different validation scopes; certificate trust-chain verification is not a complete independent assessment.
- DNS rebinding protections cannot eliminate every possible network-level risk.
- Browser screenshot capture depends on the availability of a compatible browser environment.
- A screenshot's availability is reported by the scanner; this does not provide a public screenshot download endpoint.

A completed scan does not guarantee that a website is secure.

## Disclaimer

This project is intended for educational, research, and defensive cybersecurity purposes.

Only scan websites you own or have permission to assess. The scanner does not perform active exploitation or unauthorized penetration testing.

## Author

Developed as a cybersecurity portfolio project.