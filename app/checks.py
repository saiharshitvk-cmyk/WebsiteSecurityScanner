
import ipaddress
import socket
import ssl
from urllib.parse import urljoin, urlparse

import requests

SECURITY_HEADERS = {
    "Strict-Transport-Security": (
        "HSTS header missing",
        "Medium",
        "Configure Strict-Transport-Security to enforce HTTPS."
    ),
    "Content-Security-Policy": (
        "Content Security Policy missing",
        "Medium",
        "Configure a suitable Content-Security-Policy."
    ),
    "X-Content-Type-Options": (
        "X-Content-Type-Options header missing",
        "Low",
        "Set X-Content-Type-Options to nosniff."
    ),
    "X-Frame-Options": (
        "Clickjacking protection header missing",
        "Low",
        "Configure X-Frame-Options or an appropriate CSP frame-ancestors directive."
    ),
    "Referrer-Policy": (
        "Referrer Policy header missing",
        "Informational",
        "Configure an appropriate Referrer-Policy."
    ),
}

def validate_url(url):
    """Validate a public HTTP or HTTPS URL."""

    try:
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            return False, "Only HTTP and HTTPS URLs are supported."

        if not parsed.hostname:
            return False, "A valid hostname is required."

        if parsed.username or parsed.password:
            return False, "URLs containing embedded credentials are not allowed."

        # Validate the port if one was supplied.
        _ = parsed.port

        addresses = {
            result[4][0]
            for result in socket.getaddrinfo(
                parsed.hostname,
                None,
                type=socket.SOCK_STREAM
            )
        }

        if not addresses:
            return False, "Hostname did not resolve to an IP address."

        for address in addresses:
            ip = ipaddress.ip_address(address)

            if not ip.is_global:
                return False, "Private or non-public network destinations are blocked."

        return True, None

    except socket.gaierror:
        return False, "Hostname could not be resolved."

    except (ValueError, TypeError, OSError):
        return False, "Invalid URL."

def fetch_public_page(url):
    """Fetch a public page without automatically following redirects."""

    valid, error = validate_url(url)

    if not valid:
        return None, error

    response = None

    try:
        response = requests.get(
            url,
            timeout=(5, 10),
            allow_redirects=False,
            stream=True,
            headers={
                "User-Agent": "WebsiteSecurityScanner/1.0"
            },
        )

        content = bytearray()

        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                continue

            content.extend(chunk)

            if len(content) > 1_000_000:
                response.close()
                return None, "Response exceeded the 1 MB scan limit."

        response._content = bytes(content)
        return response, None

    except requests.RequestException:
        if response is not None:
            response.close()

        return None, "Website could not be reached."

def check_https(url):
    """Check whether the submitted URL uses HTTPS."""

    parsed = urlparse(url)

    if parsed.scheme == "https":
        return []

    return [{
        "title": "HTTPS not enabled",
        "category": "HTTPS",
        "severity": "High",
        "description": "The submitted URL uses HTTP instead of HTTPS.",
        "evidence": f"Submitted URL scheme: {parsed.scheme}",
        "impact": "Traffic may be transmitted without transport encryption.",
        "recommendation": "Configure HTTPS and redirect HTTP traffic to HTTPS.",
        "source": "URL analysis",
    }]

def check_security_headers(response):
    """Identify missing security-related HTTP response headers."""

    findings = []

    for header, details in SECURITY_HEADERS.items():
        if header not in response.headers:
            title, severity, recommendation = details

            findings.append({
                "title": title,
                "category": "Security Headers",
                "severity": severity,
                "description": f"The {header} response header was not detected.",
                "evidence": f"{header}: missing",
                "impact": "The website may lack the protection provided by this header.",
                "recommendation": recommendation,
                "source": "HTTP response headers",
            })

    return findings

def check_cookie_security(response):
    """Check cookie attributes in accessible Set-Cookie response headers."""

    findings = []

    try:
        cookies = response.raw.headers.getlist("Set-Cookie")
    except (AttributeError, TypeError):
        cookies = []

    for cookie in cookies:
        parts = [part.strip() for part in cookie.split(";")]
        cookie_name = parts[0] if parts else "Unknown cookie"

        attributes = {
            part.split("=", 1)[0].strip().lower()
            for part in parts[1:]
            if part
        }

        if "secure" not in attributes:
            findings.append({
                "title": "Cookie missing Secure attribute",
                "category": "Cookie Security",
                "severity": "Medium",
                "description": "A response cookie does not appear to have the Secure attribute.",
                "evidence": cookie_name,
                "impact": "The cookie may be transmitted over an unencrypted HTTP connection.",
                "recommendation": "Set the Secure attribute on cookies used by HTTPS websites.",
                "source": "Set-Cookie response header",
            })

        if "httponly" not in attributes:
            findings.append({
                "title": "Cookie missing HttpOnly attribute",
                "category": "Cookie Security",
                "severity": "Low",
                "description": "A response cookie does not appear to have the HttpOnly attribute.",
                "evidence": cookie_name,
                "impact": "Client-side scripts may be able to access the cookie.",
                "recommendation": "Set HttpOnly on cookies that do not need JavaScript access.",
                "source": "Set-Cookie response header",
            })

    return findings

def check_mixed_content(response, page_url):
    """Identify HTTP resources referenced by an HTTPS webpage."""

    findings = []

    if urlparse(page_url).scheme != "https":
        return findings

    from bs4 import BeautifulSoup

    soup = BeautifulSoup(response.text, "html.parser")
    insecure_resources = []

    resource_attributes = [
        ("script", "src"),
        ("img", "src"),
        ("iframe", "src"),
        ("link", "href"),
    ]

    for tag, attribute in resource_attributes:
        for element in soup.find_all(tag):
            resource = element.get(attribute)

            if not resource:
                continue

            absolute_url = urljoin(page_url, resource)

            if urlparse(absolute_url).scheme == "http":
                insecure_resources.append(absolute_url)

    for resource in insecure_resources[:20]:
        findings.append({
            "title": "Mixed content detected",
            "category": "Website Security",
            "severity": "Medium",
            "description": "An HTTPS page references an HTTP resource.",
            "evidence": resource,
            "impact": "Unencrypted resources can weaken page security.",
            "recommendation": "Load all page resources over HTTPS.",
            "source": "Public webpage analysis",
        })

    return findings

def check_suspicious_url(url):
    """Identify suspicious patterns in a URL without visiting it."""

    import ipaddress
    from urllib.parse import urlparse

    findings = []
    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    def add_finding(title, description, evidence):
        findings.append({
            "title": title,
            "category": "Suspicious URL",
            "severity": "Medium",
            "description": description,
            "evidence": evidence,
            "impact": (
                "This URL characteristic may be associated "
                "with phishing or deceptive websites."
            ),
            "recommendation": (
                "Verify the domain and destination before "
                "interacting with the URL."
            ),
            "source": "Local URL Analysis",
        })

    # Check whether the hostname is an IP address.
    try:
        ipaddress.ip_address(hostname)
        add_finding(
            "URL uses an IP address",
            "The URL uses an IP address instead of a domain name.",
            hostname,
        )
    except ValueError:
        pass

    # Check for URL shorteners.
    shorteners = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "rebrand.ly",
        "shorturl.at",
    }

    if hostname.lower().rstrip(".") in shorteners:
        add_finding(
            "URL uses a shortening service",
            "The destination is hidden behind a URL shortener.",
            hostname,
        )

    # Check for excessive subdomains.
    if len(hostname.split(".")) > 4:
        add_finding(
            "Excessive subdomains detected",
            "The hostname contains an unusually large number "
            "of subdomains.",
            hostname,
        )

    # Check for embedded credentials or misleading @ character.
    if "@" in parsed.netloc:
        add_finding(
            "URL contains an @ character",
            "The URL contains an @ character in its network location.",
            parsed.netloc,
        )

    # Check URL length.
    if len(url) > 200:
        add_finding(
            "Unusually long URL",
            "The URL is unusually long and should be reviewed.",
            f"URL length: {len(url)} characters",
        )

    # Check for suspiciously encoded characters.
    if "%40" in url.lower() or "%2f%2f" in url.lower():
        add_finding(
            "Suspicious URL encoding",
            "The URL contains encoded characters that may "
            "be used to obscure its structure.",
            url,
        )

    return findings

def check_phishing_indicators(url):
    """Identify potential phishing indicators without visiting the URL."""

    from urllib.parse import urlparse

    findings = []
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    domain_parts = hostname.split(".")
    registered_domain = (
        ".".join(domain_parts[-2:])
        if len(domain_parts) >= 2
        else hostname
    )

    brands = {
        "google", "microsoft", "apple", "amazon",
        "paypal", "facebook", "instagram", "netflix",
        "whatsapp", "linkedin", "telegram",
    }

    suspicious_words = {
        "login", "signin", "verify", "secure",
        "account", "update", "confirm", "password",
    }

    def add_finding(title, description, evidence):
        findings.append({
            "title": title,
            "category": "Phishing Indicators",
            "severity": "Medium",
            "description": description,
            "evidence": evidence,
            "impact": (
                "This pattern may be used to imitate legitimate "
                "websites or deceive visitors."
            ),
            "recommendation": (
                "Verify the registered domain through an official "
                "source before entering credentials or personal data."
            ),
            "source": "Local Phishing Analysis",
        })

    # Brand name appearing in a domain that does not belong to that brand.
    for brand in brands:
        if brand in hostname and not registered_domain.startswith(brand + "."):
            add_finding(
                "Possible brand impersonation",
                "A known brand name appears in a domain that may "
                "not belong to that brand.",
                f"Brand keyword: {brand}; hostname: {hostname}",
            )

    # Login-related words in the hostname.
    matched_words = sorted(
        word for word in suspicious_words if word in hostname
    )

    if len(matched_words) >= 2:
        add_finding(
            "Multiple phishing-related keywords",
            "The hostname contains multiple words commonly "
            "associated with credential collection.",
            ", ".join(matched_words),
        )

    # Unusual number of hyphens.
    if hostname.count("-") >= 3:
        add_finding(
            "Excessive hyphens in hostname",
            "The hostname contains several hyphens, which "
            "can appear in deceptive domain names.",
            hostname,
        )

    return findings


def check_certificate(url):
    """Inspect public TLS certificate details."""

    import socket
    import ssl
    from datetime import datetime, timedelta, timezone
    from urllib.parse import urlparse

    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID

    findings = []
    parsed = urlparse(url)

    if parsed.scheme != "https" or not parsed.hostname:
        return findings

    hostname = parsed.hostname
    port = parsed.port or 443

    def add_finding(title, severity, description, evidence):
        findings.append({
            "title": title,
            "category": "HTTPS Certificate",
            "severity": severity,
            "description": description,
            "evidence": evidence,
            "impact": (
                "Certificate problems can undermine the "
                "authenticity and security of HTTPS connections."
            ),
            "recommendation": (
                "Review the certificate configuration and "
                "renew or replace certificates when necessary."
            ),
            "source": "TLS Certificate Analysis",
        })

    try:
        context = ssl._create_unverified_context()

        with socket.create_connection(
            (hostname, port),
            timeout=5
        ) as connection:
            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as tls_connection:
                certificate_data = tls_connection.getpeercert(
                    binary_form=True
                )

        certificate = x509.load_der_x509_certificate(
            certificate_data
        )

        now = datetime.now(timezone.utc)
        expiry = certificate.not_valid_after_utc
        issued = certificate.not_valid_before_utc

        issuer = certificate.issuer.rfc4514_string()

        if expiry < now:
            add_finding(
                "TLS certificate has expired",
                "High",
                "The presented TLS certificate is expired.",
                f"Expiration date: {expiry.isoformat()}",
            )

        elif expiry <= now + timedelta(days=30):
            add_finding(
                "TLS certificate expires soon",
                "Medium",
                "The certificate expires within 30 days.",
                f"Expiration date: {expiry.isoformat()}",
            )

        if issued > now:
            add_finding(
                "TLS certificate is not yet valid",
                "High",
                "The certificate validity period has not started.",
                f"Valid from: {issued.isoformat()}",
            )

        # Verify hostname using certificate SAN entries.
        try:
            san = certificate.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            ).value

            dns_names = san.get_values_for_type(x509.DNSName)

            ip_addresses = san.get_values_for_type(
                x509.IPAddress
            )

            hostname_matches = False

            try:
                requested_ip = __import__("ipaddress").ip_address(
                    hostname
                )

                hostname_matches = requested_ip in ip_addresses

            except ValueError:
                hostname_matches = any(
                    __import__("fnmatch").fnmatchcase(
                        hostname.lower(),
                        name.lower()
                    )
                    for name in dns_names
                )

            if not hostname_matches:
                add_finding(
                    "Certificate hostname mismatch",
                    "High",
                    "The certificate does not match the requested hostname.",
                    f"Requested hostname: {hostname}",
                )

        except x509.ExtensionNotFound:
            add_finding(
                "Certificate hostname could not be verified",
                "Medium",
                "The certificate has no Subject Alternative Name extension.",
                f"Requested hostname: {hostname}",
            )

        findings.append({
            "title": "TLS certificate information",
            "category": "HTTPS Certificate",
            "severity": "Informational",
            "description": "Public TLS certificate details were retrieved.",
            "evidence": (
                f"Issuer: {issuer}; "
                f"Valid from: {issued.isoformat()}; "
                f"Expires: {expiry.isoformat()}"
            ),
            "impact": "Certificate metadata provides information about the HTTPS configuration.",
            "recommendation": "Keep the certificate valid and properly maintained.",
            "source": "TLS Certificate Analysis",
        })

    except (ssl.SSLError, socket.timeout, OSError, ValueError):
        add_finding(
            "TLS certificate inspection failed",
            "Informational",
            "The scanner could not retrieve certificate details.",
            "TLS connection or certificate parsing failed.",
        )

    return findings


def check_tls_configuration(url):
    """Inspect the negotiated TLS protocol and cipher configuration."""

    import socket
    import ssl
    from urllib.parse import urlparse

    findings = []
    parsed = urlparse(url)

    if parsed.scheme != "https" or not parsed.hostname:
        return findings

    hostname = parsed.hostname
    port = parsed.port or 443

    def add_finding(title, severity, description, evidence, recommendation):
        findings.append({
            "title": title,
            "category": "TLS Configuration",
            "severity": severity,
            "description": description,
            "evidence": evidence,
            "impact": (
                "Weak TLS configurations may reduce the "
                "confidentiality and integrity of HTTPS connections."
            ),
            "recommendation": recommendation,
            "source": "TLS Configuration Analysis",
        })

    try:
        import certifi
        context = ssl.create_default_context(cafile=certifi.where())

        with socket.create_connection(
            (hostname, port),
            timeout=5
        ) as connection:
            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as tls_connection:

                tls_version = tls_connection.version()
                cipher = tls_connection.cipher()

        if not tls_version or not cipher:
            raise ssl.SSLError("TLS negotiation details unavailable.")

        cipher_name, cipher_protocol, cipher_bits = cipher

        # Check negotiated TLS version.
        if tls_version in ("TLSv1", "TLSv1.1"):
            add_finding(
                "Deprecated TLS protocol negotiated",
                "High",
                "The server negotiated an outdated TLS protocol.",
                f"Negotiated version: {tls_version}",
                "Configure the server to support TLS 1.2 or TLS 1.3.",
            )

        elif tls_version == "TLSv1.2":
            add_finding(
                "TLS 1.2 negotiated",
                "Informational",
                "The connection successfully negotiated TLS 1.2.",
                f"Negotiated version: {tls_version}",
                "Prefer TLS 1.3 where supported and maintain secure TLS 1.2 settings.",
            )

        elif tls_version == "TLSv1.3":
            add_finding(
                "TLS 1.3 negotiated",
                "Informational",
                "The connection successfully negotiated TLS 1.3.",
                f"Negotiated version: {tls_version}",
                "Continue maintaining an up-to-date TLS configuration.",
            )

        else:
            add_finding(
                "Unrecognized TLS protocol version",
                "Medium",
                "The negotiated TLS protocol version requires review.",
                f"Negotiated version: {tls_version}",
                "Verify that the server uses a currently supported TLS protocol.",
            )

        # Check negotiated cipher strength.
        if cipher_bits < 128:
            add_finding(
                "Weak TLS cipher strength",
                "High",
                "The negotiated cipher uses fewer than 128 encryption bits.",
                f"Cipher: {cipher_name}; Strength: {cipher_bits} bits",
                "Configure strong modern cipher suites with at least 128-bit security.",
            )

        findings.append({
            "title": "TLS connection configuration",
            "category": "TLS Configuration",
            "severity": "Informational",
            "description": "TLS connection details were retrieved successfully.",
            "evidence": (
                f"Protocol: {tls_version}; "
                f"Cipher: {cipher_name}; "
                f"Cipher protocol: {cipher_protocol}; "
                f"Strength: {cipher_bits} bits"
            ),
            "impact": "Provides visibility into the negotiated TLS configuration.",
            "recommendation": "Maintain modern TLS protocols and strong cipher suites.",
            "source": "TLS Configuration Analysis",
        })

    except (ssl.SSLError, socket.timeout, OSError, ValueError):
        add_finding(
            "TLS configuration inspection failed",
            "Informational",
            "The scanner could not retrieve TLS configuration details.",
            "TLS connection or negotiation failed.",
            "Verify that the HTTPS service is reachable and supports a valid TLS connection.",
        )

    return findings


def check_dns_records(url):
    """Analyze public DNS records using Cloudflare DNS-over-HTTPS."""

    import requests
    from urllib.parse import urlparse

    findings = []

    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname:
        return findings

    record_types = {
        "A": 1,
        "AAAA": 28,
        "MX": 15,
        "NS": 2,
        "TXT": 16,
    }

    answers = {}
    errors = []

    for record_name, record_code in record_types.items():
        try:
            response = requests.get(
                "https://cloudflare-dns.com/dns-query",
                params={
                    "name": hostname,
                    "type": record_code,
                },
                headers={
                    "accept": "application/dns-json",
                },
                timeout=(5, 10),
            )

            response.raise_for_status()
            data = response.json()

            if data.get("Status") == 0:
                answers[record_name] = [
                    record.get("data", "")
                    for record in data.get("Answer", [])
                    if record.get("type") == record_code
                ]
            elif data.get("Status") == 3:
                answers[record_name] = []
            else:
                answers[record_name] = []
                errors.append(record_name)

        except (
            requests.RequestException,
            ValueError,
            TypeError,
        ):
            answers[record_name] = []
            errors.append(record_name)

    if errors and len(errors) == len(record_types):
        findings.append({
            "title": "DNS records inspection failed",
            "category": "DNS Analysis",
            "severity": "Informational",
            "description": (
                "The scanner could not retrieve DNS records."
            ),
            "evidence": (
                "Cloudflare DNS-over-HTTPS queries failed."
            ),
            "impact": (
                "DNS configuration could not be assessed."
            ),
            "recommendation": (
                "Verify that the domain is reachable and "
                "DNS-over-HTTPS requests are permitted."
            ),
            "source": "DNS Records Analysis",
        })

        return findings

    evidence = "; ".join(
        f"{record_type}: {', '.join(records) or 'Not found'}"
        for record_type, records in answers.items()
    )

    if errors:
        evidence += (
            "; Lookup errors: " + ", ".join(errors)
        )

    findings.append({
        "title": "DNS records retrieved",
        "category": "DNS Analysis",
        "severity": "Informational",
        "description": (
            "Public DNS records were queried using "
            "Cloudflare DNS-over-HTTPS."
        ),
        "evidence": evidence,
        "impact": (
            "DNS records reveal publicly available domain "
            "infrastructure information."
        ),
        "recommendation": (
            "Review DNS records periodically and remove "
            "unnecessary or outdated entries."
        ),
        "source": "DNS Records Analysis",
    })

    return findings


def check_dnssec(url):
    """Check DNSSEC authentication using Cloudflare DNS-over-HTTPS."""

    import requests
    from urllib.parse import urlparse

    findings = []

    hostname = urlparse(url).hostname

    if not hostname:
        return findings

    try:
        response = requests.get(
            "https://cloudflare-dns.com/dns-query",
            params={
                "name": hostname,
                "type": "A",
            },
            headers={
                "accept": "application/dns-json",
            },
            timeout=(5, 10),
        )

        response.raise_for_status()
        data = response.json()

        if data.get("Status") != 0:
            raise ValueError("DNS lookup was unsuccessful.")

        authenticated = data.get("AD", False)

        if authenticated:
            findings.append({
                "title": "DNSSEC authentication successful",
                "category": "DNSSEC",
                "severity": "Informational",
                "description": (
                    "The DNS response was authenticated using DNSSEC."
                ),
                "evidence": (
                    "Cloudflare DNS-over-HTTPS returned AD=True."
                ),
                "impact": (
                    "DNSSEC authentication helps protect against "
                    "unauthorized modification of DNS responses."
                ),
                "recommendation": (
                    "Continue monitoring DNSSEC configuration "
                    "and domain signing."
                ),
                "source": "DNSSEC Verification",
            })

        else:
            findings.append({
                "title": "DNSSEC authentication not confirmed",
                "category": "DNSSEC",
                "severity": "Medium",
                "description": (
                    "The DNS response was not authenticated by "
                    "Cloudflare DNS-over-HTTPS."
                ),
                "evidence": (
                    "Cloudflare DNS-over-HTTPS returned AD=False."
                ),
                "impact": (
                    "DNS responses may lack DNSSEC authentication."
                ),
                "recommendation": (
                    "Verify that DNSSEC is enabled and correctly "
                    "configured with your domain registrar and DNS provider."
                ),
                "source": "DNSSEC Verification",
            })

    except (
        requests.RequestException,
        ValueError,
        TypeError,
    ):
        findings.append({
            "title": "DNSSEC verification failed",
            "category": "DNSSEC",
            "severity": "Informational",
            "description": (
                "The scanner could not verify DNSSEC authentication."
            ),
            "evidence": (
                "DNS-over-HTTPS verification was unsuccessful."
            ),
            "impact": (
                "DNSSEC status could not be determined."
            ),
            "recommendation": (
                "Retry the DNSSEC verification when DNS services "
                "are reachable."
            ),
            "source": "DNSSEC Verification",
        })

    return findings


def check_email_security(url):
    """Analyze public SPF, DMARC and DKIM email security records."""

    import requests
    from urllib.parse import urlparse

    findings = []

    hostname = urlparse(url).hostname

    if not hostname:
        return findings

    dns_url = "https://cloudflare-dns.com/dns-query"

    headers = {
        "accept": "application/dns-json",
    }

    def get_txt_records(domain):
        response = requests.get(
            dns_url,
            params={
                "name": domain,
                "type": "TXT",
            },
            headers=headers,
            timeout=(5, 10),
        )

        response.raise_for_status()
        data = response.json()

        if data.get("Status") != 0:
            return []

        return [
            record.get("data", "").replace('"', "")
            for record in data.get("Answer", [])
            if record.get("type") == 16
        ]

    def add_finding(
        title,
        severity,
        description,
        evidence,
        impact,
        recommendation,
    ):
        findings.append({
            "title": title,
            "category": "Email Security",
            "severity": severity,
            "description": description,
            "evidence": evidence,
            "impact": impact,
            "recommendation": recommendation,
            "source": "Email Security Analysis",
        })

    # SPF analysis.
    try:
        spf_records = [
            record
            for record in get_txt_records(hostname)
            if record.lower().startswith("v=spf1")
        ]

        if len(spf_records) == 1:
            spf = spf_records[0]

            if "-all" in spf.lower().split():
                add_finding(
                    "Strict SPF policy configured",
                    "Informational",
                    "An SPF record with a hard-fail policy was found.",
                    spf,
                    "The policy instructs receivers to reject "
                    "unauthorized senders.",
                    "Continue reviewing authorized sending sources "
                    "and keep the SPF record updated.",
                )

            elif "~all" in spf.lower().split():
                add_finding(
                    "SPF soft-fail policy configured",
                    "Medium",
                    "The SPF record uses a soft-fail policy.",
                    spf,
                    "Unauthorized senders may be treated less "
                    "strictly by receiving mail servers.",
                    "Consider using a hard-fail policy after "
                    "verifying all legitimate sending sources.",
                )

            else:
                add_finding(
                    "SPF policy requires review",
                    "Medium",
                    "An SPF record exists, but its ending policy "
                    "does not use -all or ~all.",
                    spf,
                    "The effectiveness of the sender policy "
                    "could be reduced.",
                    "Review the SPF policy and configure an "
                    "appropriate ending mechanism.",
                )

        elif not spf_records:
            add_finding(
                "SPF record missing",
                "Medium",
                "No SPF record was found for the domain.",
                "No TXT record beginning with v=spf1 was found.",
                "Receiving mail servers may have difficulty "
                "verifying authorized email senders.",
                "Publish an SPF record listing authorized "
                "email sending services.",
            )

        else:
            add_finding(
                "Multiple SPF records detected",
                "High",
                "More than one SPF record was found.",
                "; ".join(spf_records),
                "Multiple SPF records can cause SPF evaluation "
                "errors.",
                "Merge the SPF mechanisms into one valid SPF record.",
            )

    except (requests.RequestException, ValueError, TypeError):
        add_finding(
            "SPF inspection failed",
            "Informational",
            "The scanner could not retrieve the SPF record.",
            "DNS-over-HTTPS lookup failed.",
            "SPF configuration could not be assessed.",
            "Retry the SPF lookup when DNS services are reachable.",
        )

    # DMARC analysis.
    try:
        dmarc_records = [
            record
            for record in get_txt_records("_dmarc." + hostname)
            if record.lower().startswith("v=dmarc1")
        ]

        if len(dmarc_records) == 1:
            dmarc = dmarc_records[0]

            policy = None

            for part in dmarc.split(";"):
                key, separator, value = part.strip().partition("=")

                if separator and key.strip().lower() == "p":
                    policy = value.strip().lower()
                    break

            if policy == "reject":
                severity = "Informational"
                title = "Strict DMARC policy configured"
                description = (
                    "The domain uses a DMARC reject policy."
                )

            elif policy == "quarantine":
                severity = "Low"
                title = "DMARC quarantine policy configured"
                description = (
                    "The domain uses a DMARC quarantine policy."
                )

            elif policy == "none":
                severity = "Medium"
                title = "DMARC monitoring-only policy configured"
                description = (
                    "The domain uses a DMARC monitoring-only policy."
                )

            else:
                severity = "Medium"
                title = "DMARC policy requires review"
                description = (
                    "The DMARC record does not contain a recognized "
                    "policy value."
                )

            add_finding(
                title,
                severity,
                description,
                dmarc,
                "DMARC policy helps receiving mail servers "
                "handle messages that fail authentication.",
                "Review DMARC reporting and gradually enforce "
                "an appropriate policy.",
            )

        elif not dmarc_records:
            add_finding(
                "DMARC record missing",
                "Medium",
                "No DMARC record was found.",
                "No valid DMARC TXT record was found at "
                "_dmarc." + hostname,
                "The domain lacks a published DMARC policy "
                "for handling email authentication failures.",
                "Publish a DMARC record and configure an "
                "appropriate policy.",
            )

        else:
            add_finding(
                "Multiple DMARC records detected",
                "High",
                "Multiple DMARC records were found.",
                "; ".join(dmarc_records),
                "Multiple DMARC records can cause policy "
                "evaluation problems.",
                "Keep one valid DMARC record for the domain.",
            )

    except (requests.RequestException, ValueError, TypeError):
        add_finding(
            "DMARC inspection failed",
            "Informational",
            "The scanner could not retrieve the DMARC record.",
            "DNS-over-HTTPS lookup failed.",
            "DMARC configuration could not be assessed.",
            "Retry the DMARC lookup when DNS services are reachable.",
        )

    # DKIM limitation.
    add_finding(
        "DKIM selector required",
        "Informational",
        "DKIM public keys are published under selector-specific "
        "DNS names. Automatic verification requires a known selector.",
        "No DKIM selector was supplied for this inspection.",
        "DKIM configuration could not be conclusively assessed.",
        "Provide a known DKIM selector to retrieve and inspect "
        "its public key.",
    )

    return findings


def check_certificate_transparency(url):
    from urllib.parse import urlsplit

    hostname = urlsplit(url).hostname

    if not hostname:
        return [{
            "title": "Certificate Transparency lookup failed",
            "category": "Certificate Transparency",
            "severity": "Informational",
            "description": "A valid hostname could not be extracted from the URL.",
            "evidence": "Invalid hostname.",
            "impact": "Certificate history could not be checked.",
            "recommendation": "Verify the target URL.",
            "source": "Cert Spotter",
        }]

    api_url = "https://api.certspotter.com/v1/issuances"

    params = {
        "domain": hostname,
        "include_subdomains": "true",
        "expand": ["dns_names", "issuer"],
    }

    try:
        response = requests.get(
            api_url,
            params=params,
            headers={"User-Agent": "WebsiteSecurityScanner/1.0"},
            timeout=(5, 20),
        )

        response.raise_for_status()
        certificates = response.json()

        if not isinstance(certificates, list):
            raise ValueError("Unexpected API response format.")

        if not certificates:
            return [{
                "title": "No certificate records found",
                "category": "Certificate Transparency",
                "severity": "Informational",
                "description": (
                    "Cert Spotter returned no certificate records "
                    "for this domain."
                ),
                "evidence": f"Domain: {hostname}",
                "impact": "No certificate history was available from this lookup.",
                "recommendation": (
                    "Verify the domain and check its certificate history "
                    "again later if necessary."
                ),
                "source": "Cert Spotter",
            }]

        dns_names = set()
        issuers = set()
        revoked_count = 0

        for certificate in certificates:
            for name in certificate.get("dns_names", []):
                dns_names.add(name)

            issuer = certificate.get("issuer", {})
            if isinstance(issuer, dict):
                issuer_name = issuer.get("friendly_name")
                if issuer_name:
                    issuers.add(issuer_name)

            if certificate.get("revoked") is True:
                revoked_count += 1

        latest_certificate = max(
            certificates,
            key=lambda cert: cert.get("not_before", ""),
        )

        latest_issuer = latest_certificate.get("issuer", {})
        if not isinstance(latest_issuer, dict):
            latest_issuer = {}

        evidence = (
            f"Domain: {hostname}\n"
            f"Certificate records found: {len(certificates)}\n"
            f"Unique DNS names: {len(dns_names)}\n"
            f"Certificate issuers: {len(issuers)}\n"
            f"Revoked records: {revoked_count}\n"
            f"Latest certificate issuer: "
            f"{latest_issuer.get('friendly_name', 'Unknown')}\n"
            f"Latest certificate issued: "
            f"{latest_certificate.get('not_before', 'Unknown')}\n"
            f"Latest certificate expires: "
            f"{latest_certificate.get('not_after', 'Unknown')}\n"
            f"Discovered DNS names: "
            f"{', '.join(sorted(dns_names)[:10])}"
        )

        return [{
            "title": "Certificate Transparency analysis completed",
            "category": "Certificate Transparency",
            "severity": "Informational",
            "description": (
                "Public Certificate Transparency records were retrieved "
                "successfully for the domain and its subdomains."
            ),
            "evidence": evidence,
            "impact": (
                "Certificate records provide visibility into certificates "
                "issued for the domain and associated DNS names."
            ),
            "recommendation": (
                "Review unfamiliar DNS names and certificate issuances "
                "to confirm they are legitimate."
            ),
            "source": "Cert Spotter",
        }]

    except requests.exceptions.Timeout:
        error = "Cert Spotter request timed out."

    except requests.exceptions.RequestException as exc:
        error = f"Cert Spotter request failed: {exc}"

    except (ValueError, TypeError) as exc:
        error = f"Invalid Cert Spotter response: {exc}"

    return [{
        "title": "Certificate Transparency lookup unavailable",
        "category": "Certificate Transparency",
        "severity": "Informational",
        "description": (
            "Certificate Transparency analysis could not be completed."
        ),
        "evidence": error,
        "impact": "Certificate history could not be assessed.",
        "recommendation": (
            "Try the scan again later. The external CT service may "
            "be temporarily unavailable."
        ),
        "source": "Cert Spotter",
    }]
def check_urlscan(url):
    from urllib.parse import urlsplit

    hostname = urlsplit(url).hostname

    if not hostname:
        return [{
            "title": "urlscan.io lookup failed",
            "category": "URL Scan Intelligence",
            "severity": "Informational",
            "description": "A valid hostname could not be extracted.",
            "evidence": "Invalid hostname.",
            "impact": "Existing public scan information could not be retrieved.",
            "recommendation": "Verify the target URL.",
            "source": "urlscan.io",
        }]

    api_url = "https://urlscan.io/api/v1/search/"

    params = {
        "q": f"page.domain:{hostname}",
        "size": 5,
    }

    try:
        response = requests.get(
            api_url,
            params=params,
            headers={"User-Agent": "WebsiteSecurityScanner/1.0"},
            timeout=(5, 20),
        )

        response.raise_for_status()
        data = response.json()

        if not isinstance(data, dict):
            raise ValueError("Unexpected API response format.")

        results = data.get("results", [])

        if not isinstance(results, list):
            raise ValueError("Invalid search results format.")

        matching_results = []

        for result in results:
            if not isinstance(result, dict):
                continue

            page = result.get("page", {})
            if not isinstance(page, dict):
                continue

            page_url = page.get("url", "")
            page_hostname = urlsplit(page_url).hostname

            if (
                page_hostname
                and (
                    page_hostname.lower() == hostname.lower()
                    or page_hostname.lower().endswith(
                        "." + hostname.lower()
                    )
                )
            ):
                matching_results.append(result)

        if not matching_results:
            return [{
                "title": "No existing public urlscan.io results found",
                "category": "URL Scan Intelligence",
                "severity": "Informational",
                "description": (
                    "No matching existing public scan results "
                    "were found for this domain."
                ),
                "evidence": f"Domain searched: {hostname}",
                "impact": (
                    "No historical public scan information was available."
                ),
                "recommendation": (
                    "Try again later. This does not mean the website "
                    "is unsafe or has never been scanned."
                ),
                "source": "urlscan.io",
            }]

        evidence_lines = [
            f"Domain searched: {hostname}",
            f"Matching public scans found: {len(matching_results)}",
        ]

        for index, result in enumerate(matching_results[:5], start=1):
            page = result.get("page", {})
            stats = result.get("stats", {})
            task = result.get("task", {})

            if not isinstance(stats, dict):
                stats = {}

            if not isinstance(task, dict):
                task = {}

            evidence_lines.extend([
                "",
                f"Public scan #{index}:",
                f"Page URL: {page.get('url', 'Unknown')}",
                f"Page title: {page.get('title', 'Unknown')}",
                f"HTTP status: {page.get('status', 'Unknown')}",
                f"Server: {page.get('server', 'Unknown')}",
                f"IP address: {page.get('ip', 'Unknown')}",
                f"ASN: {page.get('asn', 'Unknown')}",
                f"TLS issuer: {page.get('tlsIssuer', 'Unknown')}",
                f"TLS age (days): {page.get('tlsAgeDays', 'Unknown')}",
                f"Redirect information: {page.get('redirected', 'Unknown')}",
                f"Network requests: {stats.get('requests', 'Unknown')}",
                f"Unique IPs: {stats.get('uniqIPs', 'Unknown')}",
                f"Scan time: {task.get('time', 'Unknown')}",
                f"Scan ID: {task.get('uuid', 'Unknown')}",
            ])

        return [{
            "title": "urlscan.io public scan lookup completed",
            "category": "URL Scan Intelligence",
            "severity": "Informational",
            "description": (
                "Existing public urlscan.io results were retrieved "
                "and filtered for the target domain."
            ),
            "evidence": "\n".join(evidence_lines),
            "impact": (
                "Historical public scan information provides additional "
                "visibility into website infrastructure and resources."
            ),
            "recommendation": (
                "Review the retrieved scan information for unfamiliar "
                "infrastructure, unexpected redirects or suspicious resources."
            ),
            "source": "urlscan.io",
        }]

    except requests.exceptions.Timeout:
        error = "urlscan.io request timed out."

    except requests.exceptions.RequestException as exc:
        error = f"urlscan.io request failed: {exc}"

    except (ValueError, TypeError) as exc:
        error = f"Invalid urlscan.io response: {exc}"

    return [{
        "title": "urlscan.io lookup unavailable",
        "category": "URL Scan Intelligence",
        "severity": "Informational",
        "description": "Public scan information could not be retrieved.",
        "evidence": error,
        "impact": "Historical scan information could not be assessed.",
        "recommendation": "Try the lookup again later.",
        "source": "urlscan.io",
    }]

def check_redirect_analysis(response, page_url):
    """Passively inspect redirects without following them."""

    from urllib.parse import urljoin, urlsplit

    findings = []

    if response.status_code not in (301, 302, 303, 307, 308):
        return findings

    location = response.headers.get("Location")

    if not location:
        findings.append({
            "title": "Redirect without Location header",
            "category": "Redirect Analysis",
            "severity": "Low",
            "description": "The server returned a redirect status without a Location header.",
            "evidence": f"HTTP status: {response.status_code}",
            "impact": "Clients may be unable to determine the intended redirect destination.",
            "recommendation": "Configure a valid Location header for redirect responses.",
            "source": "HTTP response headers",
        })
        return findings

    try:
        destination = urljoin(page_url, location)
        original_host = urlsplit(page_url).hostname
        destination_parts = urlsplit(destination)

        if destination_parts.scheme not in ("http", "https") or not destination_parts.hostname:
            raise ValueError("Invalid redirect destination")

        cross_domain = (
            destination_parts.hostname.lower() != original_host.lower()
        )

        findings.append({
            "title": "HTTP redirect detected",
            "category": "Redirect Analysis",
            "severity": "Informational",
            "description": "The server returned an HTTP redirect.",
            "evidence": (
                f"HTTP status: {response.status_code}\n"
                f"Destination: {destination_parts.scheme}://"
                f"{destination_parts.hostname}"
                f"{destination_parts.path}"
                f"\nCross-domain redirect: {cross_domain}"
            ),
            "impact": "Redirects can send visitors to another location. Cross-domain redirects should be reviewed to ensure the destination is trusted.",
            "recommendation": "Verify that the redirect destination is expected and trusted.",
            "source": "HTTP response headers",
        })

    except (ValueError, TypeError):
        findings.append({
            "title": "Invalid redirect destination",
            "category": "Redirect Analysis",
            "severity": "Medium",
            "description": "The redirect contains an invalid or unsupported destination.",
            "evidence": f"Location header: {location[:200]}",
            "impact": "Clients may be directed to an unexpected or unusable destination.",
            "recommendation": "Review and correct the redirect destination.",
            "source": "HTTP response headers",
        })

    return findings

def check_external_resources(response, page_url):
    """Identify external resources referenced by a public webpage."""

    from bs4 import BeautifulSoup
    from urllib.parse import urljoin, urlsplit

    findings = []

    soup = BeautifulSoup(response.text, "html.parser")
    original_host = urlsplit(page_url).hostname

    resource_attributes = [
        ("script", "src", "JavaScript"),
        ("link", "href", "Stylesheet"),
        ("img", "src", "Image"),
        ("iframe", "src", "Embedded frame"),
    ]

    external_resources = []

    for tag, attribute, resource_type in resource_attributes:
        for element in soup.find_all(tag):
            resource = element.get(attribute)

            if not resource:
                continue

            absolute_url = urljoin(page_url, resource)
            parsed_url = urlsplit(absolute_url)

            if parsed_url.scheme not in ("http", "https"):
                continue

            if parsed_url.hostname and parsed_url.hostname.lower() != original_host.lower():
                external_resources.append({
                    "type": resource_type,
                    "url": f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}",
                })

    for resource in external_resources[:20]:
        findings.append({
            "title": "External resource detected",
            "category": "External Resource Analysis",
            "severity": "Informational",
            "description": "The webpage references a resource hosted on another domain.",
            "evidence": (
                f"Resource type: {resource['type']}\n"
                f"Resource URL: {resource['url']}"
            ),
            "impact": "External resources introduce dependencies on third-party domains.",
            "recommendation": "Review third-party resources and ensure they come from trusted sources.",
            "source": "Public webpage analysis",
        })

    return findings

def check_public_metadata(response):
    """Identify publicly exposed metadata in webpage HTML."""

    from bs4 import BeautifulSoup

    findings = []

    content_type = response.headers.get("Content-Type", "").lower()

    if "text/html" not in content_type:
        return findings

    soup = BeautifulSoup(response.text, "html.parser")

    metadata_names = {
        "author": "Author metadata",
        "generator": "Website generator information",
        "application-name": "Application name",
        "copyright": "Copyright metadata",
    }

    for meta in soup.find_all("meta"):
        name = meta.get("name", "").lower().strip()
        content = meta.get("content", "").strip()

        if name not in metadata_names or not content:
            continue

        findings.append({
            "title": f"Public metadata detected: {name}",
            "category": "Metadata Exposure",
            "severity": "Informational",
            "description": metadata_names[name] + " is publicly available.",
            "evidence": f"Metadata name: {name}\nContent: {content[:300]}",
            "impact": "Public metadata may reveal information about the website or its development environment.",
            "recommendation": "Review whether the disclosed metadata is necessary.",
            "source": "Public webpage metadata",
        })

    return findings