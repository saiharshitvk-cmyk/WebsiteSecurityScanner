
import hashlib
import hmac
from functools import wraps
from io import BytesIO
from xml.sax.saxutils import escape

from flask import (
    Blueprint,
    current_app,
    jsonify,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
)

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle,
)
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from app.extensions import db
from app.models import Scan, Finding
from app.scanner import run_scan
from app.screenshots import SCREENSHOT_DIR


scanner_bp = Blueprint("scanner", __name__)


@scanner_bp.route("/")
def home():
    return render_template("index.html")


def admin_required(view):
    """Allow access only to authenticated administrators."""

    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if session.get("is_admin") is not True:
            return jsonify({
                "error": "Administrator authentication required."
            }), 401

        return view(*args, **kwargs)

    return wrapped_view


@scanner_bp.route("/api/admin/login", methods=["POST"])
def admin_login():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        data = {}

    username = data.get("username", "")
    password = data.get("password", "")

    configured_username = current_app.config.get("ADMIN_USERNAME")
    configured_password = current_app.config.get("ADMIN_PASSWORD")

    if not configured_username or not configured_password:
        return jsonify({
            "error": "Admin credentials are not configured."
        }), 503

    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({
            "error": "Invalid credentials."
        }), 401

    username_valid = hmac.compare_digest(
        username,
        configured_username
    )

    password_valid = hmac.compare_digest(
        password,
        configured_password
    )

    if not username_valid or not password_valid:
        return jsonify({
            "error": "Invalid credentials."
        }), 401

    session.clear()
    session.permanent = True
    session["is_admin"] = True

    return jsonify({
        "message": "Administrator login successful."
    })


@scanner_bp.route("/api/admin/logout", methods=["POST"])
@admin_required
def admin_logout():
    session.clear()

    return jsonify({
        "message": "Administrator logged out successfully."
    })


@scanner_bp.route("/api/scan", methods=["POST"])
def start_scan():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()

    if not url:
        return jsonify({
            "error": "Please provide a URL."
        }), 400

    if len(url) > 2048:
        return jsonify({
            "error": "URL is too long."
        }), 400

    result = run_scan(url)

    scan = Scan(
        url=url,
        status=result["status"],
        verdict=result["verdict"],
        security_score=result["security_score"],
    )

    db.session.add(scan)
    db.session.flush()

    for item in result["findings"]:
        finding = Finding(
            scan_id=scan.id,
            title=item["title"],
            category=item["category"],
            severity=item["severity"],
            description=item["description"],
            evidence=item.get("evidence"),
            impact=item.get("impact"),
            recommendation=item.get("recommendation"),
            source=item.get("source"),
        )

        db.session.add(finding)

    db.session.commit()

    return jsonify({
        "message": (
            "Scan completed."
            if result["status"] == "Completed"
            else "Scan completed with limitations."
        ),
        "scan_id": scan.id,
        "url": scan.url,
        "status": scan.status,
        "security_score": scan.security_score,
        "verdict": scan.verdict,
        "findings_count": len(result["findings"]),
        "findings": result["findings"],
        "virustotal_status": result["virustotal"]["status"],
        "virustotal_stats": result["virustotal"]["stats"],
        "virustotal_message": result["virustotal"]["message"],
        "error": result["error"],
        "screenshot_available": bool(result.get("screenshot_path")),
        "screenshot_error": result.get("screenshot_error"),
    }), 201


@scanner_bp.route("/api/scans", methods=["GET"])
@admin_required
def scan_history():
    scans = Scan.query.order_by(
        Scan.scanned_at.desc()
    ).all()

    return jsonify([
        {
            "id": scan.id,
            "url": scan.url,
            "scanned_at": scan.scanned_at.isoformat(),
            "status": scan.status,
            "verdict": scan.verdict,
            "security_score": scan.security_score,
            "findings_count": len(scan.findings),
        }
        for scan in scans
    ])


@scanner_bp.route(
    "/api/scans/<int:scan_id>/screenshot",
    methods=["GET"]
)
def get_scan_screenshot(scan_id):
    """Serve the screenshot associated with a saved scan."""

    scan = db.session.get(Scan, scan_id)

    if scan is None:
        return jsonify({
            "error": "Scan not found."
        }), 404

    screenshot_name = hashlib.sha256(
        scan.url.encode("utf-8")
    ).hexdigest() + ".png"

    screenshot_path = SCREENSHOT_DIR / screenshot_name

    if not screenshot_path.is_file():
        return jsonify({
            "error": "Screenshot not available."
        }), 404

    return send_from_directory(
        str(SCREENSHOT_DIR),
        screenshot_name,
        mimetype="image/png",
    )


@scanner_bp.route("/api/scans/<int:scan_id>", methods=["GET"])
@admin_required
def scan_details(scan_id):
    scan = db.session.get(Scan, scan_id)

    if scan is None:
        return jsonify({
            "error": "Scan not found."
        }), 404

    return jsonify({
        "id": scan.id,
        "url": scan.url,
        "scanned_at": scan.scanned_at.isoformat(),
        "status": scan.status,
        "verdict": scan.verdict,
        "security_score": scan.security_score,
        "findings": [
            {
                "id": finding.id,
                "title": finding.title,
                "category": finding.category,
                "severity": finding.severity,
                "description": finding.description,
                "evidence": finding.evidence,
                "impact": finding.impact,
                "recommendation": finding.recommendation,
                "source": finding.source,
            }
            for finding in scan.findings
        ],
    })


@scanner_bp.route("/api/scans/<int:scan_id>", methods=["DELETE"])
@admin_required
def delete_scan(scan_id):
    scan = db.session.get(Scan, scan_id)

    if scan is None:
        return jsonify({
            "error": "Scan not found."
        }), 404

    db.session.delete(scan)
    db.session.commit()

    return jsonify({
        "message": "Scan deleted successfully."
    })


def pdf_safe_text(value):
    """Escape text safely for ReportLab paragraphs."""

    text = str(value if value is not None else "Not provided")
    text = text.encode("latin-1", "replace").decode("latin-1")

    return escape(text).replace("\n", "<br/>")


@scanner_bp.route("/api/scans/<int:scan_id>/pdf", methods=["GET"])
@admin_required
def download_scan_pdf(scan_id):
    scan = db.session.get(Scan, scan_id)

    if scan is None:
        return jsonify({
            "error": "Scan not found."
        }), 404

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"Website Security Report - Scan {scan.id}",
        author="Website Security Scanner",
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=20,
        spaceAfter=12,
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#17365D"),
        spaceBefore=14,
        spaceAfter=8,
    )

    body_style = ParagraphStyle(
        "ReportBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13,
        spaceAfter=5,
        wordWrap="CJK",
    )

    story = [
        Paragraph(
            "Website Security Assessment Report",
            title_style
        ),
        Paragraph(
            "Website Security Scanner",
            body_style
        ),
        Spacer(1, 15),
        Paragraph(
            "Scan Overview",
            heading_style
        ),
    ]

    overview = [
        ["Scan ID", str(scan.id)],
        ["Website URL", pdf_safe_text(scan.url)],
        ["Scan Date", pdf_safe_text(scan.scanned_at.isoformat())],
        ["Status", pdf_safe_text(scan.status)],
        [
            "Security Score",
            f"{scan.security_score}/100"
            if scan.security_score is not None
            else "Not available",
        ],
        ["Security Verdict", pdf_safe_text(scan.verdict)],
        ["Total Findings", str(len(scan.findings))],
    ]

    overview_table = Table(
        overview,
        colWidths=[42 * mm, 125 * mm],
    )

    overview_table.setStyle(TableStyle([
        (
            "BACKGROUND",
            (0, 0),
            (0, -1),
            colors.HexColor("#EAF0F6")
        ),
        (
            "TEXTCOLOR",
            (0, 0),
            (0, -1),
            colors.HexColor("#17365D")
        ),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))

    story.append(overview_table)
    story.append(
        Paragraph("Security Findings", heading_style)
    )

    if not scan.findings:
        story.append(Paragraph(
            "No findings were recorded for this scan.",
            body_style
        ))

    for index, finding in enumerate(scan.findings, start=1):
        story.append(Paragraph(
            f"{index}. {pdf_safe_text(finding.title)}",
            styles["Heading3"],
        ))

        details = [
            ("Category", finding.category),
            ("Severity", finding.severity),
            ("Description", finding.description),
            ("Technical Evidence", finding.evidence),
            ("Impact", finding.impact),
            ("Recommendation", finding.recommendation),
            ("Source", finding.source),
        ]

        for label, value in details:
            story.append(Paragraph(
                f"<b>{label}:</b> {pdf_safe_text(value)}",
                body_style,
            ))

        story.append(Spacer(1, 8))

    story.append(
        Paragraph("Disclaimer", heading_style)
    )

    story.append(Paragraph(
        "This report contains results from passive security checks "
        "performed using publicly accessible information and available "
        "external services. Results are indicative and do not guarantee "
        "that a website is secure or insecure.",
        body_style,
    ))

    def add_page_number(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)

        canvas.drawRightString(
            A4[0] - 18 * mm,
            10 * mm,
            f"Page {doc.page}",
        )

        canvas.restoreState()

    document.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number,
    )

    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"security_report_{scan.id}.pdf",
    )
