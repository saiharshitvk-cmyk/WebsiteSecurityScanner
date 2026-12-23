
from datetime import datetime, timezone

from app.extensions import db


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)

    url = db.Column(db.String(2048), nullable=False)
    scanned_at = db.Column(
        db.DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )

    status = db.Column(db.String(30), default="Pending", nullable=False)
    verdict = db.Column(db.String(50), default="Inconclusive")
    security_score = db.Column(db.Integer, nullable=True)

    findings = db.relationship(
        "Finding",
        backref="scan",
        cascade="all, delete-orphan",
        lazy=True
    )


class Finding(db.Model):
    __tablename__ = "findings"

    id = db.Column(db.Integer, primary_key=True)

    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.id"),
        nullable=False
    )

    title = db.Column(db.String(255), nullable=False)
    category = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(30), nullable=False)

    description = db.Column(db.Text, nullable=False)
    evidence = db.Column(db.Text)
    impact = db.Column(db.Text)
    recommendation = db.Column(db.Text)

    source = db.Column(db.String(100))
