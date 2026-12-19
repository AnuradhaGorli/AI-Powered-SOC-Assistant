import io
from datetime import datetime

from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from sqlmodel import Session, select
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from reportlab.pdfgen import canvas

from ..database import get_session
from ..auth import get_current_user
from ..models import User, Alert

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/{alert_ref}/pdf")
def generate_pdf(
    alert_ref: str,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    alert = session.exec(select(Alert).where(Alert.alert_ref == alert_ref)).first()
    if not alert:
        return {"ok": False, "error": "Alert not found"}

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4
    y = height - 2 * cm

    c.setFont("Helvetica-Bold", 16)
    c.drawString(2 * cm, y, "AI SOC Assistant — Incident Report")
    y -= 1 * cm
    c.setFont("Helvetica", 9)
    c.drawString(2 * cm, y, f"Generated: {datetime.utcnow().isoformat()}  ·  Analyst: {current_user.full_name}")
    y -= 1.2 * cm

    fields = [
        ("Incident ID", alert.alert_ref),
        ("Title", alert.title),
        ("Severity", alert.severity),
        ("Status", alert.status),
        ("Source IP", alert.source_ip),
        ("Destination IP", alert.dest_ip),
        ("Protocol", alert.protocol),
        ("Risk Score", f"{alert.risk_score}/100"),
        ("Confidence", f"{alert.confidence}%"),
        ("MITRE Mapping", alert.mitre),
        ("Timestamp", alert.timestamp),
    ]
    c.setFont("Helvetica-Bold", 11)
    c.drawString(2 * cm, y, "Incident Details")
    y -= 0.7 * cm
    c.setFont("Helvetica", 10)
    for label, value in fields:
        c.drawString(2 * cm, y, f"{label}:")
        c.drawString(6 * cm, y, str(value))
        y -= 0.55 * cm

    y -= 0.4 * cm
    c.setFont("Helvetica-Bold", 11)
    c.drawString(2 * cm, y, "Raw Log")
    y -= 0.6 * cm
    c.setFont("Courier", 8)
    for line in [alert.raw_log[i:i+95] for i in range(0, len(alert.raw_log), 95)] or [""]:
        c.drawString(2 * cm, y, line)
        y -= 0.4 * cm

    c.showPage()
    c.save()
    buf.seek(0)
    return StreamingResponse(
        buf, media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={alert_ref}-report.pdf"},
    )
