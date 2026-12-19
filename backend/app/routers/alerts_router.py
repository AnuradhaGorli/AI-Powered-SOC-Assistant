from typing import List, Optional
from fastapi import APIRouter, Depends
from sqlmodel import Session, select

from ..database import get_session
from ..models import Alert, User
from ..auth import get_current_user
from ..schemas import AlertUpdate
from ..ml.inference import analyze_event

router = APIRouter(prefix="/alerts", tags=["alerts"])


def _to_frontend_shape(a: Alert) -> dict:
    return {
        "id": a.alert_ref,
        "title": a.title,
        "severity": a.severity,
        "sourceIp": a.source_ip,
        "destIp": a.dest_ip,
        "protocol": a.protocol,
        "status": a.status,
        "confidence": a.confidence,
        "riskScore": a.risk_score,
        "time": a.timestamp,
        "mitre": a.mitre,
        "rawLog": a.raw_log,
    }


@router.get("", response_model=List[dict])
def list_alerts(
    severity: Optional[str] = None,
    status_filter: Optional[str] = None,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    query = select(Alert)
    if severity:
        query = query.where(Alert.severity == severity)
    if status_filter:
        query = query.where(Alert.status == status_filter)
    alerts = session.exec(query.order_by(Alert.id.desc())).all()
    return [_to_frontend_shape(a) for a in alerts]


@router.patch("/{alert_ref}")
def update_alert(
    alert_ref: str,
    payload: AlertUpdate,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    alert = session.exec(select(Alert).where(Alert.alert_ref == alert_ref)).first()
    if not alert:
        return {"ok": False, "error": "Alert not found"}
    alert.status = payload.status
    session.add(alert)
    session.commit()
    return {"ok": True, "id": alert_ref, "status": alert.status}


@router.post("/{alert_ref}/rescan")
def rescan_alert(
    alert_ref: str,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    """Re-run the ML models against an existing alert's stored features."""
    alert = session.exec(select(Alert).where(Alert.alert_ref == alert_ref)).first()
    if not alert:
        return {"ok": False, "error": "Alert not found"}

    result = analyze_event({
        "login_attempts": alert.login_attempts,
        "request_frequency": alert.request_frequency,
        "payload_size": alert.payload_size,
        "session_duration": alert.session_duration,
        "failed_ratio": alert.failed_ratio,
    })
    alert.risk_score = result["risk_score"]
    alert.confidence = int(result["confidence"])
    session.add(alert)
    session.commit()
    return {"ok": True, "id": alert_ref, "ml_result": result}
