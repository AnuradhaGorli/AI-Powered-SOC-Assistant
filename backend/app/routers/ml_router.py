from fastapi import APIRouter, Depends

from ..auth import get_current_user
from ..models import User
from ..schemas import EventFeatures
from ..ml.inference import analyze_event

router = APIRouter(prefix="/ml", tags=["ml"])


@router.post("/analyze")
def analyze(features: EventFeatures, current_user: User = Depends(get_current_user)):
    """
    Run a raw event's numeric features through:
      - Isolation Forest  -> unsupervised anomaly score
      - Random Forest     -> known attack-type classification + confidence
    This is the endpoint the frontend's "Analyze Event" button should call.
    """
    result = analyze_event(features.dict())
    return {"ok": True, **result}
