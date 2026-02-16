from fastapi import APIRouter, Depends, BackgroundTasks
from pydantic import BaseModel
from src.engine.risk_engine import RiskEngine

router = APIRouter()

class FraudRequest(BaseModel):
    user_id: str
    ip_address: str
    event_type: str
    device_id: str = "unknown"
    country: str = ""

class Signal(BaseModel):
    type: str
    score: float

class FraudResponse(BaseModel):
    decision: str
    risk_score: float
    reason: str
    signals: list[Signal] = []
    explanation: str = ""

async def get_risk_engine():
    return RiskEngine()

@router.post("/analyze", response_model=FraudResponse)
async def analyze_fraud(
    request: FraudRequest, 
    background_tasks: BackgroundTasks,
    engine: RiskEngine = Depends(get_risk_engine)
):
    result = await engine.evaluate_risk(
        user_id=request.user_id,
        ip_address=request.ip_address,
        event_type=request.event_type,
        device_id=request.device_id,
        country=request.country
    )
    
    return FraudResponse(
        decision=result.get("decision", "ALLOW"),
        risk_score=result.get("risk_score", 0.0),
        reason=result.get("explanation", "no reason"), # Map explanation to reason for compatibility or update field
        signals=result.get("signals", []),
        explanation=result.get("explanation", "")
    )
