from datetime import datetime, timedelta, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func
from sqlalchemy.future import select

from app.core.config import settings
from app.core.database import get_db
from app.models.alert import AttackAlert
from app.models.traffic import TrafficLog
from app.models.session import MonitoringSession
from app.schemas.traffic import SystemStats, TrafficHistoryPoint
from app.services.sniffer import sniffer_service
from app.services.detector import detection_engine

router = APIRouter()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{settings.API_V1_STR}/auth/login")


def get_current_user(token: str = Depends(oauth2_scheme)) -> str:
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.ALGORITHM])
        subject = payload.get("sub")
        if not subject:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        return subject
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Could not validate credentials")


class SettingsPayload(BaseModel):
    interface: Optional[str] = ""
    confidence_threshold: float = Field(default=0.75, ge=0.5, le=0.99)

async def _resolve_session_id(db: AsyncSession, session_id: Optional[int]) -> Optional[int]:
    if session_id is not None:
        return session_id
    return await db.scalar(
        select(MonitoringSession.id)
        .where(MonitoringSession.is_active == True)
        .order_by(MonitoringSession.started_at.desc())
        .limit(1)
    )

@router.get("/stats", response_model=SystemStats)
async def get_system_stats(
    session_id: Optional[int] = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    active_session_id = await _resolve_session_id(db, session_id)
    if active_session_id is None:
        return {
            "session_id": None,
            "total_packets": 0,
            "total_attacks": 0,
            "critical_alerts": 0,
            "active_threats": 0,
        }

    # Total Attacks in current session
    attacks_count = await db.scalar(
        select(func.count(AttackAlert.id)).where(AttackAlert.session_id == active_session_id)
    ) or 0
    # Critical Alerts in current session
    critical_count = await db.scalar(
        select(func.count(AttackAlert.id)).where(
            AttackAlert.session_id == active_session_id,
            AttackAlert.severity == "CRITICAL",
        )
    ) or 0
    # Total Packets in current session
    traffic_count = await db.scalar(
        select(func.count(TrafficLog.id)).where(TrafficLog.session_id == active_session_id)
    ) or 0
    # Active Threats in current session (last 5 minutes)
    active_window = datetime.utcnow() - timedelta(minutes=5)
    active_threats_count = await db.scalar(
        select(func.count(AttackAlert.id)).where(
            AttackAlert.session_id == active_session_id,
            AttackAlert.timestamp >= active_window,
        )
    ) or 0

    return {
        "session_id": active_session_id,
        "total_packets": traffic_count,
        "total_attacks": attacks_count,
        "critical_alerts": critical_count,
        "active_threats": active_threats_count
    }

@router.get("/history", response_model=List[TrafficHistoryPoint])
async def get_traffic_history(
    minutes: int = Query(default=60, ge=5, le=1440),
    interval_minutes: int = Query(default=5, ge=1, le=60),
    session_id: Optional[int] = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    active_session_id = await _resolve_session_id(db, session_id)
    if active_session_id is None:
        return []

    since = datetime.utcnow() - timedelta(minutes=minutes)

    traffic_result = await db.execute(
        select(TrafficLog.timestamp).where(
            TrafficLog.session_id == active_session_id,
            TrafficLog.timestamp >= since,
        )
    )
    attack_result = await db.execute(
        select(AttackAlert.timestamp).where(
            AttackAlert.session_id == active_session_id,
            AttackAlert.timestamp >= since,
        )
    )

    buckets = {}

    def _bucket_key(ts: datetime) -> str:
        if ts.tzinfo is not None:
            ts = ts.astimezone(timezone.utc)
        else:
            ts = ts.replace(tzinfo=timezone.utc)
        floored_minute = (ts.minute // interval_minutes) * interval_minutes
        bucket_dt = ts.replace(minute=floored_minute, second=0, microsecond=0)
        return bucket_dt.isoformat()

    for (ts,) in traffic_result.all():
        if ts is not None:
            key = _bucket_key(ts)
            if key not in buckets:
                buckets[key] = {"packets": 0, "attacks": 0}
            buckets[key]["packets"] += 1

    for (ts,) in attack_result.all():
        if ts is not None:
            key = _bucket_key(ts)
            if key not in buckets:
                buckets[key] = {"packets": 0, "attacks": 0}
            buckets[key]["attacks"] += 1

    return [
        {"time": key, "packets": counts["packets"], "attacks": counts["attacks"]}
        for key, counts in sorted(buckets.items())
    ]

@router.get("/analytics")
async def get_traffic_analytics(
    minutes: int = Query(default=60, ge=5, le=1440),
    interval_minutes: int = Query(default=5, ge=1, le=60),
    session_id: Optional[int] = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    active_session_id = await _resolve_session_id(db, session_id)
    if active_session_id is None:
        return {
            "history": [],
            "attack_types": [],
            "severity_counts": [],
            "top_source_ips": [],
        }

    history = await get_traffic_history(
        minutes=minutes,
        interval_minutes=interval_minutes,
        session_id=active_session_id,
        db=db,
    )

    atk_rows = await db.execute(
        select(AttackAlert.attack_type, func.count(AttackAlert.id))
        .where(AttackAlert.session_id == active_session_id)
        .group_by(AttackAlert.attack_type)
        .order_by(func.count(AttackAlert.id).desc())
    )
    sev_rows = await db.execute(
        select(AttackAlert.severity, func.count(AttackAlert.id))
        .where(AttackAlert.session_id == active_session_id)
        .group_by(AttackAlert.severity)
        .order_by(func.count(AttackAlert.id).desc())
    )
    ip_rows = await db.execute(
        select(AttackAlert.src_ip, func.count(AttackAlert.id))
        .where(AttackAlert.session_id == active_session_id)
        .group_by(AttackAlert.src_ip)
        .order_by(func.count(AttackAlert.id).desc())
        .limit(10)
    )

    return {
        "history": history,
        "attack_types": [{"name": r[0], "count": r[1]} for r in atk_rows.all()],
        "severity_counts": [{"name": r[0], "count": r[1]} for r in sev_rows.all()],
        "top_source_ips": [{"ip": r[0], "count": r[1]} for r in ip_rows.all()],
    }

@router.get("/sniffer/status")
async def get_sniffer_status():
    return {"is_running": sniffer_service.is_running}

@router.post("/sniffer/start")
async def start_sniffer():
    sniffer_service.start()
    return {"is_running": sniffer_service.is_running}

@router.post("/sniffer/stop")
async def stop_sniffer():
    sniffer_service.stop()
    return {"is_running": sniffer_service.is_running}

@router.get("/settings")
async def get_settings(_user: str = Depends(get_current_user)):
    return {
        "interface": sniffer_service.interface or "",
        "confidence_threshold": detection_engine.confidence_threshold,
    }

@router.put("/settings")
async def update_settings(payload: SettingsPayload, _user: str = Depends(get_current_user)):
    new_iface = payload.interface.strip() if payload.interface else ""
    target_iface = new_iface or None

    detection_engine.confidence_threshold = payload.confidence_threshold

    if target_iface != sniffer_service.interface:
        was_running = sniffer_service.is_running
        if was_running:
            sniffer_service.stop()
        sniffer_service.interface = target_iface
        if was_running:
            sniffer_service.start()

    return {
        "interface": sniffer_service.interface or "",
        "confidence_threshold": detection_engine.confidence_threshold,
        "is_running": sniffer_service.is_running,
    }
