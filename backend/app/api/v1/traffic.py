from datetime import datetime, timedelta
from typing import List
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func
from sqlalchemy.future import select

from app.core.database import get_db
from app.models.alert import AttackAlert
from app.models.traffic import TrafficLog
from app.schemas.traffic import SystemStats, TrafficHistoryPoint

router = APIRouter()

@router.get("/stats", response_model=SystemStats)
async def get_system_stats(db: AsyncSession = Depends(get_db)):
    # Total Attacks
    attacks_count = await db.scalar(select(func.count(AttackAlert.id))) or 0
    # Critical Alerts
    critical_count = await db.scalar(
        select(func.count(AttackAlert.id)).where(AttackAlert.severity == "CRITICAL")
    ) or 0
    # Total Packets
    traffic_count = await db.scalar(select(func.count(TrafficLog.id))) or 0
    # Active Threats: actual attack alerts detected in the last 5 minutes
    active_window = datetime.utcnow() - timedelta(minutes=5)
    active_threats_count = await db.scalar(
        select(func.count(AttackAlert.id)).where(AttackAlert.timestamp >= active_window)
    ) or 0

    return {
        "total_packets": traffic_count,
        "total_attacks": attacks_count,
        "critical_alerts": critical_count,
        "active_threats": active_threats_count
    }

@router.get("/history", response_model=List[TrafficHistoryPoint])
async def get_traffic_history(
    minutes: int = Query(default=60, ge=5, le=1440),
    interval_minutes: int = Query(default=5, ge=1, le=60),
    db: AsyncSession = Depends(get_db),
):
    since = datetime.utcnow() - timedelta(minutes=minutes)

    traffic_result = await db.execute(
        select(TrafficLog.timestamp).where(TrafficLog.timestamp >= since)
    )
    attack_result = await db.execute(
        select(AttackAlert.timestamp).where(AttackAlert.timestamp >= since)
    )

    buckets = {}

    def _bucket_key(ts: datetime) -> str:
        floored_minute = (ts.minute // interval_minutes) * interval_minutes
        bucket_dt = ts.replace(minute=floored_minute, second=0, microsecond=0)
        return bucket_dt.strftime("%H:%M")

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
