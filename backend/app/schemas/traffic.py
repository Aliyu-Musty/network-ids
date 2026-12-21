from typing import Optional
from pydantic import BaseModel, field_serializer
from datetime import datetime, timezone

class TrafficLogBase(BaseModel):
    src_ip: str
    dst_ip: str
    protocol: str
    packet_length: int
    classification: str

class TrafficLogCreate(TrafficLogBase):
    pass

class TrafficLogResponse(TrafficLogBase):
    id: int
    timestamp: datetime

    @field_serializer("timestamp")
    def serialize_timestamp_utc(self, value: datetime) -> str:
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        else:
            value = value.astimezone(timezone.utc)
        return value.isoformat()

    class Config:
        from_attributes = True

class SystemStats(BaseModel):
    session_id: Optional[int] = None
    total_packets: int
    total_attacks: int
    critical_alerts: int
    active_threats: int

class TrafficHistoryPoint(BaseModel):
    time: str
    packets: int
    attacks: int
