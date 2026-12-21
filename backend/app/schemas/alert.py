from pydantic import BaseModel, field_serializer
from datetime import datetime, timezone
from typing import Optional

class AttackAlertBase(BaseModel):
    attack_type: str
    severity: str
    confidence: float
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str
    packet_count: int = 1
    description: Optional[str] = None

class AttackAlertCreate(AttackAlertBase):
    pass

class AttackAlertResponse(AttackAlertBase):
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
