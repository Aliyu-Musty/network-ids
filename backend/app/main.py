from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import asyncio
import logging

from app.core.config import settings
from app.core.database import engine, Base, AsyncSessionLocal
from app.api.v1 import auth, alerts, traffic, websocket
from app.models.traffic import TrafficLog
from app.models.alert import AttackAlert
from app.services.sniffer import sniffer_service
from app.api.v1.websocket import manager

logger = logging.getLogger(__name__)
_main_loop = None

app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    description="Backend API and Real-Time WebSocket server for Network Attack Detection System."
)

# CORS Middleware (allowing React frontend)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include Routers
app.include_router(auth.router, prefix=f"{settings.API_V1_STR}/auth", tags=["Authentication"])
app.include_router(alerts.router, prefix=f"{settings.API_V1_STR}/alerts", tags=["Alerts"])
app.include_router(traffic.router, prefix=f"{settings.API_V1_STR}/traffic", tags=["Traffic"])
app.include_router(websocket.router, tags=["WebSockets"])

async def _persist_packet(pkt_meta: dict):
    """Persist a captured packet record to PostgreSQL traffic_logs."""
    try:
        async with AsyncSessionLocal() as session:
            log_entry = TrafficLog(
                src_ip=pkt_meta["src_ip"],
                dst_ip=pkt_meta["dst_ip"],
                protocol=pkt_meta["protocol"],
                packet_length=pkt_meta["packet_length"],
                classification="BENIGN",
            )
            session.add(log_entry)
            await session.commit()
    except Exception as e:
        logger.error(f"Error persisting packet to traffic_logs: {e}")

async def _persist_and_broadcast_alert(alert_data: dict):
    """Persist detected attack to attack_alerts and broadcast to WebSocket clients."""
    try:
        if alert_data.get("is_attack"):
            async with AsyncSessionLocal() as session:
                alert_entry = AttackAlert(
                    attack_type=str(alert_data.get("attack_type", "UNKNOWN")),
                    severity=str(alert_data.get("severity", "LOW")),
                    confidence=float(alert_data.get("confidence", 0.0)),
                    src_ip=str(alert_data.get("src_ip", "0.0.0.0")),
                    dst_ip=str(alert_data.get("dst_ip", "0.0.0.0")),
                    src_port=alert_data.get("src_port"),
                    dst_port=alert_data.get("dst_port"),
                    protocol=str(alert_data.get("protocol", "TCP")),
                    packet_count=int(alert_data.get("packet_count", 1)),
                    description=alert_data.get("description"),
                )
                session.add(alert_entry)
                await session.commit()
        await manager.broadcast(alert_data)
    except Exception as e:
        logger.error(f"Error persisting/broadcasting alert: {e}")

def handle_sniffer_packet(pkt_meta: dict):
    """Callback triggered for each captured IP packet."""
    if _main_loop and _main_loop.is_running():
        asyncio.run_coroutine_threadsafe(_persist_packet(pkt_meta), _main_loop)

def handle_sniffer_alert(alert_data: dict):
    """Callback triggered whenever sniffer + ML engine detects suspicious flow."""
    if _main_loop and _main_loop.is_running():
        asyncio.run_coroutine_threadsafe(_persist_and_broadcast_alert(alert_data), _main_loop)

@app.on_event("startup")
async def startup_event():
    global _main_loop
    _main_loop = asyncio.get_running_loop()

    # Create DB tables
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Register sniffer callbacks and start packet capture
    sniffer_service.register_packet_callback(handle_sniffer_packet)
    sniffer_service.register_callback(handle_sniffer_alert)
    sniffer_service.start()
    print("Application startup complete. Ready for real-time traffic detection.")

@app.on_event("shutdown")
async def shutdown_event():
    sniffer_service.stop()
    print("Application shutdown complete.")

@app.get("/")
def root():
    return {
        "system": settings.PROJECT_NAME,
        "status": "Online",
        "docs": "/docs"
    }
