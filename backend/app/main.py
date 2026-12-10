"""FastAPI entrypoint for NEXUS SENTINEL (Part 2), built on NEXUS AD MANAGER (Part 1)."""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import models as _zt_models  # noqa: F401 - register Zero Trust + Sentinel SQLAlchemy tables
from app.core.config import CORS_ORIGINS
from app.core.rbac import RBACMiddleware
from app.db.database import Base, SessionLocal, engine
from app.routers import (
    auth,
    computers,
    dashboard,
    departments,
    devices,
    groups,
    logs,
    mfa,
    network,
    security,
    security_alerts,
    sentinel_incidents,
    sentinel_ops,
    sentinel_soc,
    settings,
    users,
    zero_trust,
)
from app.services.directory_service import get_or_create_ad_config
from app.services.policy_service import ensure_default_policies
from app.services.sentinel_core import get_settings

log = logging.getLogger("sentinel")
MONITOR_INTERVAL = int(os.getenv("SENTINEL_MONITOR_INTERVAL", "60"))


async def _monitor_loop() -> None:
    """Background network health polling (real probes for live devices)."""
    from app.services.netmon import poll_devices

    first = True
    while True:
        await asyncio.sleep(3 if first else MONITOR_INTERVAL)
        first = False
        db = SessionLocal()
        try:
            await asyncio.to_thread(poll_devices, db)
        except Exception as exc:  # noqa: BLE001 - keep the monitor alive
            log.warning("network poll failed: %s", exc)
        finally:
            db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        get_or_create_ad_config(db)
        ensure_default_policies(db)
        get_settings(db)
        from app.services.netmon import ensure_devices

        ensure_devices(db)
    finally:
        db.close()
    task = asyncio.create_task(_monitor_loop()) if MONITOR_INTERVAL > 0 else None
    yield
    if task:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(
    title="NEXUS SENTINEL API",
    description="Zero Trust Security & Intelligent Network Operations Platform (Part 2 of NEXUS AD MANAGER)",
    version="2.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def blocked_ip_guard(request: Request, call_next):
    """Enforce IP blocks created by incident response on every API call (health check excepted)."""
    path = request.url.path
    if path.startswith("/api/") and path != "/api/health" and not path.startswith("/api/sentinel/endpoints/report"):
        from app.core.security import client_ip

        ip = client_ip(request)
        if ip:
            from app.services.detection import is_ip_blocked

            db = SessionLocal()
            try:
                block = is_ip_blocked(db, ip)
            finally:
                db.close()
            if block:
                return JSONResponse(status_code=403, content={"detail": f"Access from {ip} is blocked by NEXUS SENTINEL incident response."})
    return await call_next(request)


app.add_middleware(RBACMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

for r in (auth, dashboard, users, departments, groups, computers, security, network, logs, settings,
          zero_trust, devices, mfa, security_alerts, sentinel_soc, sentinel_incidents, sentinel_ops):
    app.include_router(r.router)


@app.get("/api/health")
def api_health():
    return {"status": "ok", "service": "NEXUS SENTINEL", "version": "2.0.0"}
