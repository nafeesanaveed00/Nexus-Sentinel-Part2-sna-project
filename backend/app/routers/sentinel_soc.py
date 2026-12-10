"""NEXUS SENTINEL: SOC dashboard, event stream, alerts, detection settings, containment lists, simulation lab."""

from __future__ import annotations

from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.rbac import require_permission
from app.core.security import get_current_admin
from app.db.database import get_db
from app.models.security_event import SecurityAlert
from app.models.sentinel import BlockedIP, ConsoleLockout, SecurityEvent
from app.services.audit import record_activity
from app.services.security_monitoring import serialize_alert
from app.services.sentinel_core import SEVERITY_ORDER, get_settings, iso, serialize_event, serialize_settings, utcnow
from app.services.simulation import SCENARIOS, clear_simulation, run_scenario
from app.services.soc import soc_summary

router = APIRouter(prefix="/api/sentinel", tags=["Sentinel SOC"])


@router.get("/soc/summary")
def get_soc_summary(include_simulated: bool = True, _=Depends(get_current_admin), db: Session = Depends(get_db)):
    return soc_summary(db, include_simulated=include_simulated)


@router.get("/events")
def list_events(
    q: str = "",
    severity: str = "",
    category: str = "",
    source: str = "",
    data: str = "all",  # all | real | simulated
    hours: int = 168,
    limit: int = 300,
    after_id: int = 0,
    _=Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent).filter(SecurityEvent.created_at >= utcnow() - timedelta(hours=max(1, min(hours, 24 * 90))))
    if after_id:
        query = query.filter(SecurityEvent.id > after_id)
    if severity and severity != "all":
        query = query.filter(SecurityEvent.severity == severity)
    if category and category != "all":
        query = query.filter(SecurityEvent.category == category)
    if source and source != "all":
        query = query.filter(SecurityEvent.source == source)
    if data == "real":
        query = query.filter(SecurityEvent.is_simulated.is_(False))
    elif data == "simulated":
        query = query.filter(SecurityEvent.is_simulated.is_(True))
    if q:
        like = f"%{q}%"
        query = query.filter(SecurityEvent.message.ilike(like) | SecurityEvent.username.ilike(like) | SecurityEvent.source_ip.ilike(like))
    rows = query.order_by(SecurityEvent.id.desc()).limit(max(1, min(limit, 1000))).all()
    return {"items": [serialize_event(e) for e in rows]}


@router.get("/alerts")
def list_alerts(status: str = "", severity: str = "", data: str = "all", _=Depends(get_current_admin), db: Session = Depends(get_db)):
    query = db.query(SecurityAlert)
    if status and status != "all":
        query = query.filter(SecurityAlert.status == status)
    if severity and severity != "all":
        query = query.filter(SecurityAlert.severity == severity)
    if data == "real":
        query = query.filter(SecurityAlert.is_simulated.is_(False))
    elif data == "simulated":
        query = query.filter(SecurityAlert.is_simulated.is_(True))
    rows = query.order_by(SecurityAlert.created_at.desc()).limit(300).all()
    rows.sort(key=lambda a: (a.status == "resolved", -SEVERITY_ORDER.get(a.severity, 0)))
    return {"items": [serialize_alert(a) for a in rows]}


class AlertStatusBody(BaseModel):
    status: str = Field(pattern=r"^(open|acknowledged|resolved)$")


@router.post("/alerts/{alert_id}/status")
def set_alert_status(alert_id: int, body: AlertStatusBody, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    alert = db.get(SecurityAlert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found.")
    alert.status = body.status
    alert.acknowledged_by = admin.username
    alert.acknowledged_at = utcnow()
    db.commit()
    record_activity(db, actor_username=admin.username, action=f"ALERT_{body.status.upper()}", target_type="SecurityAlert",
                    target_name=alert.title[:160], request=request)
    return serialize_alert(alert)


@router.post("/alerts/{alert_id}/escalate")
def escalate_alert(alert_id: int, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    from app.services.incidents import create_incident, serialize_incident
    from app.models.sentinel import Incident

    admin, _ = auth
    alert = db.get(SecurityAlert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found.")
    existing = db.query(Incident).filter(Incident.source_alert_id == alert.id).first()
    if existing:
        return serialize_incident(existing)
    cat = {"BRUTE_FORCE_ACCOUNT": "brute_force", "BRUTE_FORCE_SOURCE": "brute_force", "PASSWORD_SPRAY": "brute_force",
           "SUSPICIOUS_LOGIN": "suspicious_login", "ENDPOINT_THREAT": "malware", "LATERAL_MOVEMENT": "lateral_movement",
           "REPEATED_UNAUTHORIZED_ACCESS": "policy_violation"}.get(alert.alert_type, "general")
    ip = alert.resource[3:] if alert.resource.startswith("ip:") else ""
    inc = create_incident(db, title=alert.title, description=alert.description, category=cat, severity=alert.severity,
                          created_by=admin.username, source_alert_id=alert.id, affected_username=alert.username,
                          affected_ip=ip, is_simulated=alert.is_simulated, assignee=admin.username)
    alert.status = "acknowledged"
    db.commit()
    record_activity(db, actor_username=admin.username, action="ALERT_ESCALATED", target_type="Incident", target_name=inc.reference, request=request)
    return serialize_incident(inc)


# --- Detection settings ---------------------------------------------------------


class SettingsBody(BaseModel):
    lockout_threshold: Optional[int] = Field(default=None, ge=3, le=50)
    lockout_window_mins: Optional[int] = Field(default=None, ge=1, le=1440)
    lockout_duration_mins: Optional[int] = Field(default=None, ge=1, le=1440)
    bruteforce_ip_threshold: Optional[int] = Field(default=None, ge=3, le=500)
    spray_user_threshold: Optional[int] = Field(default=None, ge=2, le=100)
    business_hours_start: Optional[int] = Field(default=None, ge=0, le=23)
    business_hours_end: Optional[int] = Field(default=None, ge=1, le=24)
    auto_response_enabled: Optional[bool] = None
    auto_block_minutes: Optional[int] = Field(default=None, ge=0, le=10080)
    require_two_person_approval: Optional[bool] = None


@router.get("/settings")
def read_settings(_=Depends(get_current_admin), db: Session = Depends(get_db)):
    return serialize_settings(get_settings(db))


@router.put("/settings")
def update_settings(body: SettingsBody, request: Request, auth=Depends(require_permission("settings:write")), db: Session = Depends(get_db)):
    admin, _ = auth
    s = get_settings(db)
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(s, k, v)
    db.commit()
    record_activity(db, actor_username=admin.username, action="SENTINEL_SETTINGS_UPDATED", target_type="SentinelSettings",
                    target_name="detection", details=changes, request=request)
    return serialize_settings(s)


# --- Containment lists -------------------------------------------------------------


@router.get("/blocked-ips")
def list_blocked(_=Depends(get_current_admin), db: Session = Depends(get_db)):
    now = utcnow()
    rows = db.query(BlockedIP).order_by(BlockedIP.id.desc()).limit(200).all()
    return {"items": [{"id": b.id, "ip_address": b.ip_address, "reason": b.reason, "created_by": b.created_by,
                       "created_at": iso(b.created_at), "expires_at": iso(b.expires_at),
                       "active": b.active and (b.expires_at is None or b.expires_at > now), "is_simulated": b.is_simulated} for b in rows]}


@router.post("/blocked-ips/{block_id}/release")
def release_block(block_id: int, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    b = db.get(BlockedIP, block_id)
    if not b:
        raise HTTPException(404, "Block not found.")
    b.active = False
    db.commit()
    record_activity(db, actor_username=admin.username, action="IP_UNBLOCKED", target_type="BlockedIP", target_name=b.ip_address, request=request)
    return {"ok": True}


@router.get("/lockouts")
def list_lockouts(_=Depends(get_current_admin), db: Session = Depends(get_db)):
    now = utcnow()
    rows = db.query(ConsoleLockout).order_by(ConsoleLockout.id.desc()).limit(100).all()
    return {"items": [{"id": r.id, "username": r.username, "locked_until": iso(r.locked_until), "reason": r.reason,
                       "active": not r.cleared and r.locked_until > now, "created_at": iso(r.created_at)} for r in rows]}


@router.post("/lockouts/{lock_id}/clear")
def clear_lockout(lock_id: int, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    r = db.get(ConsoleLockout, lock_id)
    if not r:
        raise HTTPException(404, "Lockout not found.")
    r.cleared = True
    db.commit()
    record_activity(db, actor_username=admin.username, action="CONSOLE_LOCKOUT_CLEARED", target_type="AdminUser", target_name=r.username, request=request)
    return {"ok": True}


# --- Attack Simulation Lab ---------------------------------------------------------


@router.get("/simulation/scenarios")
def scenarios(_=Depends(get_current_admin)):
    return {"items": [{"id": k, **v} for k, v in SCENARIOS.items()]}


@router.post("/simulation/run/{scenario}")
def simulate(scenario: str, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    try:
        result = run_scenario(db, scenario, admin.username)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    record_activity(db, actor_username=admin.username, action="SIMULATION_RUN", target_type="Simulation", target_name=scenario,
                    details="Simulated attack scenario (no real systems attacked).", request=request)
    return result


@router.post("/simulation/clear")
def simulate_clear(request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    counts = clear_simulation(db)
    record_activity(db, actor_username=admin.username, action="SIMULATION_CLEARED", target_type="Simulation", target_name="all",
                    details=counts, request=request)
    return {"deleted": counts}
