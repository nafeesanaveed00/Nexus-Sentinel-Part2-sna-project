"""NEXUS SENTINEL: network, endpoints, vulnerabilities, compliance, AD health, backups, reports, operators."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.rbac import ROLE_ADMIN, ROLE_DESCRIPTIONS, ROLE_PERMISSIONS, require_permission
from app.core.security import get_current_admin, hash_password, validate_admin_password_strength
from app.db.database import get_db
from app.db.models import AdminSession, AdminUser
from app.models.sentinel import EndpointPosture, NetworkDevice, Vulnerability
from app.services import adhealth, backup, compliance, endpoints, netmon, reports, vulnerability
from app.services.audit import record_activity
from app.services.sentinel_core import emit_event, iso

router = APIRouter(prefix="/api/sentinel", tags=["Sentinel Operations"])


# --- Network monitoring & topology ---------------------------------------------------


@router.get("/network/devices")
def get_devices(_=Depends(get_current_admin), db: Session = Depends(get_db)):
    netmon.ensure_devices(db)
    return {"items": [netmon.serialize_device(d) for d in db.query(NetworkDevice).order_by(NetworkDevice.monitor_mode, NetworkDevice.name).all()]}


@router.post("/network/poll")
def poll(_=Depends(get_current_admin), db: Session = Depends(get_db)):
    return {"items": netmon.poll_devices(db)}


@router.get("/network/devices/{device_id}/history")
def history(device_id: int, _=Depends(get_current_admin), db: Session = Depends(get_db)):
    return {"items": netmon.device_history(db, device_id)}


class DeviceBody(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    ip_address: str = Field(min_length=2, max_length=64)
    device_type: str = Field(default="host", pattern=r"^(router|switch|server|firewall|workstation|domain_controller|host)$")
    check_port: Optional[int] = Field(default=None, ge=1, le=65535)


@router.post("/network/devices", status_code=201)
def add_device(body: DeviceBody, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    n = db.query(NetworkDevice).filter(NetworkDevice.node_id.like("LIVE-%")).count() + 1
    node = f"LIVE-{n}"
    while db.query(NetworkDevice).filter(NetworkDevice.node_id == node).first():
        n += 1
        node = f"LIVE-{n}"
    d = NetworkDevice(node_id=node, name=body.name, device_type=body.device_type, ip_address=body.ip_address.strip(),
                      check_port=body.check_port, monitor_mode="live", model="Operator-defined target")
    db.add(d)
    db.commit()
    record_activity(db, actor_username=admin.username, action="NETMON_DEVICE_ADDED", target_type="NetworkDevice", target_name=d.name, request=request)
    return netmon.serialize_device(d)


@router.delete("/network/devices/{device_id}")
def delete_device(device_id: int, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    d = db.get(NetworkDevice, device_id)
    if not d:
        raise HTTPException(404, "Device not found.")
    if not d.node_id.startswith("LIVE-"):
        raise HTTPException(400, "Built-in topology devices cannot be removed.")
    db.delete(d)
    db.commit()
    record_activity(db, actor_username=admin.username, action="NETMON_DEVICE_REMOVED", target_type="NetworkDevice", target_name=d.name, request=request)
    return {"ok": True}


@router.get("/network/topology")
def get_topology(_=Depends(get_current_admin), db: Session = Depends(get_db)):
    return netmon.topology(db)


# --- Endpoint security ------------------------------------------------------------------


@router.get("/endpoints")
def list_endpoints(_=Depends(get_current_admin), db: Session = Depends(get_db)):
    rows = db.query(EndpointPosture).all()
    items = sorted((endpoints.serialize_endpoint(p) for p in rows), key=lambda e: -e["risk_score"])
    return {"items": items}


@router.post("/endpoints/report")
def agent_report(payload: dict[str, Any], request: Request, x_sentinel_agent_key: str = Header(default=""), db: Session = Depends(get_db)):
    """Called by scripts/endpoint-agent.sh. Authenticated with the agent enrolment key, not a console session."""
    if not endpoints.verify_agent_key(x_sentinel_agent_key):
        emit_event(db, source="endpoint", category="endpoint", event_type="AGENT_AUTH_FAILED", severity="medium",
                   message="Endpoint report rejected: invalid agent key.",
                   source_ip=request.client.host if request.client else "")
        raise HTTPException(401, "Invalid agent key.")
    if not payload.get("ip_address") and request.client:
        payload["ip_address"] = request.client.host
    try:
        p = endpoints.upsert_report(db, payload, is_simulated=False)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"ok": True, "risk_score": p.risk_score, "risk_level": p.risk_level, "isolated": p.isolated}


@router.get("/endpoints/agent-key")
def agent_key(_=Depends(require_permission("settings:write"))):
    return {"agent_key": endpoints.get_agent_key()}


@router.post("/endpoints/agent-key/rotate")
def rotate_key(request: Request, auth=Depends(require_permission("settings:write")), db: Session = Depends(get_db)):
    admin, _ = auth
    key = endpoints.rotate_agent_key()
    record_activity(db, actor_username=admin.username, action="AGENT_KEY_ROTATED", target_type="Endpoint", target_name="agent-key", request=request)
    return {"agent_key": key}


@router.delete("/endpoints/{endpoint_id}")
def delete_endpoint(endpoint_id: int, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    p = db.get(EndpointPosture, endpoint_id)
    if not p:
        raise HTTPException(404, "Endpoint not found.")
    db.delete(p)
    db.commit()
    record_activity(db, actor_username=admin.username, action="ENDPOINT_REMOVED", target_type="Endpoint", target_name=p.hostname, request=request)
    return {"ok": True}


# --- Vulnerability assessment ----------------------------------------------------------


@router.get("/vulnerabilities")
def list_vulns(_=Depends(get_current_admin), db: Session = Depends(get_db)):
    return {"items": vulnerability.list_vulns(db), "scans": vulnerability.list_scans(db)}


@router.post("/vulnerabilities/scan/config")
def scan_config(request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    res = vulnerability.run_configuration_scan(db, admin.username)
    record_activity(db, actor_username=admin.username, action="VULN_CONFIG_SCAN", target_type="Scan", target_name="configuration", details=res, request=request)
    return res


class PortScanBody(BaseModel):
    target: str = Field(min_length=1, max_length=120)


@router.post("/vulnerabilities/scan/ports")
def scan_ports(body: PortScanBody, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    try:
        res = vulnerability.run_port_scan(db, body.target, admin.username)
    except vulnerability.ScanScopeError as exc:
        raise HTTPException(400, str(exc)) from exc
    record_activity(db, actor_username=admin.username, action="VULN_PORT_SCAN", target_type="Scan", target_name=res["target"], details=res, request=request)
    return res


class VulnStatusBody(BaseModel):
    status: str = Field(pattern=r"^(open|accepted|remediated)$")


@router.post("/vulnerabilities/{vuln_id}/status")
def vuln_status(vuln_id: int, body: VulnStatusBody, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    v = db.get(Vulnerability, vuln_id)
    if not v:
        raise HTTPException(404, "Finding not found.")
    v.status = body.status
    db.commit()
    record_activity(db, actor_username=admin.username, action=f"VULN_{body.status.upper()}", target_type="Vulnerability", target_name=v.title[:160], request=request)
    return vulnerability.serialize_vuln(v)


# --- Compliance ------------------------------------------------------------------------------


@router.get("/compliance")
def get_compliance(_=Depends(get_current_admin), db: Session = Depends(get_db)):
    latest = compliance.latest(db) or compliance.snapshot(db)
    return {"latest": latest, "history": compliance.history(db)}


@router.post("/compliance/evaluate")
def evaluate_compliance(request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    snap = compliance.snapshot(db)
    record_activity(db, actor_username=admin.username, action="COMPLIANCE_EVALUATED", target_type="Compliance", target_name=f"{snap['score']}%", request=request)
    return {"latest": snap, "history": compliance.history(db)}


# --- Active Directory health ---------------------------------------------------------------


@router.get("/ad-health")
def ad_health(_=Depends(get_current_admin), db: Session = Depends(get_db)):
    return adhealth.check_ad_health(db)


# --- Backup & recovery ------------------------------------------------------------------------


@router.get("/backups")
def get_backups(_=Depends(get_current_admin)):
    return {"items": backup.list_backups(), "disk": backup.disk_usage()}


class BackupBody(BaseModel):
    note: str = Field(default="", max_length=300)


@router.post("/backups", status_code=201)
def make_backup(body: BackupBody, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    meta = backup.create_backup(admin.username, note=body.note)
    record_activity(db, actor_username=admin.username, action="BACKUP_CREATED", target_type="Backup", target_name=meta["filename"], request=request)
    emit_event(db, source="backup", category="system", event_type="BACKUP_CREATED", message=f"Backup {meta['filename']} created ({meta['size_bytes']} bytes).", username=admin.username)
    return meta


@router.post("/backups/{filename}/verify")
def verify(filename: str, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    try:
        res = backup.verify_backup(filename)
    except backup.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    record_activity(db, actor_username=admin.username, action="BACKUP_VERIFIED", target_type="Backup", target_name=filename,
                    status="success" if res["ok"] else "failure", details=res, request=request)
    return res


@router.post("/backups/{filename}/restore")
def restore(filename: str, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    db.close()
    try:
        res = backup.restore_backup(filename, admin.username)
    except backup.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    from app.db.database import SessionLocal

    s = SessionLocal()
    try:
        record_activity(s, actor_username=admin.username, action="BACKUP_RESTORED", target_type="Backup", target_name=filename, details=res, request=request)
        emit_event(s, source="backup", category="system", event_type="BACKUP_RESTORED", severity="medium",
                   message=f"Database restored from {filename}; safety copy {res['safety_backup']}.", username=admin.username)
    finally:
        s.close()
    return res


@router.get("/backups/{filename}/download")
def download(filename: str, _=Depends(require_permission("backup:manage"))):
    try:
        p = backup.safe_backup_path(filename)
    except backup.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    return FileResponse(p, filename=filename, media_type="application/x-sqlite3")


@router.delete("/backups/{filename}")
def remove_backup(filename: str, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    try:
        backup.delete_backup(filename)
    except backup.BackupError as exc:
        raise HTTPException(400, str(exc)) from exc
    record_activity(db, actor_username=admin.username, action="BACKUP_DELETED", target_type="Backup", target_name=filename, request=request)
    return {"ok": True}


# --- Reports ------------------------------------------------------------------------------------


@router.get("/reports")
def report_catalogue(_=Depends(get_current_admin)):
    items = [{"id": "executive", "title": "Executive Security Report", "formats": ["pdf"]}]
    items += [{"id": k, "title": t, "formats": ["pdf", "csv"]} for k, (t, _) in reports.REPORTS.items()]
    return {"items": items}


@router.get("/reports/{kind}.{fmt}")
def get_report(kind: str, fmt: str, request: Request, days: int = 30, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    days = max(1, min(days, 365))
    if fmt not in ("pdf", "csv") or (kind not in reports.REPORTS and kind != "executive") or (kind == "executive" and fmt == "csv"):
        raise HTTPException(404, "Unknown report.")
    record_activity(db, actor_username=admin.username, action="REPORT_GENERATED", target_type="Report", target_name=f"{kind}.{fmt}", request=request)
    name = f"nexus-sentinel-{kind}-{days}d.{fmt}"
    if fmt == "csv":
        return Response(reports.build_csv(db, kind, days), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})
    return Response(reports.build_pdf(db, kind, days), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


# --- Operators & RBAC ---------------------------------------------------------------------------


def _op(a: AdminUser, db: Session) -> dict[str, Any]:
    active = db.query(AdminSession).filter(AdminSession.admin_id == a.id, AdminSession.revoked.is_(False)).count()
    return {"id": a.id, "username": a.username, "full_name": a.full_name, "email": a.email, "role": a.role,
            "is_active": a.is_active, "last_login": iso(a.last_login), "created_at": iso(a.created_at), "sessions": active}


@router.get("/rbac/roles")
def roles(_=Depends(get_current_admin)):
    return {"items": [{"role": r, "description": ROLE_DESCRIPTIONS[r], "permissions": sorted(p)} for r, p in ROLE_PERMISSIONS.items()]}


@router.get("/operators")
def list_operators(_=Depends(require_permission("rbac:manage")), db: Session = Depends(get_db)):
    return {"items": [_op(a, db) for a in db.query(AdminUser).order_by(AdminUser.id).all()]}


class OperatorCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    full_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=3, max_length=160, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")  # lab domains like .test allowed
    role: str
    password: str = Field(min_length=10, max_length=128)


@router.post("/operators", status_code=201)
def create_operator(body: OperatorCreate, request: Request, auth=Depends(require_permission("rbac:manage")), db: Session = Depends(get_db)):
    admin, _ = auth
    if body.role not in ROLE_PERMISSIONS:
        raise HTTPException(400, "Unknown role.")
    if db.query(AdminUser).filter(AdminUser.username.ilike(body.username)).first():
        raise HTTPException(409, "An operator with that username already exists.")
    errs = validate_admin_password_strength(body.password)
    if errs:
        raise HTTPException(400, " ".join(errs))
    a = AdminUser(username=body.username, full_name=body.full_name, email=body.email.lower(), role=body.role,
                  password_hash=hash_password(body.password), is_active=True)
    db.add(a)
    db.commit()
    record_activity(db, actor_username=admin.username, action="OPERATOR_CREATED", target_type="AdminUser", target_name=a.username,
                    details={"role": a.role}, request=request)
    return _op(a, db)


class OperatorUpdate(BaseModel):
    role: Optional[str] = None
    is_active: Optional[bool] = None
    password: Optional[str] = Field(default=None, min_length=10, max_length=128)


@router.patch("/operators/{op_id}")
def update_operator(op_id: int, body: OperatorUpdate, request: Request, auth=Depends(require_permission("rbac:manage")), db: Session = Depends(get_db)):
    admin, _ = auth
    a = db.get(AdminUser, op_id)
    if not a:
        raise HTTPException(404, "Operator not found.")
    demoting = (body.role is not None and body.role != ROLE_ADMIN) or body.is_active is False
    if a.id == admin.id and demoting:
        raise HTTPException(400, "You cannot demote or disable your own account.")
    if a.role == ROLE_ADMIN and demoting:
        others = db.query(AdminUser).filter(AdminUser.role == ROLE_ADMIN, AdminUser.is_active.is_(True), AdminUser.id != a.id).count()
        if others == 0:
            raise HTTPException(400, "At least one active Enterprise Administrator must remain.")
    changes: dict[str, Any] = {}
    if body.role is not None:
        if body.role not in ROLE_PERMISSIONS:
            raise HTTPException(400, "Unknown role.")
        changes["role"] = f"{a.role} -> {body.role}"
        a.role = body.role
    if body.is_active is not None:
        a.is_active = body.is_active
        changes["is_active"] = body.is_active
    if body.password:
        errs = validate_admin_password_strength(body.password)
        if errs:
            raise HTTPException(400, " ".join(errs))
        a.password_hash = hash_password(body.password)
        changes["password"] = "reset"
    if changes and a.id != admin.id:
        for s in db.query(AdminSession).filter(AdminSession.admin_id == a.id, AdminSession.revoked.is_(False)).all():
            s.revoked = True  # force re-login so new privileges apply
    db.commit()
    record_activity(db, actor_username=admin.username, action="OPERATOR_UPDATED", target_type="AdminUser", target_name=a.username,
                    details=changes, request=request)
    return _op(a, db)
