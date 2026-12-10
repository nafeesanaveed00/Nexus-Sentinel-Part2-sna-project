"""NEXUS SENTINEL: incident management and controlled response."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.rbac import has_permission
from app.core.security import get_current_admin
from app.db.database import get_db
from app.models.sentinel import Incident, ResponseAction
from app.services.audit import record_activity
from app.services.incidents import INCIDENT_STATUSES, add_note, create_incident, serialize_incident, update_incident
from app.services.response import (
    ACTION_TYPES, ResponseError, approve_and_execute, propose_action, reject_action, rollback_action, serialize_action,
)

router = APIRouter(prefix="/api/sentinel", tags=["Sentinel Incidents & Response"])


@router.get("/incidents")
def list_incidents(status: str = "", severity: str = "", data: str = "all", _=Depends(get_current_admin), db: Session = Depends(get_db)):
    q = db.query(Incident)
    if status == "active":
        q = q.filter(Incident.status.in_(["open", "investigating", "contained"]))
    elif status and status != "all":
        q = q.filter(Incident.status == status)
    if severity and severity != "all":
        q = q.filter(Incident.severity == severity)
    if data == "real":
        q = q.filter(Incident.is_simulated.is_(False))
    elif data == "simulated":
        q = q.filter(Incident.is_simulated.is_(True))
    return {"items": [serialize_incident(i) for i in q.order_by(Incident.created_at.desc()).limit(300).all()],
            "statuses": INCIDENT_STATUSES}


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=4000)
    category: str = "general"
    severity: str = Field(default="medium", pattern=r"^(low|medium|high|critical)$")
    affected_username: str = ""
    affected_ip: str = ""
    affected_asset: str = ""


@router.post("/incidents", status_code=201)
def new_incident(body: IncidentCreate, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    inc = create_incident(db, **body.model_dump(), created_by=admin.username, assignee=admin.username)
    record_activity(db, actor_username=admin.username, action="INCIDENT_CREATED", target_type="Incident", target_name=inc.reference, request=request)
    return serialize_incident(inc, db, detail=True)


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: int, _=Depends(get_current_admin), db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found.")
    return serialize_incident(inc, db, detail=True)


class IncidentUpdate(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    assignee: Optional[str] = None


@router.patch("/incidents/{incident_id}")
def patch_incident(incident_id: int, body: IncidentUpdate, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found.")
    try:
        update_incident(db, inc, admin.username, body.model_dump(exclude_none=True))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    record_activity(db, actor_username=admin.username, action="INCIDENT_UPDATED", target_type="Incident", target_name=inc.reference,
                    details=body.model_dump(exclude_none=True), request=request)
    return serialize_incident(inc, db, detail=True)


class NoteBody(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


@router.post("/incidents/{incident_id}/notes", status_code=201)
def post_note(incident_id: int, body: NoteBody, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found.")
    add_note(db, inc.id, admin.username, body.body)
    return serialize_incident(inc, db, detail=True)


# --- Response actions -----------------------------------------------------------------


@router.get("/response/action-types")
def action_types(_=Depends(get_current_admin)):
    return {"items": [{"id": k, **v} for k, v in ACTION_TYPES.items()]}


@router.get("/response/actions")
def list_actions(status: str = "", _=Depends(get_current_admin), db: Session = Depends(get_db)):
    q = db.query(ResponseAction)
    if status and status != "all":
        q = q.filter(ResponseAction.status == status)
    return {"items": [serialize_action(a) for a in q.order_by(ResponseAction.id.desc()).limit(300).all()]}


class ProposeBody(BaseModel):
    action_type: str
    target: str = Field(min_length=1, max_length=160)
    incident_id: Optional[int] = None
    rationale: str = Field(default="", max_length=1000)
    parameters: dict[str, Any] = Field(default_factory=dict)


@router.post("/response/actions", status_code=201)
def propose(body: ProposeBody, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    try:
        a = propose_action(db, action_type=body.action_type, target=body.target, requested_by=admin.username,
                           parameters=body.parameters, rationale=body.rationale, incident_id=body.incident_id)
    except ResponseError as exc:
        raise HTTPException(400, str(exc)) from exc
    record_activity(db, actor_username=admin.username, action="RESPONSE_PROPOSED", target_type="ResponseAction",
                    target_name=f"{a.action_type}:{a.target}", request=request)
    return serialize_action(a)


def _need_approver(admin) -> None:
    if not has_permission(admin.role, "response:approve"):
        raise HTTPException(403, f"Your role '{admin.role}' cannot approve or reject response actions.")


@router.post("/response/actions/{action_id}/approve")
def approve(action_id: int, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    _need_approver(admin)
    try:
        a = approve_and_execute(db, action_id, admin.username)
    except ResponseError as exc:
        raise HTTPException(400, str(exc)) from exc
    record_activity(db, actor_username=admin.username, action="RESPONSE_APPROVED", target_type="ResponseAction",
                    target_name=f"{a.action_type}:{a.target}", status="success" if a.status == "executed" else "failure",
                    details=a.result, request=request)
    return serialize_action(a)


class RejectBody(BaseModel):
    reason: str = Field(default="", max_length=500)


@router.post("/response/actions/{action_id}/reject")
def reject(action_id: int, body: RejectBody, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    _need_approver(admin)
    try:
        a = reject_action(db, action_id, admin.username, body.reason)
    except ResponseError as exc:
        raise HTTPException(400, str(exc)) from exc
    record_activity(db, actor_username=admin.username, action="RESPONSE_REJECTED", target_type="ResponseAction",
                    target_name=f"{a.action_type}:{a.target}", request=request)
    return serialize_action(a)


@router.post("/response/actions/{action_id}/rollback")
def rollback(action_id: int, request: Request, auth=Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    _need_approver(admin)
    try:
        a = rollback_action(db, action_id, admin.username)
    except ResponseError as exc:
        raise HTTPException(400, str(exc)) from exc
    record_activity(db, actor_username=admin.username, action="RESPONSE_ROLLED_BACK", target_type="ResponseAction",
                    target_name=f"{a.action_type}:{a.target}", request=request)
    return serialize_action(a)
