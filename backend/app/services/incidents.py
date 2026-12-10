"""Security incident management."""

from __future__ import annotations

from typing import Any, Optional

from sqlalchemy.orm import Session

from app.models.security_event import SecurityAlert
from app.models.sentinel import Incident, IncidentNote, ResponseAction
from app.services.sentinel_core import emit_event, iso, utcnow

INCIDENT_STATUSES = ["open", "investigating", "contained", "resolved", "closed"]
SEVERITIES = ["low", "medium", "high", "critical"]

PLAYBOOKS: dict[str, list[dict[str, str]]] = {
    "brute_force": [
        {"action_type": "block_ip", "label": "Block attacking source IP (time-boxed)"},
        {"action_type": "revoke_sessions", "label": "Revoke active console sessions of targeted account"},
        {"action_type": "generate_acl", "label": "Generate Cisco ACL to drop the source at HQ-Core-R1"},
    ],
    "suspicious_login": [
        {"action_type": "revoke_sessions", "label": "Revoke the suspicious session(s)"},
        {"action_type": "lock_console_account", "label": "Temporarily disable the console account"},
        {"action_type": "block_ip", "label": "Block the unfamiliar source IP"},
    ],
    "malware": [
        {"action_type": "isolate_endpoint", "label": "Mark endpoint isolated & revoke its device trust"},
        {"action_type": "generate_acl", "label": "Generate quarantine ACL for the host"},
    ],
    "lateral_movement": [
        {"action_type": "generate_acl", "label": "Generate inter-VLAN deny ACL"},
        {"action_type": "disable_ad_user", "label": "Disable the AD account involved"},
    ],
    "policy_violation": [{"action_type": "disable_ad_user", "label": "Disable the AD account involved"}],
    "vulnerability": [],
    "general": [],
}


def _next_reference(db: Session) -> str:
    year = utcnow().year
    count = db.query(Incident).count() + 1
    ref = f"INC-{year}-{count:04d}"
    while db.query(Incident).filter(Incident.reference == ref).first():
        count += 1
        ref = f"INC-{year}-{count:04d}"
    return ref


def add_note(db: Session, incident_id: int, author: str, body: str, kind: str = "note", commit: bool = True) -> IncidentNote:
    note = IncidentNote(incident_id=incident_id, author=author, body=body, kind=kind)
    db.add(note)
    if commit:
        db.commit()
    return note


def create_incident(
    db: Session,
    *,
    title: str,
    description: str = "",
    category: str = "general",
    severity: str = "medium",
    created_by: str = "system",
    source_alert_id: Optional[int] = None,
    affected_username: str = "",
    affected_ip: str = "",
    affected_asset: str = "",
    is_simulated: bool = False,
    assignee: str = "",
) -> Incident:
    inc = Incident(
        reference=_next_reference(db),
        title=title[:200],
        description=description,
        category=category if category in PLAYBOOKS else "general",
        severity=severity if severity in SEVERITIES else "medium",
        status="open",
        created_by=created_by,
        source_alert_id=source_alert_id,
        affected_username=affected_username,
        affected_ip=affected_ip,
        affected_asset=affected_asset,
        is_simulated=is_simulated,
        assignee=assignee,
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    add_note(db, inc.id, created_by, f"Incident {inc.reference} opened ({inc.severity}).", kind="system")
    emit_event(
        db,
        source="incident",
        category="policy",
        event_type="INCIDENT_OPENED",
        severity=inc.severity,
        message=f"{inc.reference}: {inc.title}",
        username=affected_username,
        source_ip=affected_ip,
        details={"incident_id": inc.id},
        is_simulated=is_simulated,
    )
    return inc


def open_incident_from_alert(db: Session, alert: SecurityAlert, *, category: str, affected_ip: str = "") -> Incident:
    existing = db.query(Incident).filter(Incident.source_alert_id == alert.id).first()
    if existing:
        return existing
    return create_incident(
        db,
        title=alert.title,
        description=alert.description,
        category=category,
        severity=alert.severity,
        created_by="sentinel-detection",
        source_alert_id=alert.id,
        affected_username=alert.username,
        affected_ip=affected_ip,
        is_simulated=alert.is_simulated,
    )


def serialize_incident(inc: Incident, db: Optional[Session] = None, detail: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": inc.id,
        "reference": inc.reference,
        "title": inc.title,
        "description": inc.description,
        "category": inc.category,
        "severity": inc.severity,
        "status": inc.status,
        "assignee": inc.assignee,
        "source_alert_id": inc.source_alert_id,
        "affected_username": inc.affected_username,
        "affected_ip": inc.affected_ip,
        "affected_asset": inc.affected_asset,
        "is_simulated": inc.is_simulated,
        "created_by": inc.created_by,
        "created_at": iso(inc.created_at),
        "updated_at": iso(inc.updated_at),
        "resolved_at": iso(inc.resolved_at),
        "playbook": PLAYBOOKS.get(inc.category, []),
    }
    if detail and db is not None:
        from app.services.response import serialize_action

        notes = db.query(IncidentNote).filter(IncidentNote.incident_id == inc.id).order_by(IncidentNote.created_at.asc()).all()
        actions = db.query(ResponseAction).filter(ResponseAction.incident_id == inc.id).order_by(ResponseAction.created_at.asc()).all()
        data["timeline"] = [
            {"id": n.id, "author": n.author, "kind": n.kind, "body": n.body, "created_at": iso(n.created_at)} for n in notes
        ]
        data["actions"] = [serialize_action(a) for a in actions]
    return data


def update_incident(db: Session, inc: Incident, actor: str, updates: dict[str, Any]) -> Incident:
    changes = []
    if "status" in updates and updates["status"] and updates["status"] != inc.status:
        if updates["status"] not in INCIDENT_STATUSES:
            raise ValueError("Invalid incident status.")
        changes.append(f"status {inc.status} → {updates['status']}")
        inc.status = updates["status"]
        if inc.status in ("resolved", "closed") and not inc.resolved_at:
            inc.resolved_at = utcnow()
            if inc.source_alert_id:
                alert = db.get(SecurityAlert, inc.source_alert_id)
                if alert and alert.status != "resolved":
                    alert.status = "resolved"
                    alert.acknowledged_by = actor
                    alert.acknowledged_at = utcnow()
    if "severity" in updates and updates["severity"] and updates["severity"] != inc.severity:
        if updates["severity"] not in SEVERITIES:
            raise ValueError("Invalid severity.")
        changes.append(f"severity {inc.severity} → {updates['severity']}")
        inc.severity = updates["severity"]
    if "assignee" in updates and updates["assignee"] is not None and updates["assignee"] != inc.assignee:
        changes.append(f"assigned to {updates['assignee'] or 'nobody'}")
        inc.assignee = updates["assignee"]
    db.commit()
    if changes:
        add_note(db, inc.id, actor, "; ".join(changes).capitalize() + ".", kind="status")
    db.refresh(inc)
    return inc
