"""Shared helpers for NEXUS SENTINEL: settings, event stream, serialisation."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.models.sentinel import SecurityEvent, SentinelSettings

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.isoformat() if dt else None


def get_settings(db: Session) -> SentinelSettings:
    row = db.get(SentinelSettings, 1)
    if not row:
        row = SentinelSettings(id=1)
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


def serialize_settings(s: SentinelSettings) -> dict[str, Any]:
    return {
        "lockout_threshold": s.lockout_threshold,
        "lockout_window_mins": s.lockout_window_mins,
        "lockout_duration_mins": s.lockout_duration_mins,
        "bruteforce_ip_threshold": s.bruteforce_ip_threshold,
        "spray_user_threshold": s.spray_user_threshold,
        "business_hours_start": s.business_hours_start,
        "business_hours_end": s.business_hours_end,
        "auto_response_enabled": s.auto_response_enabled,
        "auto_block_minutes": s.auto_block_minutes,
        "require_two_person_approval": s.require_two_person_approval,
        "updated_at": iso(s.updated_at),
    }


def emit_event(
    db: Session,
    *,
    source: str,
    category: str,
    event_type: str,
    message: str,
    severity: str = "info",
    username: str = "",
    source_ip: str = "",
    target: str = "",
    details: Optional[dict[str, Any]] = None,
    is_simulated: bool = False,
    commit: bool = True,
    created_at: Optional[datetime] = None,
) -> SecurityEvent:
    ev = SecurityEvent(
        source=source,
        category=category,
        event_type=event_type,
        severity=severity,
        message=message,
        username=username,
        source_ip=source_ip,
        target=target,
        details_json=json.dumps(details or {}, default=str),
        is_simulated=is_simulated,
    )
    if created_at:
        ev.created_at = created_at
    db.add(ev)
    if commit:
        db.commit()
        db.refresh(ev)
    return ev


def serialize_event(e: SecurityEvent) -> dict[str, Any]:
    try:
        details = json.loads(e.details_json or "{}")
    except ValueError:
        details = {}
    return {
        "id": e.id,
        "created_at": iso(e.created_at),
        "source": e.source,
        "category": e.category,
        "event_type": e.event_type,
        "severity": e.severity,
        "message": e.message,
        "username": e.username,
        "source_ip": e.source_ip,
        "target": e.target,
        "details": details,
        "is_simulated": e.is_simulated,
    }
