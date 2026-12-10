"""Threat detection engine: brute-force, password spraying and suspicious sign-ins.

Real events: every NEXUS SENTINEL console sign-in (success or failure) is fed through
``process_auth_attempt`` by the auth router, so detections against the console are real.
Simulated events: the Attack Simulation Lab feeds the same engine with ``is_simulated=True``;
everything derived from them (alerts, incidents, actions) inherits the simulated flag.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.models.security_event import AuthenticationEvent, SecurityAlert
from app.models.sentinel import BlockedIP, ConsoleLockout
from app.services.security_monitoring import record_security_alert
from app.services.sentinel_core import emit_event, get_settings, utcnow


def is_ip_blocked(db: Session, ip: str) -> Optional[BlockedIP]:
    now = utcnow()
    rows = db.query(BlockedIP).filter(BlockedIP.ip_address == ip, BlockedIP.active.is_(True)).all()
    for row in rows:
        if row.expires_at and row.expires_at <= now:
            row.active = False
            db.commit()
            continue
        return row
    return None


def active_lockout(db: Session, username: str) -> Optional[ConsoleLockout]:
    now = utcnow()
    return (
        db.query(ConsoleLockout)
        .filter(
            ConsoleLockout.username == username.lower(),
            ConsoleLockout.cleared.is_(False),
            ConsoleLockout.locked_until > now,
        )
        .order_by(ConsoleLockout.locked_until.desc())
        .first()
    )


def is_protected_ip(ip: str) -> bool:
    """Loopback addresses are never blocked so the operator cannot lock themselves out of the console."""
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return True


def _recent_open_alert(db: Session, alert_type: str, resource: str, minutes: int) -> Optional[SecurityAlert]:
    since = utcnow() - timedelta(minutes=minutes)
    return (
        db.query(SecurityAlert)
        .filter(
            SecurityAlert.alert_type == alert_type,
            SecurityAlert.resource == resource,
            SecurityAlert.status != "resolved",
            SecurityAlert.created_at >= since,
        )
        .first()
    )


def _raise(
    db: Session,
    *,
    alert_type: str,
    severity: str,
    title: str,
    description: str,
    username: str,
    ip: str,
    is_simulated: bool,
    category: str,
    dedupe_minutes: int,
    resource: str = "",
) -> Optional[SecurityAlert]:
    key = resource or f"ip:{ip}"
    if _recent_open_alert(db, alert_type, key, dedupe_minutes):
        return None
    alert = record_security_alert(
        db,
        alert_type=alert_type,
        severity=severity,
        title=title,
        description=description,
        username=username,
        resource=key,
        is_simulated=is_simulated,
    )
    emit_event(
        db,
        source="detection",
        category="authentication",
        event_type=alert_type,
        severity=severity,
        message=title,
        username=username,
        source_ip=ip,
        details={"alert_id": alert.id, "description": description},
        is_simulated=is_simulated,
    )
    if severity in ("high", "critical"):
        from app.services.incidents import open_incident_from_alert

        open_incident_from_alert(db, alert, category=category, affected_ip=ip)
    return alert


def process_auth_attempt(
    db: Session,
    *,
    username: str,
    source_ip: str,
    success: bool,
    failure_reason: str = "",
    user_agent: str = "",
    method: str = "console_login",
    is_simulated: bool = False,
    at: Optional[datetime] = None,
) -> list[dict[str, Any]]:
    """Record an authentication attempt and run every detection rule. Returns raised alerts."""
    s = get_settings(db)
    now = at or utcnow()
    uname = (username or "unknown").strip().lower()[:64]

    evt = AuthenticationEvent(
        username=uname,
        auth_method=method,
        outcome="success" if success else "failure",
        failure_reason=failure_reason,
        source_ip=source_ip,
        device_uid=user_agent[:64],
        is_simulated=is_simulated,
    )
    evt.created_at = now
    db.add(evt)
    db.commit()

    emit_event(
        db,
        source="simulation" if is_simulated else "console_auth",
        category="authentication",
        event_type="LOGIN_SUCCESS" if success else "LOGIN_FAILURE",
        severity="info" if success else "low",
        message=(f"Successful sign-in for '{uname}'" if success else f"Failed sign-in for '{uname}': {failure_reason or 'invalid credentials'}"),
        username=uname,
        source_ip=source_ip,
        details={"method": method, "user_agent": user_agent[:120]},
        is_simulated=is_simulated,
        created_at=now,
    )

    window_start = now - timedelta(minutes=s.lockout_window_mins)
    base = db.query(AuthenticationEvent).filter(
        AuthenticationEvent.created_at >= window_start,
        AuthenticationEvent.is_simulated.is_(is_simulated),
    )
    raised: list[SecurityAlert] = []

    if not success:
        user_failures = base.filter(AuthenticationEvent.username == uname, AuthenticationEvent.outcome == "failure").count()
        ip_failures = base.filter(AuthenticationEvent.source_ip == source_ip, AuthenticationEvent.outcome == "failure").count()
        sprayed_users = {
            r[0]
            for r in base.filter(AuthenticationEvent.source_ip == source_ip, AuthenticationEvent.outcome == "failure")
            .with_entities(AuthenticationEvent.username)
            .all()
        }

        if user_failures >= s.lockout_threshold:
            if not is_simulated and not active_lockout(db, uname):
                lock = ConsoleLockout(
                    username=uname,
                    locked_until=now + timedelta(minutes=s.lockout_duration_mins),
                    reason=f"{user_failures} failed sign-ins within {s.lockout_window_mins} minutes.",
                )
                db.add(lock)
                db.commit()
                emit_event(
                    db,
                    source="detection",
                    category="authentication",
                    event_type="ACCOUNT_LOCKED",
                    severity="medium",
                    message=f"Console account '{uname}' temporarily locked for {s.lockout_duration_mins} minutes.",
                    username=uname,
                    source_ip=source_ip,
                )
            a = _raise(
                db,
                alert_type="BRUTE_FORCE_ACCOUNT",
                severity="high",
                title=f"Brute-force attack against account '{uname}'",
                description=f"{user_failures} failed sign-ins for '{uname}' within {s.lockout_window_mins} min (latest source {source_ip}).",
                username=uname,
                ip=source_ip,
                is_simulated=is_simulated,
                category="brute_force",
                dedupe_minutes=s.lockout_window_mins,
                resource=f"user:{uname}",
            )
            if a:
                raised.append(a)

        if ip_failures >= s.bruteforce_ip_threshold:
            a = _raise(
                db,
                alert_type="BRUTE_FORCE_SOURCE",
                severity="critical",
                title=f"Brute-force source detected: {source_ip}",
                description=f"{ip_failures} failed sign-ins from {source_ip} within {s.lockout_window_mins} min.",
                username=uname,
                ip=source_ip,
                is_simulated=is_simulated,
                category="brute_force",
                dedupe_minutes=s.lockout_window_mins,
            )
            if a:
                raised.append(a)
                _auto_contain_source(db, a, source_ip, is_simulated)

        if len(sprayed_users) >= s.spray_user_threshold:
            a = _raise(
                db,
                alert_type="PASSWORD_SPRAY",
                severity="high",
                title=f"Password spraying from {source_ip}",
                description=f"{len(sprayed_users)} different accounts failed from {source_ip}: {', '.join(sorted(sprayed_users)[:8])}.",
                username=uname,
                ip=source_ip,
                is_simulated=is_simulated,
                category="brute_force",
                dedupe_minutes=s.lockout_window_mins,
                resource=f"spray:{source_ip}",
            )
            if a:
                raised.append(a)
    else:
        reasons: list[str] = []
        prior_success = (
            db.query(AuthenticationEvent)
            .filter(
                AuthenticationEvent.username == uname,
                AuthenticationEvent.outcome == "success",
                AuthenticationEvent.is_simulated.is_(is_simulated),
                AuthenticationEvent.id != evt.id,
            )
        )
        if prior_success.count() > 0 and prior_success.filter(AuthenticationEvent.source_ip == source_ip).count() == 0:
            reasons.append(f"first sign-in from new source address {source_ip}")
        hour = now.hour
        if not (s.business_hours_start <= hour < s.business_hours_end):
            reasons.append(f"outside business hours ({hour:02d}:00 UTC)")
        recent_failures = base.filter(AuthenticationEvent.username == uname, AuthenticationEvent.outcome == "failure").count()
        if recent_failures >= 3:
            reasons.append(f"succeeded after {recent_failures} recent failures (possible credential compromise)")

        if reasons:
            severity = "high" if len(reasons) >= 2 or recent_failures >= 3 else "medium"
            a = _raise(
                db,
                alert_type="SUSPICIOUS_LOGIN",
                severity=severity,
                title=f"Suspicious sign-in for '{uname}'",
                description="Risk indicators: " + "; ".join(reasons) + ".",
                username=uname,
                ip=source_ip,
                is_simulated=is_simulated,
                category="suspicious_login",
                dedupe_minutes=30,
                resource=f"login:{uname}:{source_ip}",
            )
            if a:
                raised.append(a)

    from app.services.security_monitoring import serialize_alert

    return [serialize_alert(a) for a in raised]


def _auto_contain_source(db: Session, alert: SecurityAlert, ip: str, is_simulated: bool) -> None:
    """Controlled automated response: propose (or, if enabled, execute) a time-boxed IP block."""
    from app.models.sentinel import Incident
    from app.services.response import propose_action, approve_and_execute

    if is_protected_ip(ip):
        emit_event(
            db,
            source="response",
            category="policy",
            event_type="AUTO_RESPONSE_SKIPPED",
            severity="info",
            message=f"Automatic block of {ip} skipped: loopback addresses are protected from containment.",
            source_ip=ip,
            is_simulated=is_simulated,
        )
        return
    s = get_settings(db)
    incident = db.query(Incident).filter(Incident.source_alert_id == alert.id).first()
    action = propose_action(
        db,
        action_type="block_ip",
        target=ip,
        parameters={"minutes": s.auto_block_minutes},
        rationale=f"Automated playbook: brute-force source ({alert.title}).",
        requested_by="sentinel-playbook",
        incident_id=incident.id if incident else None,
        automated=True,
        is_simulated=is_simulated,
    )
    if s.auto_response_enabled:
        approve_and_execute(db, action.id, approver="sentinel-playbook (auto-response policy)", automated=True)
