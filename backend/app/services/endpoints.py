"""Endpoint security monitoring.

Real data path: ``scripts/endpoint-agent.sh`` collects posture on a Linux endpoint (ufw/firewalld,
ClamAV, LUKS, unattended-upgrades, pending updates, sshd root login, listening ports) and POSTs it
to ``/api/sentinel/endpoints/report`` with the agent enrolment key. Simulated endpoints come only
from the Attack Simulation Lab and are flagged ``is_simulated``.
"""

from __future__ import annotations

import hmac
import json
import secrets
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import DATA_DIR
from app.models.sentinel import EndpointPosture
from app.services.sentinel_core import emit_event, iso, utcnow

AGENT_KEY_FILE = ".agent.key"


def get_agent_key() -> str:
    path = DATA_DIR / AGENT_KEY_FILE
    if path.exists() and path.read_text().strip():
        return path.read_text().strip()
    key = secrets.token_urlsafe(32)
    path.write_text(key)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


def rotate_agent_key() -> str:
    (DATA_DIR / AGENT_KEY_FILE).unlink(missing_ok=True)
    return get_agent_key()


def verify_agent_key(candidate: str) -> bool:
    return bool(candidate) and hmac.compare_digest(candidate, get_agent_key())


def score_posture(p: EndpointPosture) -> tuple[int, str, list[str]]:
    score, issues = 0, []
    checks = [
        (p.firewall_enabled is False, 25, "Host firewall disabled"),
        (p.antivirus_enabled is False, 15, "No active anti-malware engine"),
        (p.disk_encrypted is False, 15, "Disk not encrypted"),
        (p.auto_updates_enabled is False, 10, "Automatic security updates off"),
        ((p.security_updates or 0) > 0, min(20, (p.security_updates or 0) * 4), f"{p.security_updates or 0} pending security updates"),
        (p.ssh_root_login is True, 15, "SSH root login permitted"),
        (p.threats_detected > 0, 40, f"{p.threats_detected} active threat(s) detected"),
    ]
    for cond, weight, msg in checks:
        if cond:
            score += weight
            issues.append(msg)
    score = min(100, score)
    level = "critical" if score >= 70 else "high" if score >= 45 else "medium" if score >= 20 else "low"
    return score, level, issues


def serialize_endpoint(p: EndpointPosture) -> dict[str, Any]:
    score, level, issues = score_posture(p)
    try:
        ports = json.loads(p.listening_ports_json or "[]")
    except ValueError:
        ports = []
    return {
        "id": p.id, "hostname": p.hostname, "ip_address": p.ip_address, "os_name": p.os_name, "os_version": p.os_version,
        "kernel": p.kernel, "department": p.department, "firewall_enabled": p.firewall_enabled,
        "antivirus_enabled": p.antivirus_enabled, "disk_encrypted": p.disk_encrypted,
        "auto_updates_enabled": p.auto_updates_enabled, "pending_updates": p.pending_updates,
        "security_updates": p.security_updates, "ssh_root_login": p.ssh_root_login, "listening_ports": ports,
        "threats_detected": p.threats_detected, "risk_score": score, "risk_level": level, "issues": issues,
        "isolated": p.isolated, "source": p.source, "is_simulated": p.is_simulated, "last_report_at": iso(p.last_report_at),
    }


FIELDS = ["ip_address", "os_name", "os_version", "kernel", "department", "firewall_enabled", "antivirus_enabled",
          "disk_encrypted", "auto_updates_enabled", "pending_updates", "security_updates", "ssh_root_login", "threats_detected"]


def upsert_report(db: Session, data: dict[str, Any], *, is_simulated: bool = False) -> EndpointPosture:
    hostname = str(data.get("hostname", "")).strip()[:120]
    if not hostname:
        raise ValueError("hostname is required")
    p = db.query(EndpointPosture).filter(EndpointPosture.hostname == hostname).first()
    if p and p.is_simulated != is_simulated:
        raise ValueError("A simulated endpoint with this hostname exists; real agents cannot overwrite it (and vice versa).")
    if not p:
        p = EndpointPosture(hostname=hostname, is_simulated=is_simulated, source="simulated" if is_simulated else "agent")
        db.add(p)
    prev_score = score_posture(p)[0] if p.id else 0
    prev_threats = p.threats_detected or 0
    for f in FIELDS:
        if f in data and data[f] is not None:
            setattr(p, f, data[f])
    if "listening_ports" in data and isinstance(data["listening_ports"], list):
        p.listening_ports_json = json.dumps([int(x) for x in data["listening_ports"] if str(x).isdigit()][:200])
    p.threats_detected = int(p.threats_detected or 0)
    p.last_report_at = utcnow()
    score, level, issues = score_posture(p)
    p.risk_score, p.risk_level = score, level
    db.commit()
    db.refresh(p)
    emit_event(db, source="endpoint", category="endpoint", event_type="POSTURE_REPORT", severity="info",
               message=f"{hostname} reported posture (risk {score}/100, {level}).", target=hostname,
               source_ip=p.ip_address, is_simulated=is_simulated)
    if p.threats_detected > prev_threats:
        from app.services.incidents import create_incident
        from app.services.security_monitoring import record_security_alert

        alert = record_security_alert(db, alert_type="ENDPOINT_THREAT", severity="critical",
                                      title=f"Threat detected on endpoint {hostname}",
                                      description=f"{p.threats_detected} active threat(s) reported by the endpoint agent. Issues: {'; '.join(issues)}.",
                                      resource=f"endpoint:{hostname}", is_simulated=is_simulated)
        emit_event(db, source="endpoint", category="endpoint", event_type="ENDPOINT_THREAT", severity="critical",
                   message=alert.title, target=hostname, source_ip=p.ip_address, is_simulated=is_simulated)
        create_incident(db, title=alert.title, description=alert.description, category="malware", severity="critical",
                        created_by="sentinel-detection", source_alert_id=alert.id, affected_asset=hostname,
                        affected_ip=p.ip_address, is_simulated=is_simulated)
    elif score >= 45 and prev_score < 45:
        emit_event(db, source="endpoint", category="endpoint", event_type="ENDPOINT_HIGH_RISK", severity="high",
                   message=f"{hostname} risk rose to {score}/100: {'; '.join(issues)}", target=hostname,
                   source_ip=p.ip_address, is_simulated=is_simulated)
    return p
