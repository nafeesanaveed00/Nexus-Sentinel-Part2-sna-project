"""Attack Simulation Lab.

Generates clearly-labelled SIMULATED events and pushes them through the *same* detection,
incident and response pipeline as real events, so the detection logic can be demonstrated
without attacking anything. Attacker addresses use RFC 5737 documentation ranges
(203.0.113.0/24, 198.51.100.0/24), which can never be real Internet sources.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.models.security_event import AccessRequestLog, AuthenticationEvent, SecurityAlert
from app.models.sentinel import (
    BlockedIP, DeviceHealthSample, EndpointPosture, Incident, IncidentNote, ResponseAction, SecurityEvent, Vulnerability,
)
from app.services.detection import process_auth_attempt
from app.services.sentinel_core import emit_event, utcnow

SCENARIOS: dict[str, dict[str, str]] = {
    "brute_force": {"title": "Brute-force attack", "description": "10 rapid failed sign-ins against one account from 203.0.113.45.", "mitre": "T1110.001"},
    "password_spray": {"title": "Password spraying", "description": "One source tries a common password against 6 accounts.", "mitre": "T1110.003"},
    "suspicious_login": {"title": "Suspicious sign-in", "description": "Off-hours success from a never-seen address after failures.", "mitre": "T1078"},
    "malware_endpoint": {"title": "Endpoint malware", "description": "A Finance workstation agent reports active threats and a disabled firewall.", "mitre": "T1204"},
    "lateral_movement": {"title": "Lateral movement", "description": "HR host repeatedly probes Finance VLAN; blocked by FINANCE_PROTECT_OUT.", "mitre": "T1021"},
    "device_outage": {"title": "Network device outage", "description": "Packet Tracer workstation FIN-PC02 stops responding.", "mitre": "T1499"},
}


def run_scenario(db: Session, scenario: str, actor: str) -> dict[str, Any]:
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario '{scenario}'.")
    now = utcnow()
    alerts: list[dict[str, Any]] = []
    emit_event(db, source="simulation", category="system", event_type="SIMULATION_STARTED", severity="info",
               message=f"[SIMULATION] {SCENARIOS[scenario]['title']} started by {actor}.", username=actor, is_simulated=True)

    if scenario == "brute_force":
        for i in range(10):
            alerts += process_auth_attempt(db, username="svc-backup", source_ip="203.0.113.45", success=False,
                                           failure_reason="invalid password", user_agent="hydra/9.5 (simulated)",
                                           is_simulated=True, at=now + timedelta(seconds=i * 3))
    elif scenario == "password_spray":
        for i, u in enumerate(["a.khan", "s.ali", "hr.manager", "fin.clerk", "it.support", "z.ahmed"]):
            alerts += process_auth_attempt(db, username=u, source_ip="198.51.100.23", success=False,
                                           failure_reason="invalid password (Winter2026!)", is_simulated=True,
                                           at=now + timedelta(seconds=i * 20))
    elif scenario == "suspicious_login":
        t0 = now.replace(hour=2, minute=4, second=0, microsecond=0)
        process_auth_attempt(db, username="j.malik", source_ip="192.168.10.21", success=True, is_simulated=True, at=t0 - timedelta(days=2))
        for i in range(3):
            process_auth_attempt(db, username="j.malik", source_ip="198.51.100.77", success=False, is_simulated=True,
                                 failure_reason="invalid password", at=t0 + timedelta(minutes=i))
        alerts += process_auth_attempt(db, username="j.malik", source_ip="198.51.100.77", success=True,
                                       is_simulated=True, at=t0 + timedelta(minutes=4))
    elif scenario == "malware_endpoint":
        from app.services.endpoints import upsert_report

        upsert_report(db, {"hostname": "SIM-FIN-PC07", "ip_address": "192.168.30.47", "os_name": "Ubuntu", "os_version": "24.04 LTS",
                           "department": "Finance", "firewall_enabled": False, "antivirus_enabled": True, "disk_encrypted": False,
                           "auto_updates_enabled": False, "pending_updates": 14, "security_updates": 5, "ssh_root_login": True,
                           "listening_ports": [22, 445, 4444], "threats_detected": 2}, is_simulated=True)
    elif scenario == "lateral_movement":
        for i, port in enumerate([445, 3389, 22, 135, 5985]):
            emit_event(db, source="simulation", category="network", event_type="ACL_DENY", severity="medium",
                       message=f"FINANCE_PROTECT_OUT denied 192.168.20.11 → 192.168.30.12:{port}", source_ip="192.168.20.11",
                       target="192.168.30.12", details={"acl": "FINANCE_PROTECT_OUT", "port": port}, is_simulated=True)
        from app.services.incidents import create_incident
        from app.services.security_monitoring import record_security_alert, serialize_alert

        a = record_security_alert(db, alert_type="LATERAL_MOVEMENT", severity="high",
                                  title="Lateral movement attempt HR → Finance",
                                  description="HR-PC01 (192.168.20.11) probed 5 service ports on FIN-PC02; all denied by FINANCE_PROTECT_OUT.",
                                  resource="ip:192.168.20.11", is_simulated=True)
        create_incident(db, title=a.title, description=a.description, category="lateral_movement", severity="high",
                        created_by="sentinel-detection", source_alert_id=a.id, affected_ip="192.168.20.11",
                        affected_asset="HR-PC01", is_simulated=True)
        alerts.append(serialize_alert(a))
    elif scenario == "device_outage":
        from app.services.netmon import force_simulated_down, poll_devices

        force_simulated_down("PC-FIN-2", True)
        poll_devices(db)
    return {"scenario": scenario, "alerts": alerts, **SCENARIOS[scenario]}


def clear_simulation(db: Session) -> dict[str, int]:
    from app.services.netmon import _FORCED_DOWN

    _FORCED_DOWN.clear()
    counts: dict[str, int] = {}
    sim_incidents = [i.id for i in db.query(Incident.id).filter(Incident.is_simulated.is_(True)).all()]
    if sim_incidents:
        db.query(IncidentNote).filter(IncidentNote.incident_id.in_(sim_incidents)).delete(synchronize_session=False)
    for name, model in (("actions", ResponseAction), ("incidents", Incident), ("events", SecurityEvent), ("alerts", SecurityAlert),
                        ("auth_events", AuthenticationEvent), ("blocked_ips", BlockedIP), ("endpoints", EndpointPosture),
                        ("vulnerabilities", Vulnerability), ("access_logs", AccessRequestLog), ("device_samples", DeviceHealthSample)):
        counts[name] = db.query(model).filter(model.is_simulated.is_(True)).delete(synchronize_session=False)
    db.commit()
    return counts
