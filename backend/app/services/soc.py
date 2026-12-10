"""Security Operations Center aggregation."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.models.security_event import AuthenticationEvent, SecurityAlert
from app.models.sentinel import BlockedIP, EndpointPosture, Incident, NetworkDevice, ResponseAction, SecurityEvent, Vulnerability
from app.services.compliance import latest as latest_compliance
from app.services.directory_service import get_or_create_ad_config
from app.services.endpoints import score_posture
from app.services.sentinel_core import serialize_event, utcnow


def _sim(q, model, include_simulated: bool):
    return q if include_simulated else q.filter(model.is_simulated.is_(False))


def soc_summary(db: Session, include_simulated: bool = True) -> dict[str, Any]:
    now = utcnow()
    day = now - timedelta(hours=24)

    inc_q = _sim(db.query(Incident), Incident, include_simulated)
    open_incidents = inc_q.filter(Incident.status.in_(["open", "investigating", "contained"])).all()
    inc_sev = Counter(i.severity for i in open_incidents)
    inc_status = Counter(i.status for i in inc_q.all())

    al_q = _sim(db.query(SecurityAlert), SecurityAlert, include_simulated)
    open_alerts = al_q.filter(SecurityAlert.status != "resolved").all()
    alerts_by_type = Counter(a.alert_type for a in al_q.filter(SecurityAlert.created_at >= now - timedelta(days=7)).all())

    au_q = _sim(db.query(AuthenticationEvent), AuthenticationEvent, include_simulated).filter(AuthenticationEvent.created_at >= day)
    auth_rows = au_q.all()
    failures = [a for a in auth_rows if a.outcome == "failure"]
    top_sources = Counter(a.source_ip for a in failures).most_common(6)

    ev_q = _sim(db.query(SecurityEvent), SecurityEvent, include_simulated)
    ev24 = ev_q.filter(SecurityEvent.created_at >= day).all()
    buckets: list[dict[str, Any]] = []
    for h in range(24, 0, -1):
        start = now - timedelta(hours=h)
        end = start + timedelta(hours=1)
        in_b = [e for e in ev24 if start <= e.created_at < end]
        auth_b = [a for a in auth_rows if start <= a.created_at < end]
        buckets.append({
            "hour": start.strftime("%H:00"),
            "events": len(in_b),
            "threats": sum(1 for e in in_b if e.severity in ("high", "critical")),
            "auth_failures": sum(1 for a in auth_b if a.outcome == "failure"),
            "auth_success": sum(1 for a in auth_b if a.outcome == "success"),
        })
    recent = ev_q.order_by(SecurityEvent.id.desc()).limit(12).all()

    vq = _sim(db.query(Vulnerability), Vulnerability, include_simulated).filter(Vulnerability.status == "open")
    vulns = vq.all()
    vuln_sev = Counter(v.severity for v in vulns)

    devices = db.query(NetworkDevice).all()
    net = Counter(d.status for d in devices)

    eps = _sim(db.query(EndpointPosture), EndpointPosture, include_simulated).all()
    ep_scores = [score_posture(e)[0] for e in eps]

    comp = latest_compliance(db)
    blocked = _sim(db.query(BlockedIP), BlockedIP, include_simulated).filter(BlockedIP.active.is_(True)).count()
    pending_actions = _sim(db.query(ResponseAction), ResponseAction, include_simulated).filter(ResponseAction.status == "proposed").count()

    crit = inc_sev.get("critical", 0)
    high = inc_sev.get("high", 0)
    threat_level = "critical" if crit else "elevated" if high else "guarded" if open_alerts else "low"
    score = 100.0
    score -= min(30, crit * 12 + high * 6 + inc_sev.get("medium", 0) * 2)
    score -= min(25, vuln_sev.get("critical", 0) * 8 + vuln_sev.get("high", 0) * 4 + vuln_sev.get("medium", 0))
    score -= min(15, net.get("down", 0) * 5)
    if comp:
        score -= (100 - comp["score"]) * 0.3
    score = max(0, round(score))

    all_ev = ev_q.count()
    sim_ev = db.query(SecurityEvent).filter(SecurityEvent.is_simulated.is_(True)).count() if include_simulated else 0

    tactic_map = {"BRUTE_FORCE_ACCOUNT": "Credential Access", "BRUTE_FORCE_SOURCE": "Credential Access", "PASSWORD_SPRAY": "Credential Access",
                  "SUSPICIOUS_LOGIN": "Initial Access", "ENDPOINT_THREAT": "Execution", "LATERAL_MOVEMENT": "Lateral Movement",
                  "REPEATED_UNAUTHORIZED_ACCESS": "Privilege Escalation", "REPEATED_AUTH_FAILURE": "Credential Access"}
    tactics = Counter(tactic_map.get(a.alert_type, "Other") for a in al_q.filter(SecurityAlert.created_at >= now - timedelta(days=7)).all())

    return {
        "generated_at": now.isoformat(),
        "include_simulated": include_simulated,
        "threat_level": threat_level,
        "security_score": score,
        "directory_mode": get_or_create_ad_config(db).directory_mode,
        "simulated_ratio": round(100 * sim_ev / all_ev) if all_ev else 0,
        "incidents": {"open": len(open_incidents), "by_severity": dict(inc_sev), "by_status": dict(inc_status),
                      "recent": [{"id": i.id, "reference": i.reference, "title": i.title, "severity": i.severity, "status": i.status,
                                  "is_simulated": i.is_simulated, "created_at": i.created_at.isoformat()}
                                 for i in sorted(open_incidents, key=lambda x: x.created_at, reverse=True)[:6]]},
        "alerts": {"open": len(open_alerts), "by_type": dict(alerts_by_type.most_common(8))},
        "auth": {"failures_24h": len(failures), "success_24h": len(auth_rows) - len(failures),
                 "top_failure_sources": [{"ip": ip, "count": c} for ip, c in top_sources]},
        "timeline": buckets,
        "recent_events": [serialize_event(e) for e in recent],
        "vulnerabilities": {"open": len(vulns), "by_severity": dict(vuln_sev)},
        "network": {"total": len(devices), "up": net.get("up", 0), "down": net.get("down", 0), "degraded": net.get("degraded", 0),
                    "live": sum(1 for d in devices if d.monitor_mode == "live")},
        "endpoints": {"total": len(eps), "high_risk": sum(1 for s in ep_scores if s >= 45),
                      "avg_risk": round(sum(ep_scores) / len(ep_scores)) if ep_scores else 0},
        "compliance": {"score": comp["score"], "passed": comp["passed"], "failed": comp["failed"], "at": comp["created_at"]} if comp else None,
        "response": {"blocked_ips": blocked, "pending_actions": pending_actions},
        "tactics": [{"tactic": k, "count": v} for k, v in tactics.most_common()],
    }
