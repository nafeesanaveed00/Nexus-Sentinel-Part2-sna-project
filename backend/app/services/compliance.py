"""Security compliance monitoring: controls evaluated automatically from live system state.

Controls are mapped to CIS Controls v8 and NIST CSF 2.0 identifiers for reporting.
"""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable

from sqlalchemy.orm import Session

from app.core.rbac import ROLE_ADMIN
from app.db.models import ActivityLog, AdminUser
from app.models.access_policy import AccessPolicy
from app.models.device import RegisteredDevice
from app.models.sentinel import ComplianceSnapshot, EndpointPosture, Incident, Vulnerability
from app.services.backup import latest_backup_age_hours, list_backups
from app.services.directory_service import DirectoryService, get_or_create_ad_config
from app.services.sentinel_core import get_settings, iso, utcnow

Result = tuple[str, str]  # (status: pass|fail|na, evidence)


def _pwd_policy(db: Session) -> dict[str, Any] | None:
    try:
        return DirectoryService(db).get_password_policy()
    except Exception:  # noqa: BLE001
        return None


def evaluate(db: Session) -> list[dict[str, Any]]:
    now = utcnow()
    cfg = get_or_create_ad_config(db)
    s = get_settings(db)
    pol = _pwd_policy(db)
    backups = list_backups()
    age = latest_backup_age_hours()

    def c_pwd_len() -> Result:
        if pol is None:
            return "na", "Directory unreachable; policy could not be read."
        v = int(pol.get("min_pwd_length", 0))
        return ("pass" if v >= 12 else "fail"), f"minPwdLength = {v} (required ≥ 12)"

    def c_lockout() -> Result:
        if pol is None:
            return "na", "Directory unreachable."
        v = int(pol.get("lockout_threshold", 0))
        return ("pass" if 0 < v <= 10 else "fail"), f"lockoutThreshold = {v} (required 1-10)"

    def c_console_lockout() -> Result:
        return ("pass" if s.lockout_threshold <= 10 else "fail"), f"Console lockout after {s.lockout_threshold} failures in {s.lockout_window_mins} min"

    def c_ldaps() -> Result:
        if cfg.directory_mode == "sandbox":
            return "na", "Sandbox mode (no network directory traffic)."
        ok = cfg.use_ldaps or cfg.use_starttls
        return ("pass" if ok else "fail"), "LDAPS/StartTLS enabled" if ok else "Plain LDAP binds"

    def c_zt_mfa() -> Result:
        rows = db.query(AccessPolicy).filter(AccessPolicy.is_active.is_(True), AccessPolicy.effect == "ALLOW").all()
        weak = [p.name for p in rows if not p.require_mfa]
        return ("pass" if not weak else "fail"), f"{len(rows) - len(weak)}/{len(rows)} ALLOW policies require MFA" + (f"; missing: {', '.join(weak[:4])}" if weak else "")

    def c_devices() -> Result:
        rows = db.query(RegisteredDevice).all()
        if not rows:
            return "na", "No devices enrolled."
        bad = [d.device_name for d in rows if d.registration_status == "pending_approval"]
        return ("pass" if not bad else "fail"), f"{len(bad)} device(s) awaiting approval" if bad else f"All {len(rows)} enrolled devices reviewed"

    def c_backup_recent() -> Result:
        if age is None:
            return "fail", "No backups exist."
        return ("pass" if age <= 24 else "fail"), f"Latest backup {age:.1f} h ago (required ≤ 24 h)"

    def c_backup_verified() -> Result:
        if not backups:
            return "fail", "No backups exist."
        b = backups[0]
        return ("pass" if b.get("last_verify_ok") else "fail"), f"{b['filename']}: " + ("verified OK" if b.get("last_verify_ok") else "not verified")

    def c_no_critical_vulns() -> Result:
        n = db.query(Vulnerability).filter(Vulnerability.status == "open", Vulnerability.severity == "critical", Vulnerability.is_simulated.is_(False)).count()
        return ("pass" if n == 0 else "fail"), f"{n} open critical finding(s)"

    def c_high_vuln_sla() -> Result:
        cutoff = now - timedelta(days=7)
        n = db.query(Vulnerability).filter(Vulnerability.status == "open", Vulnerability.severity == "high",
                                           Vulnerability.first_seen < cutoff, Vulnerability.is_simulated.is_(False)).count()
        return ("pass" if n == 0 else "fail"), f"{n} high finding(s) open > 7 days"

    def c_scan_recent() -> Result:
        from app.models.sentinel import ScanRun

        last = db.query(ScanRun).order_by(ScanRun.id.desc()).first()
        if not last:
            return "fail", "No vulnerability scan has been run."
        days = (now - last.created_at).total_seconds() / 86400
        return ("pass" if days <= 7 else "fail"), f"Last scan {days:.1f} days ago"

    def c_audit() -> Result:
        n = db.query(ActivityLog).filter(ActivityLog.timestamp >= now - timedelta(days=1)).count()
        return ("pass" if n > 0 else "fail"), f"{n} audit entries in the last 24 h"

    def c_segmentation() -> Result:
        cfg_file = Path(__file__).resolve().parents[3] / "cisco" / "router-r1.ios"
        if not cfg_file.exists():
            return "fail", "Router configuration not found."
        text = cfg_file.read_text()
        ok = "FINANCE_PROTECT_OUT" in text and "HR_PROTECT_OUT" in text
        return ("pass" if ok else "fail"), "Inter-VLAN deny ACLs present in cisco/router-r1.ios (lab model)"

    def c_incidents() -> Result:
        n = db.query(Incident).filter(Incident.severity == "critical", Incident.status.in_(["open", "investigating"]),
                                      Incident.created_at < now - timedelta(hours=24), Incident.is_simulated.is_(False)).count()
        return ("pass" if n == 0 else "fail"), f"{n} critical incident(s) unhandled for > 24 h"

    def c_ep_firewall() -> Result:
        rows = db.query(EndpointPosture).filter(EndpointPosture.is_simulated.is_(False)).all()
        if not rows:
            return "na", "No real endpoint agents have reported."
        bad = [r.hostname for r in rows if r.firewall_enabled is False]
        return ("pass" if not bad else "fail"), f"Firewall off on: {', '.join(bad)}" if bad else f"Firewall on for all {len(rows)} endpoints"

    def c_ep_threats() -> Result:
        rows = db.query(EndpointPosture).filter(EndpointPosture.is_simulated.is_(False), EndpointPosture.threats_detected > 0,
                                                EndpointPosture.isolated.is_(False)).all()
        return ("pass" if not rows else "fail"), f"{len(rows)} infected endpoint(s) not isolated"

    def c_admins() -> Result:
        n = db.query(AdminUser).filter(AdminUser.role == ROLE_ADMIN, AdminUser.is_active.is_(True)).count()
        return ("pass" if 1 <= n <= 3 else "fail"), f"{n} active Enterprise Administrator(s) (least privilege: ≤ 3)"

    controls: list[tuple[str, str, str, str, str, Callable[[], Result]]] = [
        ("IAM-01", "Strong domain password length", "CIS 5.2", "PR.AA-01", "Identity", c_pwd_len),
        ("IAM-02", "Domain account lockout configured", "CIS 6.2", "PR.AA-03", "Identity", c_lockout),
        ("IAM-03", "Console brute-force protection", "CIS 6.2", "PR.AA-03", "Identity", c_console_lockout),
        ("IAM-04", "Zero Trust ALLOW policies require MFA", "CIS 6.4", "PR.AA-03", "Identity", c_zt_mfa),
        ("IAM-05", "Least-privilege administrator count", "CIS 5.4", "PR.AA-05", "Identity", c_admins),
        ("DAT-01", "Directory traffic encrypted (LDAPS/StartTLS)", "CIS 3.10", "PR.DS-02", "Data", c_ldaps),
        ("DAT-02", "Database backup within 24 hours", "CIS 11.2", "PR.DS-11", "Recovery", c_backup_recent),
        ("DAT-03", "Latest backup integrity verified", "CIS 11.5", "RC.RP-03", "Recovery", c_backup_verified),
        ("VUL-01", "No open critical vulnerabilities", "CIS 7.7", "ID.RA-01", "Vulnerability", c_no_critical_vulns),
        ("VUL-02", "High vulnerabilities remediated within 7 days", "CIS 7.7", "ID.RA-06", "Vulnerability", c_high_vuln_sla),
        ("VUL-03", "Vulnerability assessment run weekly", "CIS 7.6", "ID.RA-01", "Vulnerability", c_scan_recent),
        ("LOG-01", "Audit logging active", "CIS 8.2", "DE.CM-09", "Monitoring", c_audit),
        ("NET-01", "Network segmentation ACLs defined", "CIS 12.2", "PR.IR-01", "Network", c_segmentation),
        ("DEV-01", "Enrolled devices reviewed", "CIS 1.1", "ID.AM-01", "Endpoint", c_devices),
        ("DEV-02", "Endpoint host firewalls enabled", "CIS 4.5", "PR.PS-01", "Endpoint", c_ep_firewall),
        ("DEV-03", "Infected endpoints isolated", "CIS 10.1", "RS.MI-01", "Endpoint", c_ep_threats),
        ("IR-01", "Critical incidents handled within 24 hours", "CIS 17.4", "RS.MA-01", "Response", c_incidents),
    ]
    out = []
    for cid, title, cis, nist, domain, fn in controls:
        try:
            status, evidence = fn()
        except Exception as exc:  # noqa: BLE001
            status, evidence = "na", f"Could not evaluate: {exc}"
        out.append({"id": cid, "title": title, "cis": cis, "nist": nist, "domain": domain, "status": status, "evidence": evidence})
    return out


def snapshot(db: Session) -> dict[str, Any]:
    results = evaluate(db)
    applicable = [r for r in results if r["status"] != "na"]
    passed = sum(1 for r in applicable if r["status"] == "pass")
    score = round(100 * passed / len(applicable), 1) if applicable else 0.0
    snap = ComplianceSnapshot(score=score, passed=passed, failed=len(applicable) - passed, results_json=json.dumps(results))
    db.add(snap)
    db.commit()
    db.refresh(snap)
    return serialize_snapshot(snap)


def serialize_snapshot(s: ComplianceSnapshot) -> dict[str, Any]:
    return {"id": s.id, "score": s.score, "passed": s.passed, "failed": s.failed,
            "results": json.loads(s.results_json or "[]"), "created_at": iso(s.created_at)}


def history(db: Session, limit: int = 30) -> list[dict[str, Any]]:
    rows = db.query(ComplianceSnapshot).order_by(ComplianceSnapshot.id.desc()).limit(limit).all()
    return [{"id": r.id, "score": r.score, "passed": r.passed, "failed": r.failed, "created_at": iso(r.created_at)} for r in reversed(rows)]


def latest(db: Session) -> dict[str, Any] | None:
    row = db.query(ComplianceSnapshot).order_by(ComplianceSnapshot.id.desc()).first()
    return serialize_snapshot(row) if row else None
