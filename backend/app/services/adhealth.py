"""Active Directory health monitoring (real checks against the configured Samba AD DC)."""

from __future__ import annotations

import socket
import time
from typing import Any

from sqlalchemy.orm import Session

from app.services.directory_service import DirectoryService, get_or_create_ad_config
from app.services.sentinel_core import emit_event, utcnow


def _tcp(host: str, port: int, timeout: float = 2.0) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"ok": True, "latency_ms": round((time.perf_counter() - start) * 1000, 1), "error": ""}
    except OSError as exc:
        return {"ok": False, "latency_ms": None, "error": str(exc)}


def check_ad_health(db: Session) -> dict[str, Any]:
    cfg = get_or_create_ad_config(db)
    svc = DirectoryService(db)
    checks: list[dict[str, Any]] = []

    def add(name: str, status: str, detail: str, metric: Any = None) -> None:
        checks.append({"name": name, "status": status, "detail": detail, "metric": metric})

    if cfg.directory_mode == "sandbox":
        add("Directory mode", "warn", "Offline Sandbox mode: checks run against the local SQLite sandbox, not a real DC.")
    else:
        try:
            infos = socket.getaddrinfo(cfg.dc_host, None)
            add("DNS resolution", "pass", f"{cfg.dc_host} → {infos[0][4][0]}")
        except socket.gaierror as exc:
            add("DNS resolution", "fail", f"Cannot resolve {cfg.dc_host}: {exc}")
        for label, port in (("LDAP 389", cfg.ldap_port), ("LDAPS 636", cfg.ldaps_port), ("Kerberos 88", 88), ("DNS 53", 53), ("SMB/SYSVOL 445", 445)):
            r = _tcp(cfg.dc_host, port)
            add(f"Port {label}", "pass" if r["ok"] else "fail", f"{r['latency_ms']} ms" if r["ok"] else r["error"], r["latency_ms"])

    connected = False
    try:
        info = svc.test_connection()
        connected = bool(info.get("connected"))
        add("LDAP bind & RootDSE", "pass", f"{info.get('protocol')} via {info.get('dc_host')} — {info.get('dns_hostname')}", info.get("latency_ms"))
        add("Transport security", "pass" if info.get("tls_secured") or cfg.directory_mode == "sandbox" else "warn",
            "TLS protected" if info.get("tls_secured") else "Unencrypted LDAP" if cfg.directory_mode == "live" else "n/a (sandbox)")
    except Exception as exc:  # noqa: BLE001
        add("LDAP bind & RootDSE", "fail", str(exc))

    stats: dict[str, Any] = {}
    if connected:
        try:
            users = svc.list_users()
            locked = [u["username"] for u in users if u.get("locked")]
            disabled = [u for u in users if not u.get("enabled")]
            stats = {"users": len(users), "locked": len(locked), "disabled": len(disabled)}
            add("Locked accounts", "warn" if locked else "pass", ", ".join(locked[:10]) or "none", len(locked))
            add("Disabled accounts", "pass", f"{len(disabled)} disabled of {len(users)}", len(disabled))
        except Exception as exc:  # noqa: BLE001
            add("User enumeration", "fail", str(exc))
        try:
            comps = svc.list_computers()
            stats["computers"] = len(comps)
            add("Domain computers", "pass", f"{len(comps)} computer accounts")
        except Exception as exc:  # noqa: BLE001
            add("Computer enumeration", "fail", str(exc))
        try:
            gpos = svc.list_gpos()
            stats["gpos"] = len(gpos)
            add("Group Policy Objects", "pass" if gpos else "warn", f"{len(gpos)} GPOs in CN=Policies,CN=System")
        except Exception as exc:  # noqa: BLE001
            add("GPO enumeration", "fail", str(exc))
        try:
            pol = svc.get_password_policy()
            ok = int(pol.get("min_pwd_length", 0)) >= 10 and int(pol.get("lockout_threshold", 0)) > 0
            add("Password & lockout policy", "pass" if ok else "warn",
                f"min length {pol.get('min_pwd_length')}, lockout after {pol.get('lockout_threshold')} attempts")
        except Exception as exc:  # noqa: BLE001
            add("Password policy", "fail", str(exc))

    fails = sum(1 for c in checks if c["status"] == "fail")
    warns = sum(1 for c in checks if c["status"] == "warn")
    total = max(1, len(checks))
    score = round(100 * (len(checks) - fails - 0.5 * warns) / total)
    overall = "healthy" if fails == 0 and warns <= 1 else "degraded" if connected else "down"
    if overall == "down":
        emit_event(db, source="ad_health", category="system", event_type="AD_UNREACHABLE", severity="high",
                   message=f"Active Directory health check failed for {cfg.dc_host}.", target=cfg.dc_host)
    return {"mode": cfg.directory_mode, "dc_host": cfg.dc_host, "domain": cfg.domain_name, "overall": overall,
            "score": score, "checks": checks, "stats": stats, "checked_at": utcnow().isoformat(),
            "is_simulated": cfg.directory_mode == "sandbox"}
