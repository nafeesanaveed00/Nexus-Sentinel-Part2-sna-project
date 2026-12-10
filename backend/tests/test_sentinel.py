"""Automated tests for NEXUS SENTINEL (Part 2) features."""

from __future__ import annotations

import csv
import io

import pytest
from fastapi.testclient import TestClient

from app.db.database import Base, engine
from app.main import app

ADMIN = {"username": "sentinel", "full_name": "Sentinel Root", "email": "root@corp.example.test", "password": "Sentinel@2026!x"}


@pytest.fixture(scope="module")
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as c:
        r = c.post("/api/auth/setup", json=ADMIN)
        assert r.status_code == 201, r.text
        c.headers.update({"Authorization": f"Bearer {r.json()['access_token']}"})
        # Deterministic: sandbox directory, wide business hours
        cfg = c.get("/api/settings").json()
        cfg.update({"directory_mode": "sandbox"})
        assert c.put("/api/settings", json={k: cfg[k] for k in (
            "directory_mode", "dc_host", "ldap_port", "ldaps_port", "use_ldaps", "use_starttls", "verify_tls",
            "domain_name", "netbios_name", "base_dn", "bind_dn", "timeout_seconds")}).status_code == 200
        assert c.put("/api/sentinel/settings", json={"business_hours_start": 0, "business_hours_end": 24}).status_code == 200
        yield c
    engine.dispose()


def _login(c: TestClient, username: str, password: str, ip: str | None = None):
    headers = {"Authorization": ""}
    client = TestClient(app, client=(ip, 50000)) if ip else c
    return client.post("/api/auth/login", json={"username": username, "password": password}, headers=headers)


def test_me_exposes_permissions(client):
    me = client.get("/api/auth/me").json()
    assert me["admin"]["role"] == "Enterprise Administrator"
    assert "response:approve" in me["permissions"]


def test_brute_force_detection_lockout_and_incident(client):
    for _ in range(5):
        r = _login(client, "sentinel", "wrong-password", ip="10.20.30.40")
        assert r.status_code == 401
    # Account now locked even with the correct password (real enforcement)
    r = _login(client, "sentinel", ADMIN["password"], ip="10.20.30.41")
    assert r.status_code == 423

    alerts = client.get("/api/sentinel/alerts?data=real").json()["items"]
    assert any(a["alert_type"] == "BRUTE_FORCE_ACCOUNT" and not a["is_simulated"] for a in alerts)
    incidents = client.get("/api/sentinel/incidents?data=real").json()["items"]
    assert any(i["category"] == "brute_force" for i in incidents)
    events = client.get("/api/sentinel/events?data=real").json()["items"]
    assert any(e["event_type"] == "ACCOUNT_LOCKED" for e in events)

    locks = client.get("/api/sentinel/lockouts").json()["items"]
    active = [lk for lk in locks if lk["active"]]
    assert active
    assert client.post(f"/api/sentinel/lockouts/{active[0]['id']}/clear").status_code == 200
    assert _login(client, "sentinel", ADMIN["password"], ip="10.20.30.41").status_code == 200


def test_ip_source_brute_force_proposes_block_and_response_enforces_it(client):
    for i in range(8):
        _login(client, f"ghost{i % 3}", "nope-nope", ip="10.66.0.9")
    actions = client.get("/api/sentinel/response/actions?status=proposed").json()["items"]
    block = next(a for a in actions if a["action_type"] == "block_ip" and a["target"] == "10.66.0.9")
    assert block["automated"] is True  # proposed by playbook, but NOT executed (auto-response off by default)

    r = client.post(f"/api/sentinel/response/actions/{block['id']}/approve")
    assert r.status_code == 200 and r.json()["status"] == "executed", r.text
    blocked = TestClient(app, client=("10.66.0.9", 5000))
    assert blocked.get("/api/health").status_code == 200
    assert blocked.post("/api/auth/login", json={"username": "x", "password": "y"}).status_code == 403

    assert client.post(f"/api/sentinel/response/actions/{block['id']}/rollback").json()["status"] == "rolled_back"
    assert blocked.post("/api/auth/login", json={"username": "x", "password": "y"}).status_code == 401


def test_loopback_is_never_blocked(client):
    r = client.post("/api/sentinel/response/actions", json={"action_type": "block_ip", "target": "127.0.0.1"})
    assert r.status_code == 201
    res = client.post(f"/api/sentinel/response/actions/{r.json()['id']}/approve").json()
    assert res["status"] == "failed" and "loopback" in res["result"]


def test_suspicious_login_new_source(client):
    assert _login(client, "sentinel", ADMIN["password"], ip="10.1.1.1").status_code == 200
    assert _login(client, "sentinel", ADMIN["password"], ip="10.99.99.99").status_code == 200
    alerts = client.get("/api/sentinel/alerts").json()["items"]
    assert any(a["alert_type"] == "SUSPICIOUS_LOGIN" and "new source" in a["description"] for a in alerts)


def test_rbac_auditor_is_read_only_and_analyst_cannot_approve(client):
    for user, role in (("audit1", "Auditor"), ("analyst1", "Security Analyst")):
        r = client.post("/api/sentinel/operators", json={"username": user, "full_name": user, "email": f"{user}@corp.example.test",
                                                         "role": role, "password": "Str0ng!Passw0rd"})
        assert r.status_code == 201, r.text
    aud = TestClient(app)
    tok = aud.post("/api/auth/login", json={"username": "audit1", "password": "Str0ng!Passw0rd"}).json()["access_token"]
    aud.headers.update({"Authorization": f"Bearer {tok}"})
    assert aud.get("/api/sentinel/soc/summary").status_code == 200
    assert aud.post("/api/sentinel/incidents", json={"title": "should fail"}).status_code == 403
    assert aud.post("/api/users", json={}).status_code == 403  # Part 1 routes are guarded too
    assert aud.get("/api/sentinel/operators").status_code == 403

    an = TestClient(app)
    tok = an.post("/api/auth/login", json={"username": "analyst1", "password": "Str0ng!Passw0rd"}).json()["access_token"]
    an.headers.update({"Authorization": f"Bearer {tok}"})
    inc = an.post("/api/sentinel/incidents", json={"title": "Analyst-created incident", "severity": "low"})
    assert inc.status_code == 201
    act = an.post("/api/sentinel/response/actions", json={"action_type": "generate_acl", "target": "192.168.20.0/24",
                                                          "incident_id": inc.json()["id"]})
    assert act.status_code == 201
    assert an.post(f"/api/sentinel/response/actions/{act.json()['id']}/approve").status_code == 403
    done = client.post(f"/api/sentinel/response/actions/{act.json()['id']}/approve").json()
    assert done["status"] == "executed" and "ip access-list extended" in done["result"]

    # Last administrator cannot be demoted
    me = client.get("/api/auth/me").json()["admin"]
    assert client.patch(f"/api/sentinel/operators/{me['id']}", json={"role": "Auditor"}).status_code == 400


def test_incident_lifecycle(client):
    inc = client.post("/api/sentinel/incidents", json={"title": "Manual test incident", "severity": "high", "category": "general"}).json()
    assert inc["reference"].startswith("INC-")
    client.post(f"/api/sentinel/incidents/{inc['id']}/notes", json={"body": "Investigating logs."})
    r = client.patch(f"/api/sentinel/incidents/{inc['id']}", json={"status": "resolved"}).json()
    assert r["status"] == "resolved" and r["resolved_at"]
    kinds = {t["kind"] for t in r["timeline"]}
    assert {"system", "note", "status"} <= kinds


def test_simulation_is_flagged_and_clearable(client):
    for s in ("brute_force", "password_spray", "suspicious_login", "malware_endpoint", "lateral_movement", "device_outage"):
        r = client.post(f"/api/sentinel/simulation/run/{s}")
        assert r.status_code == 200, (s, r.text)
    sim_alerts = client.get("/api/sentinel/alerts?data=simulated").json()["items"]
    types = {a["alert_type"] for a in sim_alerts}
    assert {"BRUTE_FORCE_SOURCE", "PASSWORD_SPRAY", "SUSPICIOUS_LOGIN", "ENDPOINT_THREAT", "LATERAL_MOVEMENT"} <= types
    assert all(a["is_simulated"] for a in sim_alerts)
    # Simulated brute force must never lock a real console account
    assert _login(client, "sentinel", ADMIN["password"], ip="10.1.1.1").status_code == 200
    # Simulated actions are dry runs
    inc = next(i for i in client.get("/api/sentinel/incidents?data=simulated").json()["items"] if i["category"] == "suspicious_login")
    a = client.post("/api/sentinel/response/actions", json={"action_type": "lock_console_account", "target": "sentinel", "incident_id": inc["id"]}).json()
    assert a["is_simulated"]
    assert "Dry run" in client.post(f"/api/sentinel/response/actions/{a['id']}/approve").json()["result"]
    assert client.get("/api/auth/me").status_code == 200

    summary = client.get("/api/sentinel/soc/summary").json()
    assert summary["incidents"]["open"] > 0 and summary["simulated_ratio"] > 0
    real_only = client.get("/api/sentinel/soc/summary?include_simulated=false").json()
    assert real_only["incidents"]["open"] < summary["incidents"]["open"]

    cleared = client.post("/api/sentinel/simulation/clear").json()["deleted"]
    assert cleared["incidents"] > 0
    assert client.get("/api/sentinel/alerts?data=simulated").json()["items"] == []


def test_network_monitoring_and_topology(client):
    devices = client.post("/api/sentinel/network/poll").json()["items"]
    host = next(d for d in devices if d["node_id"] == "HOST")
    assert host["monitor_mode"] == "live" and host["status"] == "up"  # real ICMP/TCP probe of localhost
    assert all(d["is_simulated"] for d in devices if d["node_id"].startswith(("PC-", "SW", "R1")))
    topo = client.get("/api/sentinel/network/topology").json()
    assert len(topo["vlans"]) == 4 and topo["links"]
    cell = next(c for c in topo["acl_matrix"]["cells"] if c["src"] == 20 and c["dst"] == 30)
    assert cell["effect"] == "deny"
    r = client.post("/api/sentinel/network/devices", json={"name": "Loopback API", "ip_address": "127.0.0.1", "check_port": 1})
    assert r.status_code == 201
    polled = {d["name"]: d for d in client.post("/api/sentinel/network/poll").json()["items"]}
    assert polled["Loopback API"]["status"] == "down"  # nothing listens on tcp/1


def test_endpoint_agent_auth_and_scoring(client):
    assert client.post("/api/sentinel/endpoints/report", json={"hostname": "x"}).status_code == 401
    key = client.get("/api/sentinel/endpoints/agent-key").json()["agent_key"]
    r = client.post("/api/sentinel/endpoints/report", headers={"X-Sentinel-Agent-Key": key},
                    json={"hostname": "ubuntu-ws1", "os_name": "Ubuntu", "firewall_enabled": False, "security_updates": 2,
                          "ssh_root_login": False, "listening_ports": [22, 631]})
    assert r.status_code == 200 and r.json()["risk_score"] >= 25
    ep = next(e for e in client.get("/api/sentinel/endpoints").json()["items"] if e["hostname"] == "ubuntu-ws1")
    assert not ep["is_simulated"] and "Host firewall disabled" in ep["issues"]


def test_vulnerability_scans(client):
    res = client.post("/api/sentinel/vulnerabilities/scan/config").json()
    assert res["findings"] >= 1
    vulns = client.get("/api/sentinel/vulnerabilities").json()["items"]
    assert any("firewall" in v["title"].lower() for v in vulns)
    assert client.post("/api/sentinel/vulnerabilities/scan/ports", json={"target": "8.8.8.8"}).status_code == 400
    r = client.post("/api/sentinel/vulnerabilities/scan/ports", json={"target": "127.0.0.1"})
    assert r.status_code == 200 and r.json()["target"] == "127.0.0.1"


def test_compliance_backup_restore(client):
    comp = client.post("/api/sentinel/compliance/evaluate").json()["latest"]
    backup_ctrl = next(c for c in comp["results"] if c["id"] == "DAT-02")
    assert backup_ctrl["status"] == "fail"

    b = client.post("/api/sentinel/backups", json={"note": "test"}).json()
    v = client.post(f"/api/sentinel/backups/{b['filename']}/verify").json()
    assert v["ok"] and v["integrity"] == "ok"
    comp = client.post("/api/sentinel/compliance/evaluate").json()["latest"]
    assert next(c for c in comp["results"] if c["id"] == "DAT-02")["status"] == "pass"
    assert next(c for c in comp["results"] if c["id"] == "DAT-03")["status"] == "pass"

    marker = client.post("/api/sentinel/incidents", json={"title": "Created after backup"}).json()
    r = client.post(f"/api/sentinel/backups/{b['filename']}/restore")
    assert r.status_code == 200 and r.json()["safety_backup"].endswith("pre_restore.db")
    # Session existed in backup, so still valid; incident created after the backup is gone
    assert client.get(f"/api/sentinel/incidents/{marker['id']}").status_code == 404
    names = [x["filename"] for x in client.get("/api/sentinel/backups").json()["items"]]
    assert b["filename"] in names and r.json()["safety_backup"] in names
    assert client.post("/api/sentinel/backups/../../etc/passwd/verify").status_code in (400, 404)
    assert client.get(f"/api/sentinel/backups/{b['filename']}/download").status_code == 200


def test_ad_health_sandbox(client):
    h = client.get("/api/sentinel/ad-health").json()
    assert h["mode"] == "sandbox" and h["is_simulated"] is True
    assert any(c["name"] == "LDAP bind & RootDSE" and c["status"] == "pass" for c in h["checks"])


def test_reports_csv_and_pdf(client):
    cat = client.get("/api/sentinel/reports").json()["items"]
    assert {"executive", "incidents", "compliance"} <= {c["id"] for c in cat}
    r = client.get("/api/sentinel/reports/incidents.csv?days=30")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[1][0] == "Reference"
    for kind in ("executive", "compliance", "events", "network"):
        p = client.get(f"/api/sentinel/reports/{kind}.pdf")
        assert p.status_code == 200 and p.content[:5] == b"%PDF-", kind
    assert client.get("/api/sentinel/reports/executive.csv").status_code == 404


def test_part1_dashboard_still_works(client):
    assert client.get("/api/dashboard/summary").status_code == 200
    assert client.get("/api/users").status_code == 200
    assert client.get("/api/network/cisco-lab").status_code == 200



def test_console_mfa_flow(client):
    import time

    from app.services.mfa_service import _totp_at

    setup = client.post("/api/auth/mfa/setup").json()
    secret = setup["secret"]
    assert setup["otpauth_uri"].startswith("otpauth://totp/")
    assert client.post("/api/auth/mfa/enable", json={"code": "000000"}).status_code == 400
    code = _totp_at(secret, int(time.time()) // 30)
    assert client.post("/api/auth/mfa/enable", json={"code": code}).status_code == 200

    r = _login(client, "sentinel", ADMIN["password"], ip="10.1.1.1")
    assert r.status_code == 401 and r.json()["detail"].startswith("MFA_REQUIRED")
    # The code used for enrolment cannot be replayed
    c = TestClient(app, client=("10.1.1.1", 1))
    assert c.post("/api/auth/login", json={"username": "sentinel", "password": ADMIN["password"], "totp_code": code}).status_code == 401
    for lk in client.get("/api/sentinel/lockouts").json()["items"]:  # accumulated failures may have locked the account
        if lk["active"]:
            client.post(f"/api/sentinel/lockouts/{lk['id']}/clear")
    nxt = _totp_at(secret, int(time.time()) // 30 + 1)
    assert c.post("/api/auth/login", json={"username": "sentinel", "password": ADMIN["password"], "totp_code": nxt}).status_code == 200
    assert client.post("/api/auth/mfa/disable", json={"password": ADMIN["password"]}).status_code == 200
