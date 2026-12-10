"""CSV and PDF report generation."""

from __future__ import annotations

import csv
import io
from datetime import timedelta
from typing import Any, Callable

from fpdf import FPDF
from sqlalchemy.orm import Session

from app.db.models import ActivityLog
from app.models.security_event import SecurityAlert
from app.models.sentinel import Incident, SecurityEvent
from app.services.sentinel_core import iso, utcnow

Rows = tuple[list[str], list[list[Any]]]


def _incidents(db: Session, days: int) -> Rows:
    since = utcnow() - timedelta(days=days)
    rows = db.query(Incident).filter(Incident.created_at >= since).order_by(Incident.created_at.desc()).all()
    return (["Reference", "Title", "Category", "Severity", "Status", "Assignee", "Affected", "Created (UTC)", "Data"],
            [[i.reference, i.title, i.category, i.severity, i.status, i.assignee or "-",
              i.affected_username or i.affected_ip or i.affected_asset or "-", iso(i.created_at)[:16],
              "SIMULATED" if i.is_simulated else "REAL"] for i in rows])


def _alerts(db: Session, days: int) -> Rows:
    since = utcnow() - timedelta(days=days)
    rows = db.query(SecurityAlert).filter(SecurityAlert.created_at >= since).order_by(SecurityAlert.created_at.desc()).all()
    return (["ID", "Type", "Severity", "Title", "User", "Status", "Created (UTC)", "Data"],
            [[a.id, a.alert_type, a.severity, a.title, a.username or "-", a.status, iso(a.created_at)[:16],
              "SIMULATED" if a.is_simulated else "REAL"] for a in rows])


def _events(db: Session, days: int) -> Rows:
    since = utcnow() - timedelta(days=days)
    rows = db.query(SecurityEvent).filter(SecurityEvent.created_at >= since).order_by(SecurityEvent.created_at.desc()).limit(2000).all()
    return (["Time (UTC)", "Source", "Type", "Severity", "Message", "User", "Source IP", "Data"],
            [[iso(e.created_at)[:19], e.source, e.event_type, e.severity, e.message, e.username or "-", e.source_ip or "-",
              "SIMULATED" if e.is_simulated else "REAL"] for e in rows])


def _vulns(db: Session, days: int) -> Rows:
    from app.services.vulnerability import list_vulns

    return (["Severity", "CVSS", "Title", "Asset", "Category", "Status", "First seen", "Remediation"],
            [[v["severity"], v["cvss"], v["title"], v["asset"], v["category"], v["status"], (v["first_seen"] or "")[:10], v["remediation"]]
             for v in list_vulns(db)])


def _compliance(db: Session, days: int) -> Rows:
    from app.services.compliance import evaluate

    return (["Control", "Title", "CIS v8", "NIST CSF", "Domain", "Status", "Evidence"],
            [[c["id"], c["title"], c["cis"], c["nist"], c["domain"], c["status"].upper(), c["evidence"]] for c in evaluate(db)])


def _audit(db: Session, days: int) -> Rows:
    since = utcnow() - timedelta(days=days)
    rows = db.query(ActivityLog).filter(ActivityLog.timestamp >= since).order_by(ActivityLog.timestamp.desc()).limit(2000).all()
    return (["Time (UTC)", "Actor", "Action", "Target", "Status", "Mode", "IP"],
            [[iso(r.timestamp)[:19], r.actor_username, r.action, f"{r.target_type}: {r.target_name}", r.status, r.mode, r.ip_address] for r in rows])


def _endpoints(db: Session, days: int) -> Rows:
    from app.models.sentinel import EndpointPosture
    from app.services.endpoints import serialize_endpoint

    eps = [serialize_endpoint(p) for p in db.query(EndpointPosture).all()]
    return (["Hostname", "IP", "OS", "Risk", "Level", "Firewall", "Threats", "Isolated", "Last report", "Data"],
            [[e["hostname"], e["ip_address"], f"{e['os_name']} {e['os_version']}", e["risk_score"], e["risk_level"],
              {True: "on", False: "OFF", None: "?"}[e["firewall_enabled"]], e["threats_detected"], "yes" if e["isolated"] else "no",
              (e["last_report_at"] or "")[:16], "SIMULATED" if e["is_simulated"] else "REAL"] for e in eps])


def _network(db: Session, days: int) -> Rows:
    from app.models.sentinel import NetworkDevice
    from app.services.netmon import serialize_device

    devs = [serialize_device(d) for d in db.query(NetworkDevice).all()]
    return (["Name", "Type", "IP", "VLAN", "Status", "Latency ms", "Monitoring", "Last checked"],
            [[d["name"], d["device_type"], d["ip_address"], d["vlan_id"] or "-", d["status"], d["latency_ms"] if d["latency_ms"] is not None else "-",
              "LIVE probe" if d["monitor_mode"] == "live" else "SIMULATED (Packet Tracer model)", (d["last_checked"] or "")[:19]] for d in devs])


REPORTS: dict[str, tuple[str, Callable[[Session, int], Rows]]] = {
    "incidents": ("Security Incidents", _incidents),
    "alerts": ("Security Alerts", _alerts),
    "events": ("Security Event Log", _events),
    "vulnerabilities": ("Vulnerability Assessment", _vulns),
    "compliance": ("Compliance Status", _compliance),
    "audit": ("Administrative Audit Trail", _audit),
    "endpoints": ("Endpoint Security Posture", _endpoints),
    "network": ("Network Device Health", _network),
}


def build_csv(db: Session, kind: str, days: int) -> str:
    title, fn = REPORTS[kind]
    header, rows = fn(db, days)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([f"# NEXUS SENTINEL - {title}", f"generated {utcnow().isoformat(timespec='seconds')}Z", f"window {days} days"])
    w.writerow(header)
    for r in rows:
        w.writerow([_csv_safe(c) for c in r])
    return buf.getvalue()


def _csv_safe(v: Any) -> Any:
    """Neutralise spreadsheet formula injection."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@"):
        return "'" + v
    return v


_ASCII = str.maketrans({"→": "->", "←": "<-", "↔": "<->", "≥": ">=", "≤": "<=", "—": "-", "–": "-", "…": "...", "•": "*",
                        "“": '"', "”": '"', "‘": "'", "’": "'", "✓": "v", "×": "x"})


def _t(v: Any) -> str:
    return str(v if v is not None else "").translate(_ASCII).encode("latin-1", "replace").decode("latin-1")


class _PDF(FPDF):
    title_text = ""

    def header(self) -> None:
        self.set_fill_color(11, 16, 32)
        self.rect(0, 0, self.w, 18, "F")
        self.set_xy(10, 5)
        self.set_text_color(34, 211, 238)
        self.set_font("Helvetica", "B", 13)
        self.cell(0, 8, "NEXUS SENTINEL", new_x="LMARGIN", new_y="NEXT")
        self.set_xy(60, 5)
        self.set_text_color(226, 232, 240)
        self.set_font("Helvetica", "", 10)
        self.cell(0, 8, _t(self.title_text))
        self.ln(16)

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120, 130, 150)
        self.cell(0, 8, _t(f"Generated {utcnow().strftime('%Y-%m-%d %H:%M')} UTC  |  Rows marked SIMULATED come from the Attack Simulation Lab and are not real events  |  Page {self.page_no()}"), align="C")


def _table(pdf: _PDF, header: list[str], rows: list[list[Any]]) -> None:
    usable = pdf.w - 20
    lens = [max([len(_t(h))] + [min(len(_t(r[i])), 60) for r in rows[:200]]) for i, h in enumerate(header)]
    total = sum(max(4, n) for n in lens)
    widths = [usable * max(4, n) / total for n in lens]
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_fill_color(20, 29, 51)
    pdf.set_text_color(255, 255, 255)
    for h, w in zip(header, widths):
        pdf.cell(w, 7, _t(h), border=0, fill=True)
    pdf.ln()
    pdf.set_font("Helvetica", "", 7.5)
    for idx, r in enumerate(rows):
        if pdf.get_y() > pdf.h - 20:
            pdf.add_page()
        fill = idx % 2 == 0
        pdf.set_fill_color(241, 245, 249)
        for i, (c, w) in enumerate(zip(r, widths)):
            text = _t(c)
            max_chars = max(3, int(w / 1.55))
            if len(text) > max_chars:
                text = text[: max_chars - 1] + "~"
            if text in ("critical", "CRITICAL", "FAIL", "SIMULATED", "high", "down", "OFF"):
                pdf.set_text_color(225, 29, 72) if text != "SIMULATED" else pdf.set_text_color(124, 58, 237)
            elif text in ("PASS", "up", "resolved", "closed", "REAL", "remediated"):
                pdf.set_text_color(77, 124, 15)
            else:
                pdf.set_text_color(30, 41, 59)
            pdf.cell(w, 6, text, border=0, fill=fill)
        pdf.ln()
    if not rows:
        pdf.set_text_color(100, 116, 139)
        pdf.cell(0, 8, "No records in this window.")
        pdf.ln()


def _kpi_row(pdf: _PDF, items: list[tuple[str, str]]) -> None:
    w = (pdf.w - 20) / len(items)
    y = pdf.get_y()
    for i, (label, value) in enumerate(items):
        x = 10 + i * w
        pdf.set_fill_color(241, 245, 249)
        pdf.rect(x + 1, y, w - 2, 18, "F")
        pdf.set_xy(x + 3, y + 2)
        pdf.set_font("Helvetica", "B", 14)
        pdf.set_text_color(11, 16, 32)
        pdf.cell(w - 6, 8, _t(value))
        pdf.set_xy(x + 3, y + 10)
        pdf.set_font("Helvetica", "", 7.5)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(w - 6, 6, _t(label))
    pdf.set_y(y + 24)


def _section(pdf: _PDF, title: str) -> None:
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(124, 58, 237)
    pdf.cell(0, 8, _t(title), new_x="LMARGIN", new_y="NEXT")


def build_pdf(db: Session, kind: str, days: int) -> bytes:
    pdf = _PDF(orientation="L", unit="mm", format="A4")
    pdf.set_auto_page_break(True, margin=15)
    pdf.set_margins(10, 10, 10)
    if kind == "executive":
        pdf.title_text = f"Executive Security Report - last {days} days"
        pdf.add_page()
        from app.services.soc import soc_summary

        s = soc_summary(db, include_simulated=True)
        _section(pdf, "Security posture")
        _kpi_row(pdf, [
            ("Threat level", s["threat_level"].upper()), ("Security score", f"{s['security_score']}/100"),
            ("Open incidents", str(s["incidents"]["open"])), ("Open alerts", str(s["alerts"]["open"])),
            ("Open vulns", str(s["vulnerabilities"]["open"])), ("Compliance", f"{s['compliance']['score'] if s['compliance'] else '-'}%"),
        ])
        _kpi_row(pdf, [
            ("Failed logins 24h", str(s["auth"]["failures_24h"])), ("Blocked IPs", str(s["response"]["blocked_ips"])),
            ("Devices up", f"{s['network']['up']}/{s['network']['total']}"), ("Endpoints at risk", str(s["endpoints"]["high_risk"])),
            ("AD mode", s["directory_mode"]), ("Simulated share", f"{s['simulated_ratio']}%"),
        ])
        for key in ("incidents", "vulnerabilities", "compliance"):
            title, fn = REPORTS[key]
            header, rows = fn(db, days)
            _section(pdf, title)
            _table(pdf, header, rows[:25])
            pdf.ln(3)
    else:
        title, fn = REPORTS[kind]
        pdf.title_text = f"{title} - last {days} days"
        pdf.add_page()
        header, rows = fn(db, days)
        _section(pdf, f"{title} ({len(rows)} records)")
        _table(pdf, header, rows)
    return bytes(pdf.output())
