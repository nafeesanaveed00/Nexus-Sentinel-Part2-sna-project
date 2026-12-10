"""NEXUS SENTINEL (Part 2) SQLAlchemy models.

Every table that can hold generated demo data carries an ``is_simulated`` flag so the
UI and reports can always tell simulated drills apart from events that really happened.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


def utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class SentinelSettings(Base):
    """Singleton row with detection thresholds and automated-response guard rails."""

    __tablename__ = "sentinel_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    lockout_threshold: Mapped[int] = mapped_column(Integer, default=5)
    lockout_window_mins: Mapped[int] = mapped_column(Integer, default=15)
    lockout_duration_mins: Mapped[int] = mapped_column(Integer, default=15)
    bruteforce_ip_threshold: Mapped[int] = mapped_column(Integer, default=8)
    spray_user_threshold: Mapped[int] = mapped_column(Integer, default=4)
    business_hours_start: Mapped[int] = mapped_column(Integer, default=7)  # UTC hour
    business_hours_end: Mapped[int] = mapped_column(Integer, default=20)
    auto_response_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    auto_block_minutes: Mapped[int] = mapped_column(Integer, default=30)
    require_two_person_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive, onupdate=utcnow_naive)


class SecurityEvent(Base):
    """Normalised security event stream (SIEM-style)."""

    __tablename__ = "sentinel_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive, index=True)
    source: Mapped[str] = mapped_column(String(40), index=True)  # console_auth, detection, netmon, endpoint, vuln, backup, response, simulation
    category: Mapped[str] = mapped_column(String(40), index=True)  # authentication, network, endpoint, policy, system
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), default="info", index=True)  # info, low, medium, high, critical
    message: Mapped[str] = mapped_column(Text)
    username: Mapped[str] = mapped_column(String(64), default="", index=True)
    source_ip: Mapped[str] = mapped_column(String(64), default="", index=True)
    target: Mapped[str] = mapped_column(String(160), default="")
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, index=True)


class Incident(Base):
    __tablename__ = "sentinel_incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    reference: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(48), default="general")  # brute_force, suspicious_login, malware, lateral_movement, policy_violation, vulnerability, general
    severity: Mapped[str] = mapped_column(String(16), default="medium", index=True)
    status: Mapped[str] = mapped_column(String(24), default="open", index=True)  # open, investigating, contained, resolved, closed
    assignee: Mapped[str] = mapped_column(String(64), default="")
    source_alert_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("security_alerts.id", ondelete="SET NULL"), nullable=True)
    affected_username: Mapped[str] = mapped_column(String(64), default="")
    affected_ip: Mapped[str] = mapped_column(String(64), default="")
    affected_asset: Mapped[str] = mapped_column(String(160), default="")
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_by: Mapped[str] = mapped_column(String(64), default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive, onupdate=utcnow_naive)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class IncidentNote(Base):
    """Incident timeline entry (status changes, analyst notes, response actions)."""

    __tablename__ = "sentinel_incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(Integer, ForeignKey("sentinel_incidents.id", ondelete="CASCADE"), index=True)
    author: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(24), default="note")  # note, status, action, system
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive)


class ResponseAction(Base):
    """A controlled response action. Lifecycle: proposed -> approved -> executed (-> rolled_back) or rejected."""

    __tablename__ = "sentinel_response_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("sentinel_incidents.id", ondelete="SET NULL"), nullable=True, index=True)
    action_type: Mapped[str] = mapped_column(String(40))
    target: Mapped[str] = mapped_column(String(160))
    parameters_json: Mapped[str] = mapped_column(Text, default="{}")
    rationale: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="proposed", index=True)
    requested_by: Mapped[str] = mapped_column(String(64))
    approved_by: Mapped[str] = mapped_column(String(64), default="")
    executed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    result: Mapped[str] = mapped_column(Text, default="")
    reversible: Mapped[bool] = mapped_column(Boolean, default=False)
    automated: Mapped[bool] = mapped_column(Boolean, default=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive, index=True)


class BlockedIP(Base):
    __tablename__ = "sentinel_blocked_ips"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_address: Mapped[str] = mapped_column(String(64), index=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(64), default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False)


class ConsoleLockout(Base):
    """Temporary console account lockouts triggered by repeated failed sign-ins."""

    __tablename__ = "sentinel_console_lockouts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), index=True)
    locked_until: Mapped[datetime] = mapped_column(DateTime)
    reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive)
    cleared: Mapped[bool] = mapped_column(Boolean, default=False)


class NetworkDevice(Base):
    __tablename__ = "sentinel_network_devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    node_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    device_type: Mapped[str] = mapped_column(String(32))  # router, switch, server, firewall, workstation, domain_controller, host
    model: Mapped[str] = mapped_column(String(120), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    vlan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    check_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    monitor_mode: Mapped[str] = mapped_column(String(16), default="simulated")  # live (real TCP probe) or simulated (Packet Tracer model)
    status: Mapped[str] = mapped_column(String(16), default="unknown")  # up, degraded, down, unknown
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    cpu_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    mem_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_checked: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive)


class DeviceHealthSample(Base):
    __tablename__ = "sentinel_device_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[int] = mapped_column(Integer, ForeignKey("sentinel_network_devices.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(16))
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive, index=True)


class EndpointPosture(Base):
    """Endpoint security posture report. ``source`` is 'agent' for real reports from scripts/endpoint-agent.sh."""

    __tablename__ = "sentinel_endpoint_posture"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    hostname: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    os_name: Mapped[str] = mapped_column(String(120), default="")
    os_version: Mapped[str] = mapped_column(String(120), default="")
    kernel: Mapped[str] = mapped_column(String(120), default="")
    department: Mapped[str] = mapped_column(String(100), default="")
    firewall_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    antivirus_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    disk_encrypted: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    auto_updates_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    pending_updates: Mapped[int | None] = mapped_column(Integer, nullable=True)
    security_updates: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ssh_root_login: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    listening_ports_json: Mapped[str] = mapped_column(Text, default="[]")
    threats_detected: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_level: Mapped[str] = mapped_column(String(16), default="unknown")
    isolated: Mapped[bool] = mapped_column(Boolean, default=False)
    source: Mapped[str] = mapped_column(String(16), default="agent")  # agent | simulated
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    last_report_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive)


class Vulnerability(Base):
    __tablename__ = "sentinel_vulnerabilities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    fingerprint: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    asset: Mapped[str] = mapped_column(String(160), index=True)
    category: Mapped[str] = mapped_column(String(40), default="configuration")  # configuration, network_exposure, identity, endpoint
    severity: Mapped[str] = mapped_column(String(16), index=True)
    cvss: Mapped[float] = mapped_column(Float, default=0.0)
    remediation: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)  # open, accepted, remediated
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive)
    is_simulated: Mapped[bool] = mapped_column(Boolean, default=False)


class ScanRun(Base):
    __tablename__ = "sentinel_scan_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_type: Mapped[str] = mapped_column(String(32))  # configuration, port_scan
    target: Mapped[str] = mapped_column(String(160))
    started_by: Mapped[str] = mapped_column(String(64))
    findings: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive, index=True)


class ComplianceSnapshot(Base):
    __tablename__ = "sentinel_compliance_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    score: Mapped[float] = mapped_column(Float)
    passed: Mapped[int] = mapped_column(Integer)
    failed: Mapped[int] = mapped_column(Integer)
    results_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive, index=True)


class ConsoleMFA(Base):
    """TOTP second factor for console operators (separate from Part 1's AD-user MFA)."""

    __tablename__ = "sentinel_console_mfa"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    admin_id: Mapped[int] = mapped_column(Integer, ForeignKey("admin_users.id", ondelete="CASCADE"), unique=True, index=True)
    secret_enc: Mapped[str] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    last_counter: Mapped[int] = mapped_column(Integer, default=0)  # replay protection
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow_naive)
