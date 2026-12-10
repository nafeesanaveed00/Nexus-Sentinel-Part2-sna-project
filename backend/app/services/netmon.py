"""Network device monitoring and topology.

Two monitoring modes, always labelled in the API and UI:
* ``live``      - real probes from the SENTINEL host: ICMP echo via the system ``ping`` binary,
                  or a TCP connect when a check port is set.
* ``simulated`` - Cisco Packet Tracer lab devices. Packet Tracer is not bridged to the VM, so their
                  health is modelled (stable baseline plus noise). They are never presented as real.
"""

from __future__ import annotations

import hashlib
import random
import re
import shutil
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.models.sentinel import DeviceHealthSample, NetworkDevice
from app.services.cisco_lab import get_cisco_lab_blueprint
from app.services.sentinel_core import emit_event, iso, utcnow

# Packet Tracer lab model (positions are percentages of the topology canvas)
LAB_NODES = [
    {"node_id": "R1", "name": "HQ-Core-R1", "device_type": "router", "model": "Cisco ISR4321", "ip": "192.168.99.1", "vlan": 99, "x": 50, "y": 14},
    {"node_id": "SW1", "name": "HQ-Access-SW1", "device_type": "switch", "model": "Cisco 2960-24TT", "ip": "192.168.99.2", "vlan": 99, "x": 50, "y": 40},
    {"node_id": "SRV-PT", "name": "HQ-Services-PT", "device_type": "server", "model": "Server-PT (DHCP/DNS/HTTP/FTP/Syslog)", "ip": "192.168.99.10", "vlan": 99, "x": 86, "y": 40},
    {"node_id": "PC-IT-1", "name": "IT-PC01", "device_type": "workstation", "model": "PC-PT", "ip": "192.168.10.11", "vlan": 10, "x": 12, "y": 76},
    {"node_id": "PC-IT-2", "name": "IT-PC02", "device_type": "workstation", "model": "PC-PT", "ip": "192.168.10.12", "vlan": 10, "x": 25, "y": 88},
    {"node_id": "PC-HR-1", "name": "HR-PC01", "device_type": "workstation", "model": "PC-PT", "ip": "192.168.20.11", "vlan": 20, "x": 42, "y": 80},
    {"node_id": "PC-HR-2", "name": "HR-PC02", "device_type": "workstation", "model": "PC-PT", "ip": "192.168.20.12", "vlan": 20, "x": 56, "y": 90},
    {"node_id": "PC-FIN-1", "name": "FIN-PC01", "device_type": "workstation", "model": "PC-PT", "ip": "192.168.30.11", "vlan": 30, "x": 74, "y": 80},
    {"node_id": "PC-FIN-2", "name": "FIN-PC02", "device_type": "workstation", "model": "PC-PT", "ip": "192.168.30.12", "vlan": 30, "x": 88, "y": 90},
]
LAB_LINKS = [
    ("R1", "SW1", "802.1Q trunk Gi0/0 ↔ Gi0/1"),
    ("SW1", "SRV-PT", "VLAN 99 access Fa0/24"),
    ("SW1", "PC-IT-1", "VLAN 10"), ("SW1", "PC-IT-2", "VLAN 10"),
    ("SW1", "PC-HR-1", "VLAN 20"), ("SW1", "PC-HR-2", "VLAN 20"),
    ("SW1", "PC-FIN-1", "VLAN 30"), ("SW1", "PC-FIN-2", "VLAN 30"),
]
VLAN_COLORS = {10: "#22D3EE", 20: "#8B5CF6", 30: "#A3E635", 99: "#F59E0B"}


def _default_gateway() -> Optional[str]:
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            parts = line.split()
            if len(parts) > 2 and parts[1] == "00000000":
                gw = int(parts[2], 16)
                return socket.inet_ntoa(gw.to_bytes(4, "little"))
    except OSError:
        pass
    return None


def ensure_devices(db: Session) -> None:
    existing = {d.node_id for d in db.query(NetworkDevice).all()}
    added = False
    for n in LAB_NODES:
        if n["node_id"] not in existing:
            db.add(NetworkDevice(node_id=n["node_id"], name=n["name"], device_type=n["device_type"], model=n["model"],
                                 ip_address=n["ip"], vlan_id=n["vlan"], monitor_mode="simulated"))
            added = True
    if "HOST" not in existing:
        db.add(NetworkDevice(node_id="HOST", name="SENTINEL Host (Ubuntu VM)", device_type="host", model=socket.gethostname(),
                             ip_address="127.0.0.1", monitor_mode="live"))
        added = True
    gw = _default_gateway()
    if gw and "GW" not in existing:
        db.add(NetworkDevice(node_id="GW", name="VMware NAT Gateway", device_type="router", model="VMware virtual gateway",
                             ip_address=gw, monitor_mode="live"))
        added = True
    if "DC1" not in existing:
        from app.services.directory_service import get_or_create_ad_config

        cfg = get_or_create_ad_config(db)
        db.add(NetworkDevice(node_id="DC1", name="Samba AD DC", device_type="domain_controller", model="Samba 4 AD DC",
                             ip_address=cfg.dc_host, check_port=cfg.ldaps_port if cfg.use_ldaps else cfg.ldap_port,
                             monitor_mode="live"))
        added = True
    if added:
        db.commit()


def probe(host: str, port: Optional[int], timeout: float = 1.5) -> tuple[str, Optional[float], str]:
    """Return (status, latency_ms, error). Real network I/O."""
    if not host:
        return "unknown", None, "No address configured."
    if port:
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return "up", round((time.perf_counter() - start) * 1000, 1), ""
        except OSError as exc:
            return "down", None, f"TCP {port}: {exc}"
    ping = shutil.which("ping")
    if not ping:
        return "unknown", None, "ping binary not available"
    try:
        out = subprocess.run([ping, "-c", "1", "-W", str(int(max(1, timeout))), host], capture_output=True, text=True, timeout=timeout + 2)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return "down", None, str(exc)
    if out.returncode == 0:
        m = re.search(r"time[=<]([\d.]+)", out.stdout)
        return "up", float(m.group(1)) if m else None, ""
    return "down", None, (out.stderr or out.stdout).strip().splitlines()[-1] if (out.stderr or out.stdout).strip() else "no reply"


_FORCED_DOWN: set[str] = set()  # simulated devices forced down by the Attack Simulation Lab


def simulate_health(d: NetworkDevice) -> tuple[str, float, float, float]:
    seed = int(hashlib.sha1(d.node_id.encode()).hexdigest()[:6], 16)
    rnd = random.Random(seed + int(time.time() // 30))
    base = {"router": 1.2, "switch": 0.8, "server": 2.4, "workstation": 3.1}.get(d.device_type, 2.0)
    latency = round(base + rnd.random() * base, 2)
    cpu = round(8 + (seed % 25) + rnd.random() * 12, 1)
    mem = round(30 + (seed % 30) + rnd.random() * 8, 1)
    status = "down" if d.node_id in _FORCED_DOWN else ("degraded" if cpu > 60 else "up")
    return status, latency, cpu, mem


def force_simulated_down(node_id: str, down: bool = True) -> None:
    (_FORCED_DOWN.add if down else _FORCED_DOWN.discard)(node_id)


def poll_devices(db: Session) -> list[dict[str, Any]]:
    ensure_devices(db)
    devices = db.query(NetworkDevice).all()
    live = [d for d in devices if d.monitor_mode == "live"]
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = dict(zip([d.id for d in live], pool.map(lambda d: probe(d.ip_address, d.check_port), live)))
    now = utcnow()
    for d in devices:
        prev = d.status
        if d.monitor_mode == "live":
            status, latency, err = results[d.id]
            d.cpu_pct = d.mem_pct = None
        else:
            status, latency, cpu, mem = simulate_health(d)
            d.cpu_pct, d.mem_pct, err = cpu, mem, ""
        d.status, d.latency_ms, d.last_error, d.last_checked = status, latency, err, now
        db.add(DeviceHealthSample(device_id=d.id, status=status, latency_ms=latency, is_simulated=d.monitor_mode != "live"))
        if prev not in ("unknown", status) and (prev == "up" or status == "up"):
            emit_event(
                db, source="netmon", category="network",
                event_type="DEVICE_DOWN" if status == "down" else ("DEVICE_RECOVERED" if status == "up" else "DEVICE_DEGRADED"),
                severity="high" if status == "down" else ("info" if status == "up" else "medium"),
                message=f"{d.name} ({d.ip_address}) is now {status.upper()}" + (f": {err}" if err else ""),
                target=d.name, source_ip=d.ip_address, is_simulated=d.monitor_mode != "live", commit=False,
            )
    db.commit()
    # Keep the sample table bounded
    cutoff = db.query(DeviceHealthSample.id).order_by(DeviceHealthSample.id.desc()).offset(5000).first()
    if cutoff:
        db.query(DeviceHealthSample).filter(DeviceHealthSample.id <= cutoff[0]).delete()
        db.commit()
    return [serialize_device(d) for d in devices]


def serialize_device(d: NetworkDevice) -> dict[str, Any]:
    return {
        "id": d.id, "node_id": d.node_id, "name": d.name, "device_type": d.device_type, "model": d.model,
        "ip_address": d.ip_address, "vlan_id": d.vlan_id, "check_port": d.check_port,
        "monitor_mode": d.monitor_mode, "is_simulated": d.monitor_mode != "live",
        "status": d.status, "latency_ms": d.latency_ms, "cpu_pct": d.cpu_pct, "mem_pct": d.mem_pct,
        "last_checked": iso(d.last_checked), "last_error": d.last_error,
    }


def device_history(db: Session, device_id: int, limit: int = 60) -> list[dict[str, Any]]:
    rows = (db.query(DeviceHealthSample).filter(DeviceHealthSample.device_id == device_id)
            .order_by(DeviceHealthSample.id.desc()).limit(limit).all())
    return [{"t": iso(r.created_at), "status": r.status, "latency_ms": r.latency_ms} for r in reversed(rows)]


def topology(db: Session) -> dict[str, Any]:
    ensure_devices(db)
    by_node = {d.node_id: d for d in db.query(NetworkDevice).all()}
    nodes = []
    for n in LAB_NODES:
        d = by_node.get(n["node_id"])
        nodes.append({**n, "status": d.status if d else "unknown", "latency_ms": d.latency_ms if d else None,
                      "segment": "lab", "is_simulated": True, "color": VLAN_COLORS.get(n["vlan"], "#22D3EE")})
    live_positions = {"GW": (12, 14), "HOST": (12, 40), "DC1": (30, 26)}
    live_nodes = [d for d in by_node.values() if d.monitor_mode == "live"]
    extra_y = 60
    for d in live_nodes:
        x, y = live_positions.get(d.node_id, (6, extra_y))
        if d.node_id not in live_positions:
            extra_y = min(extra_y + 10, 70)
        nodes.append({"node_id": d.node_id, "name": d.name, "device_type": d.device_type, "model": d.model, "ip": d.ip_address,
                      "vlan": None, "x": x, "y": y, "status": d.status, "latency_ms": d.latency_ms, "segment": "vmware",
                      "is_simulated": False, "color": "#FB7185" if d.status == "down" else "#E2E8F0"})
    links = [{"source": a, "target": b, "label": lbl, "segment": "lab"} for a, b, lbl in LAB_LINKS]
    if "GW" in by_node and "HOST" in by_node:
        links.append({"source": "GW", "target": "HOST", "label": "VMware NAT (ens33)", "segment": "vmware"})
    if "DC1" in by_node and "HOST" in by_node:
        links.append({"source": "HOST", "target": "DC1", "label": "LDAP/LDAPS", "segment": "vmware"})
    for d in live_nodes:
        if d.node_id not in ("GW", "HOST", "DC1") and "HOST" in by_node:
            links.append({"source": "HOST", "target": d.node_id, "label": "monitored", "segment": "vmware"})
    bp = get_cisco_lab_blueprint()
    return {
        "nodes": nodes,
        "links": links,
        "vlans": [{**v, "color": VLAN_COLORS.get(v["vlan_id"], "#22D3EE")} for v in bp["vlans"]],
        "acl_rules": bp["acl_rules"],
        "acl_matrix": acl_matrix(),
        "notice": bp["simulation_notice"],
    }


def acl_matrix() -> dict[str, Any]:
    """Inter-VLAN reachability derived from the Part 1 router ACLs (FINANCE_PROTECT_OUT, HR_PROTECT_OUT)."""
    vlans = [10, 20, 30, 99]
    names = {10: "IT", 20: "HR", 30: "Finance", 99: "Servers"}
    deny = {(20, 30): "FINANCE_PROTECT_OUT", (30, 20): "HR_PROTECT_OUT"}
    cells = []
    for src in vlans:
        for dst in vlans:
            if src == dst:
                cells.append({"src": src, "dst": dst, "effect": "local", "acl": "same VLAN (switched)"})
            elif (src, dst) in deny:
                cells.append({"src": src, "dst": dst, "effect": "deny", "acl": deny[(src, dst)]})
            elif dst == 99:
                cells.append({"src": src, "dst": dst, "effect": "allow", "acl": "Server services (DHCP/DNS/HTTP/FTP/Syslog)"})
            else:
                cells.append({"src": src, "dst": dst, "effect": "allow", "acl": "routed (no ACL match)"})
    return {"vlans": [{"id": v, "name": names[v]} for v in vlans], "cells": cells}
