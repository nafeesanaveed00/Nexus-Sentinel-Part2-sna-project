"""Controlled automated incident response.

Every action follows proposed -> approved -> executed (-> rolled_back), or proposed -> rejected.
Guard rails:
* Nothing executes without an approval step (a human, or the auto-response policy when an
  administrator has explicitly switched it on in Sentinel settings; only ``block_ip`` is eligible).
* Loopback addresses, the approver's own account and the last active Enterprise Administrator
  are protected.
* Actions derived from simulated incidents never touch real accounts: they are executed as a
  dry run and say so in their result.
* Network containment is never pushed to devices. ``generate_acl`` produces Cisco IOS commands
  for an engineer to review and paste into Packet Tracer / the router.
"""

from __future__ import annotations

import ipaddress
import json
from datetime import timedelta
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.core.rbac import ROLE_ADMIN
from app.db.models import AdminSession, AdminUser
from app.models.sentinel import BlockedIP, EndpointPosture, Incident, ResponseAction
from app.services.incidents import add_note
from app.services.sentinel_core import emit_event, get_settings, iso, utcnow

ACTION_TYPES: dict[str, dict[str, Any]] = {
    "block_ip": {"label": "Block source IP", "reversible": True, "target": "IPv4/IPv6 address"},
    "revoke_sessions": {"label": "Revoke console sessions", "reversible": False, "target": "console username"},
    "lock_console_account": {"label": "Disable console account", "reversible": True, "target": "console username"},
    "disable_ad_user": {"label": "Disable Active Directory user", "reversible": True, "target": "AD sAMAccountName"},
    "isolate_endpoint": {"label": "Isolate endpoint", "reversible": True, "target": "endpoint hostname"},
    "generate_acl": {"label": "Generate Cisco containment ACL", "reversible": False, "target": "IP address or CIDR"},
}


class ResponseError(ValueError):
    pass


def serialize_action(a: ResponseAction) -> dict[str, Any]:
    try:
        params = json.loads(a.parameters_json or "{}")
    except ValueError:
        params = {}
    return {
        "id": a.id,
        "incident_id": a.incident_id,
        "action_type": a.action_type,
        "action_label": ACTION_TYPES.get(a.action_type, {}).get("label", a.action_type),
        "target": a.target,
        "parameters": params,
        "rationale": a.rationale,
        "status": a.status,
        "requested_by": a.requested_by,
        "approved_by": a.approved_by,
        "executed_at": iso(a.executed_at),
        "result": a.result,
        "reversible": a.reversible,
        "automated": a.automated,
        "is_simulated": a.is_simulated,
        "created_at": iso(a.created_at),
    }


def propose_action(
    db: Session,
    *,
    action_type: str,
    target: str,
    requested_by: str,
    parameters: Optional[dict[str, Any]] = None,
    rationale: str = "",
    incident_id: Optional[int] = None,
    automated: bool = False,
    is_simulated: Optional[bool] = None,
) -> ResponseAction:
    if action_type not in ACTION_TYPES:
        raise ResponseError(f"Unknown action type '{action_type}'.")
    target = (target or "").strip()
    if not target:
        raise ResponseError("A target is required.")
    if action_type in ("block_ip",):
        try:
            ipaddress.ip_address(target)
        except ValueError as exc:
            raise ResponseError("block_ip needs a single valid IP address.") from exc
    if action_type == "generate_acl":
        try:
            ipaddress.ip_network(target, strict=False)
        except ValueError as exc:
            raise ResponseError("generate_acl needs an IP address or CIDR network.") from exc
    incident = db.get(Incident, incident_id) if incident_id else None
    if incident_id and not incident:
        raise ResponseError("Incident not found.")
    simulated = is_simulated if is_simulated is not None else bool(incident and incident.is_simulated)
    action = ResponseAction(
        incident_id=incident_id,
        action_type=action_type,
        target=target[:160],
        parameters_json=json.dumps(parameters or {}),
        rationale=rationale,
        status="proposed",
        requested_by=requested_by,
        reversible=ACTION_TYPES[action_type]["reversible"],
        automated=automated,
        is_simulated=simulated,
    )
    db.add(action)
    db.commit()
    db.refresh(action)
    if incident_id:
        add_note(db, incident_id, requested_by, f"Proposed response: {ACTION_TYPES[action_type]['label']} → {action.target}.", kind="action")
    emit_event(
        db,
        source="response",
        category="policy",
        event_type="RESPONSE_PROPOSED",
        severity="info",
        message=f"Response proposed: {ACTION_TYPES[action_type]['label']} on {action.target}",
        username=requested_by,
        target=action.target,
        details={"action_id": action.id},
        is_simulated=simulated,
    )
    return action


def reject_action(db: Session, action_id: int, actor: str, reason: str = "") -> ResponseAction:
    action = db.get(ResponseAction, action_id)
    if not action:
        raise ResponseError("Response action not found.")
    if action.status != "proposed":
        raise ResponseError(f"Only proposed actions can be rejected (current: {action.status}).")
    action.status = "rejected"
    action.approved_by = actor
    action.result = f"Rejected by {actor}. {reason}".strip()
    db.commit()
    if action.incident_id:
        add_note(db, action.incident_id, actor, f"Rejected response #{action.id} ({action.action_type}). {reason}".strip(), kind="action")
    return action


def approve_and_execute(db: Session, action_id: int, approver: str, automated: bool = False) -> ResponseAction:
    action = db.get(ResponseAction, action_id)
    if not action:
        raise ResponseError("Response action not found.")
    if action.status != "proposed":
        raise ResponseError(f"Action is already {action.status}.")
    settings = get_settings(db)
    if automated and action.action_type != "block_ip":
        raise ResponseError("Only IP blocking may be executed automatically.")
    if not automated and settings.require_two_person_approval and approver == action.requested_by:
        raise ResponseError("Two-person rule is enabled: a different operator must approve this action.")

    action.status = "approved"
    action.approved_by = approver
    db.commit()
    try:
        result = _execute(db, action, approver)
        action.status = "executed"
        action.result = result
    except ResponseError as exc:
        action.status = "failed"
        action.result = str(exc)
    action.executed_at = utcnow()
    db.commit()
    db.refresh(action)

    if action.incident_id:
        add_note(db, action.incident_id, approver, f"Response #{action.id} {action.status}: {action.result}", kind="action")
        inc = db.get(Incident, action.incident_id)
        if inc and action.status == "executed" and inc.status in ("open", "investigating") and action.action_type != "generate_acl":
            inc.status = "contained"
            db.commit()
            add_note(db, inc.id, "sentinel", "Incident marked contained after successful response action.", kind="status")
    emit_event(
        db,
        source="response",
        category="policy",
        event_type="RESPONSE_EXECUTED" if action.status == "executed" else "RESPONSE_FAILED",
        severity="medium" if action.status == "executed" else "high",
        message=f"{ACTION_TYPES[action.action_type]['label']} on {action.target}: {action.result}",
        username=approver,
        target=action.target,
        details={"action_id": action.id, "automated": automated},
        is_simulated=action.is_simulated,
    )
    return action


def rollback_action(db: Session, action_id: int, actor: str) -> ResponseAction:
    action = db.get(ResponseAction, action_id)
    if not action:
        raise ResponseError("Response action not found.")
    if action.status != "executed" or not action.reversible:
        raise ResponseError("Only executed, reversible actions can be rolled back.")
    t = action.action_type
    if t == "block_ip":
        for row in db.query(BlockedIP).filter(BlockedIP.ip_address == action.target, BlockedIP.active.is_(True)).all():
            row.active = False
        msg = f"Unblocked {action.target}."
    elif t == "lock_console_account":
        admin = db.query(AdminUser).filter(AdminUser.username.ilike(action.target)).first()
        if admin and not action.is_simulated:
            admin.is_active = True
        msg = f"Console account '{action.target}' re-enabled." + (" (dry run)" if action.is_simulated else "")
    elif t == "disable_ad_user":
        if not action.is_simulated:
            from app.services.directory_service import DirectoryService

            try:
                DirectoryService(db).set_user_enabled(action.target, True)
            except Exception as exc:  # noqa: BLE001 - surface directory errors to operator
                raise ResponseError(f"Directory rollback failed: {exc}") from exc
        msg = f"AD user '{action.target}' re-enabled." + (" (dry run)" if action.is_simulated else "")
    elif t == "isolate_endpoint":
        ep = db.query(EndpointPosture).filter(EndpointPosture.hostname == action.target).first()
        if ep:
            ep.isolated = False
        msg = f"Endpoint '{action.target}' released from isolation."
    else:
        raise ResponseError("This action cannot be rolled back.")
    action.status = "rolled_back"
    action.result = (action.result + f" | Rolled back by {actor}: {msg}").strip(" |")
    db.commit()
    if action.incident_id:
        add_note(db, action.incident_id, actor, f"Rolled back response #{action.id}: {msg}", kind="action")
    emit_event(db, source="response", category="policy", event_type="RESPONSE_ROLLED_BACK", severity="info",
               message=msg, username=actor, target=action.target, is_simulated=action.is_simulated)
    return action


def _execute(db: Session, action: ResponseAction, approver: str) -> str:
    params = json.loads(action.parameters_json or "{}")
    t = action.action_type
    dry = action.is_simulated

    if t == "block_ip":
        from app.services.detection import is_protected_ip

        if is_protected_ip(action.target):
            raise ResponseError("Refused: loopback addresses are protected to prevent console lock-out.")
        minutes = int(params.get("minutes") or get_settings(db).auto_block_minutes)
        db.add(BlockedIP(
            ip_address=action.target,
            reason=action.rationale or f"Response action #{action.id}",
            created_by=approver,
            expires_at=utcnow() + timedelta(minutes=minutes) if minutes > 0 else None,
            is_simulated=action.is_simulated,
        ))
        db.commit()
        return f"{action.target} blocked from the SENTINEL console/API for {minutes} min." if minutes > 0 else f"{action.target} blocked permanently."

    if t == "revoke_sessions":
        admin = db.query(AdminUser).filter(AdminUser.username.ilike(action.target)).first()
        if dry:
            return f"Dry run (simulated incident): would revoke all sessions of '{action.target}'."
        if not admin:
            raise ResponseError(f"No console operator named '{action.target}'.")
        n = 0
        for s in db.query(AdminSession).filter(AdminSession.admin_id == admin.id, AdminSession.revoked.is_(False)).all():
            s.revoked = True
            n += 1
        db.commit()
        return f"Revoked {n} active session(s) for '{admin.username}'."

    if t == "lock_console_account":
        if dry:
            return f"Dry run (simulated incident): would disable console account '{action.target}'."
        admin = db.query(AdminUser).filter(AdminUser.username.ilike(action.target)).first()
        if not admin:
            raise ResponseError(f"No console operator named '{action.target}'.")
        if admin.username.lower() == approver.lower():
            raise ResponseError("Refused: you cannot disable your own account.")
        if admin.role == ROLE_ADMIN:
            others = db.query(AdminUser).filter(AdminUser.role == ROLE_ADMIN, AdminUser.is_active.is_(True), AdminUser.id != admin.id).count()
            if others == 0:
                raise ResponseError("Refused: this is the last active Enterprise Administrator.")
        admin.is_active = False
        for s in db.query(AdminSession).filter(AdminSession.admin_id == admin.id, AdminSession.revoked.is_(False)).all():
            s.revoked = True
        db.commit()
        return f"Console account '{admin.username}' disabled and its sessions revoked."

    if t == "disable_ad_user":
        if dry:
            return f"Dry run (simulated incident): would disable AD user '{action.target}'."
        from app.services.directory_service import DirectoryService

        try:
            svc = DirectoryService(db)
            svc.set_user_enabled(action.target, False)
            return f"AD user '{action.target}' disabled ({svc.mode} directory)."
        except Exception as exc:  # noqa: BLE001
            raise ResponseError(f"Directory operation failed: {exc}") from exc

    if t == "isolate_endpoint":
        ep = db.query(EndpointPosture).filter(EndpointPosture.hostname == action.target).first()
        if not ep:
            raise ResponseError(f"Endpoint '{action.target}' has never reported to SENTINEL.")
        ep.isolated = True
        msg = f"Endpoint '{ep.hostname}' flagged isolated in SENTINEL."
        if not ep.is_simulated:
            from app.models.device import RegisteredDevice

            dev = db.query(RegisteredDevice).filter(RegisteredDevice.device_name.ilike(ep.hostname)).first()
            if dev:
                dev.trust_status = "revoked"
                dev.registration_status = "revoked"
                msg += " Zero Trust device trust revoked."
        db.commit()
        return msg + " Apply the generated ACL on the network to enforce isolation."

    if t == "generate_acl":
        return generate_containment_acl(action.target, action.id)

    raise ResponseError(f"Unsupported action '{t}'.")


def generate_containment_acl(target: str, ref: int | str) -> str:
    net = ipaddress.ip_network(target, strict=False)
    if net.num_addresses == 1:
        match = f"host {net.network_address}"
    else:
        wildcard = ipaddress.IPv4Address(int(net.hostmask)) if net.version == 4 else net.hostmask
        match = f"{net.network_address} {wildcard}"
    name = f"SENTINEL_CONTAIN_{ref}"
    lines = [
        "! NEXUS SENTINEL generated containment ACL - review before applying (NOT pushed automatically)",
        "configure terminal",
        f"ip access-list extended {name}",
        f" remark Contain {target} (response action #{ref})",
        f" deny ip {match} any log",
        f" deny ip any {match} log",
        " permit ip any any",
        "exit",
        "! Inbound direction is unused in the Part 1 lab (existing ACLs are bound 'out'), so no binding is replaced.",
    ]
    for sub in ("10", "20", "30", "99"):
        lines += [f"interface GigabitEthernet0/0.{sub}", f" ip access-group {name} in"]
    lines += [
        "end",
        "write memory",
    ]
    return "\n".join(lines)
