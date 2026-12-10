"""Role-based access control for NEXUS SENTINEL console operators.

Two enforcement points:
* ``RBACMiddleware`` guards every state-changing request (POST/PUT/PATCH/DELETE) under /api,
  including all inherited Part 1 routes, by mapping the path prefix to a permission.
* ``require_permission(...)`` is a FastAPI dependency for endpoints that need a specific
  permission even for reads (e.g. backup downloads, operator management).
"""

from __future__ import annotations

from typing import Callable

import jwt
from fastapi import Depends, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.core.config import get_jwt_secret
from app.db.database import SessionLocal
from app.db.models import AdminSession, AdminUser

ROLE_ADMIN = "Enterprise Administrator"
ROLE_SEC_MANAGER = "Security Manager"
ROLE_ANALYST = "Security Analyst"
ROLE_NETOPS = "Network Operator"
ROLE_AUDITOR = "Auditor"

ALL_PERMISSIONS = [
    "directory:write",
    "zerotrust:write",
    "soc:write",
    "response:propose",
    "response:approve",
    "network:write",
    "vuln:write",
    "compliance:write",
    "backup:manage",
    "rbac:manage",
    "settings:write",
    "simulation:run",
]

ROLE_PERMISSIONS: dict[str, set[str]] = {
    ROLE_ADMIN: set(ALL_PERMISSIONS),
    ROLE_SEC_MANAGER: {
        "zerotrust:write", "soc:write", "response:propose", "response:approve",
        "vuln:write", "compliance:write", "simulation:run",
    },
    ROLE_ANALYST: {"soc:write", "response:propose", "vuln:write", "simulation:run"},
    ROLE_NETOPS: {"network:write", "response:propose"},
    ROLE_AUDITOR: set(),
}

ROLE_DESCRIPTIONS = {
    ROLE_ADMIN: "Full control of directory, security, network, backups and operator accounts.",
    ROLE_SEC_MANAGER: "Runs the SOC: manages incidents, approves response actions and compliance work.",
    ROLE_ANALYST: "Triages alerts and incidents, runs scans and proposes (but cannot approve) response actions.",
    ROLE_NETOPS: "Manages network monitoring targets and topology; can propose network containment.",
    ROLE_AUDITOR: "Read-only access to every dashboard, log and report.",
}

# Longest prefix wins. Paths not listed fall back to "settings:write" for safety.
WRITE_PREFIX_PERMISSIONS: list[tuple[str, str]] = [
    ("/api/auth/", ""),  # login/logout/change-password handled by the auth router itself
    ("/api/users", "directory:write"),
    ("/api/departments", "directory:write"),
    ("/api/groups", "directory:write"),
    ("/api/computers", "directory:write"),
    ("/api/security", "directory:write"),
    ("/api/settings", "settings:write"),
    ("/api/zero-trust", "zerotrust:write"),
    ("/api/devices", "zerotrust:write"),
    ("/api/mfa", "zerotrust:write"),
    ("/api/sentinel/incidents", "soc:write"),
    ("/api/sentinel/events", "soc:write"),
    ("/api/sentinel/alerts", "soc:write"),
    ("/api/sentinel/blocked-ips", "response:approve"),
    ("/api/sentinel/lockouts", "soc:write"),
    ("/api/sentinel/response/actions", "response:propose"),
    ("/api/sentinel/network", "network:write"),
    ("/api/sentinel/network/poll", ""),  # read-only refresh, any operator
    ("/api/sentinel/endpoints/report", ""),  # agent key authenticated
    ("/api/sentinel/endpoints", "soc:write"),
    ("/api/sentinel/vulnerabilities", "vuln:write"),
    ("/api/sentinel/compliance", "compliance:write"),
    ("/api/sentinel/ad-health", ""),
    ("/api/sentinel/backups", "backup:manage"),
    ("/api/sentinel/operators", "rbac:manage"),
    ("/api/sentinel/settings", "settings:write"),
    ("/api/sentinel/simulation", "simulation:run"),
    ("/api/sentinel/reports", ""),
]


def permissions_for(role: str) -> set[str]:
    return ROLE_PERMISSIONS.get(role, set())


def has_permission(role: str, permission: str) -> bool:
    return not permission or permission in permissions_for(role)


def required_write_permission(path: str) -> str:
    best = None
    for prefix, perm in WRITE_PREFIX_PERMISSIONS:
        if path.startswith(prefix) and (best is None or len(prefix) > len(best[0])):
            best = (prefix, perm)
    return best[1] if best else "settings:write"


def _role_from_request(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        return None
    try:
        payload = jwt.decode(header[7:], get_jwt_secret(), algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return None
    db = SessionLocal()
    try:
        session = db.query(AdminSession).filter(AdminSession.jti == payload.get("jti")).first()
        if not session or session.revoked:
            return None
        admin = db.query(AdminUser).filter(AdminUser.id == int(payload.get("sub", 0))).first()
        return admin.role if admin and admin.is_active else None
    finally:
        db.close()


class RBACMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Callable):
        path = request.url.path
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and path.startswith("/api/"):
            perm = required_write_permission(path)
            if perm:
                role = _role_from_request(request)
                # Unauthenticated requests fall through so the route returns its normal 401.
                if role is not None and not has_permission(role, perm):
                    return JSONResponse(
                        status_code=status.HTTP_403_FORBIDDEN,
                        content={"detail": f"Your role '{role}' lacks the '{perm}' permission required for this action."},
                    )
        return await call_next(request)


def require_permission(permission: str):
    from app.core.security import get_current_admin

    def _dep(auth: tuple[AdminUser, AdminSession] = Depends(get_current_admin)):
        admin, _ = auth
        if not has_permission(admin.role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Your role '{admin.role}' lacks the '{permission}' permission.",
            )
        return auth

    return _dep
