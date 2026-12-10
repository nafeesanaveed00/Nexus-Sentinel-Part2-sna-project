"""Authentication & First-Time Administrator Setup Router."""

from __future__ import annotations

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.rbac import permissions_for
from app.core.security import (
    client_ip,
    create_access_token,
    get_current_admin,
    hash_password,
    validate_admin_password_strength,
    verify_password,
)
from app.db.database import get_db
from app.db.models import AdminSession, AdminUser
from app.schemas import (
    AdminProfile,
    AdminSetupRequest,
    ChangeAdminPasswordRequest,
    GenericActionResponse,
    LoginRequest,
    LoginResponse,
    SetupStatusResponse,
)
from app.services.audit import record_activity
from app.services import console_mfa
from app.services.detection import active_lockout, process_auth_attempt
from app.services.directory_service import get_or_create_ad_config

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.get("/setup-status", response_model=SetupStatusResponse)
def get_setup_status(db: Session = Depends(get_db)):
    cfg = get_or_create_ad_config(db)
    has_admin = db.query(AdminUser).count() > 0
    return SetupStatusResponse(initialized=has_admin, directory_mode=cfg.directory_mode)


@router.post("/setup", response_model=LoginResponse, status_code=status.HTTP_201_CREATED)
def setup_first_admin(payload: AdminSetupRequest, request: Request, db: Session = Depends(get_db)):
    if db.query(AdminUser).count() > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="System administrator is already initialized. Please sign in.",
        )

    pwd_errors = validate_admin_password_strength(payload.password)
    if pwd_errors:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(pwd_errors))

    admin = AdminUser(
        username=payload.username.strip(),
        full_name=payload.full_name.strip(),
        email=payload.email.lower(),
        role="Enterprise Administrator",
        password_hash=hash_password(payload.password),
        is_active=True,
        last_login=datetime.now(timezone.utc).replace(tzinfo=None),
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)

    cfg = get_or_create_ad_config(db)
    token, expires_at, _ = create_access_token(admin, db, request)
    record_activity(
        db,
        actor_username=admin.username,
        action="ADMIN_INITIAL_SETUP",
        target_type="AdminUser",
        target_name=admin.username,
        mode=cfg.directory_mode,
        details="Initialized root NEXUS SENTINEL administrator account.",
        request=request,
    )
    return LoginResponse(
        access_token=token,
        expires_at=expires_at,
        admin=AdminProfile(
            id=admin.id,
            username=admin.username,
            full_name=admin.full_name,
            email=admin.email,
            role=admin.role,
            last_login=admin.last_login,
        ),
    )


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    cfg = get_or_create_ad_config(db)
    if db.query(AdminUser).count() == 0:
        raise HTTPException(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            detail="No administrator exists yet. Complete first-time setup first.",
        )

    ip = client_ip(request)
    ua = request.headers.get("user-agent", "")
    attempted = payload.username.strip() or "unknown"

    # NEXUS SENTINEL: enforce an active temporary lockout before checking the password.
    lock = active_lockout(db, attempted)
    if lock:
        process_auth_attempt(db, username=attempted, source_ip=ip, success=False, user_agent=ua,
                             failure_reason="attempt during active lockout")
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail=f"Account temporarily locked after repeated failed sign-ins. Try again after {lock.locked_until.strftime('%H:%M')} UTC.",
        )

    admin = db.query(AdminUser).filter(AdminUser.username.ilike(attempted)).first()
    if not admin or not verify_password(payload.password, admin.password_hash):
        record_activity(
            db,
            actor_username=attempted,
            action="LOGIN_FAILED",
            target_type="Session",
            target_name=attempted,
            status="failure",
            mode=cfg.directory_mode,
            details="Invalid username or password.",
            request=request,
        )
        process_auth_attempt(db, username=attempted, source_ip=ip, success=False, user_agent=ua,
                             failure_reason="unknown user" if not admin else "invalid password")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid administrator credentials.")

    if not admin.is_active:
        process_auth_attempt(db, username=attempted, source_ip=ip, success=False, user_agent=ua, failure_reason="account disabled")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator account is disabled.")

    if console_mfa.is_enabled(db, admin.id):
        if not payload.totp_code:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA_REQUIRED: enter the 6-digit code from your authenticator app.")
        if not console_mfa.check_code(db, admin.id, payload.totp_code):
            process_auth_attempt(db, username=attempted, source_ip=ip, success=False, user_agent=ua, failure_reason="invalid MFA code")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA_REQUIRED: invalid or reused authenticator code.")

    process_auth_attempt(db, username=admin.username, source_ip=ip, success=True, user_agent=ua,
                         method="console_login+totp" if console_mfa.is_enabled(db, admin.id) else "console_login")

    admin.last_login = datetime.now(timezone.utc).replace(tzinfo=None)
    db.commit()

    token, expires_at, _ = create_access_token(admin, db, request)
    record_activity(
        db,
        actor_username=admin.username,
        action="LOGIN_SUCCESS",
        target_type="Session",
        target_name=admin.username,
        mode=cfg.directory_mode,
        details="Administrator signed in.",
        request=request,
    )
    return LoginResponse(
        access_token=token,
        expires_at=expires_at,
        admin=AdminProfile(
            id=admin.id,
            username=admin.username,
            full_name=admin.full_name,
            email=admin.email,
            role=admin.role,
            last_login=admin.last_login,
        ),
    )


@router.post("/logout", response_model=GenericActionResponse)
def logout(
    request: Request,
    auth: tuple[AdminUser, AdminSession] = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    admin, session = auth
    session.revoked = True
    db.commit()
    cfg = get_or_create_ad_config(db)
    record_activity(
        db,
        actor_username=admin.username,
        action="LOGOUT",
        target_type="Session",
        target_name=admin.username,
        mode=cfg.directory_mode,
        details="Administrator signed out and revoked session token.",
        request=request,
    )
    return GenericActionResponse(ok=True, message="Signed out successfully.")


@router.get("/me", response_model=dict)
def get_me(auth: tuple[AdminUser, AdminSession] = Depends(get_current_admin)):
    admin, session = auth
    return {
        "admin": AdminProfile(
            id=admin.id,
            username=admin.username,
            full_name=admin.full_name,
            email=admin.email,
            role=admin.role,
            last_login=admin.last_login,
        ),
        "expires_at": session.expires_at.replace(tzinfo=timezone.utc).isoformat(),
        "permissions": sorted(permissions_for(admin.role)),
    }


@router.post("/change-password", response_model=GenericActionResponse)
def change_admin_password(
    payload: ChangeAdminPasswordRequest,
    request: Request,
    auth: tuple[AdminUser, AdminSession] = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    admin, _ = auth
    if not verify_password(payload.current_password, admin.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect.")
    pwd_errors = validate_admin_password_strength(payload.new_password)
    if pwd_errors:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(pwd_errors))
    admin.password_hash = hash_password(payload.new_password)
    db.commit()
    cfg = get_or_create_ad_config(db)
    record_activity(
        db,
        actor_username=admin.username,
        action="ADMIN_PASSWORD_CHANGED",
        target_type="AdminUser",
        target_name=admin.username,
        mode=cfg.directory_mode,
        request=request,
    )
    return GenericActionResponse(ok=True, message="Administrator password updated successfully.")


# --- Console operator MFA (Part 2) -------------------------------------------------


class _MfaCode(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class _MfaDisable(BaseModel):
    password: str = Field(min_length=1, max_length=128)


@router.get("/mfa/status")
def console_mfa_status(auth: tuple[AdminUser, AdminSession] = Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    return {"enabled": console_mfa.is_enabled(db, admin.id)}


@router.post("/mfa/setup")
def console_mfa_setup(request: Request, auth: tuple[AdminUser, AdminSession] = Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    try:
        return console_mfa.begin_setup(db, admin)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/mfa/enable", response_model=GenericActionResponse)
def console_mfa_enable(body: _MfaCode, request: Request, auth: tuple[AdminUser, AdminSession] = Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    try:
        console_mfa.enable(db, admin.id, body.code)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_activity(db, actor_username=admin.username, action="CONSOLE_MFA_ENABLED", target_type="AdminUser", target_name=admin.username, request=request)
    return GenericActionResponse(ok=True, message="Two-factor authentication enabled.")


@router.post("/mfa/disable", response_model=GenericActionResponse)
def console_mfa_disable(body: _MfaDisable, request: Request, auth: tuple[AdminUser, AdminSession] = Depends(get_current_admin), db: Session = Depends(get_db)):
    admin, _ = auth
    if not verify_password(body.password, admin.password_hash):
        raise HTTPException(status_code=400, detail="Password is incorrect.")
    console_mfa.disable(db, admin.id)
    record_activity(db, actor_username=admin.username, action="CONSOLE_MFA_DISABLED", target_type="AdminUser", target_name=admin.username, request=request)
    return GenericActionResponse(ok=True, message="Two-factor authentication disabled.")
