"""Console operator TOTP MFA (RFC 6238), reusing the Part 1 TOTP implementation."""

from __future__ import annotations

import base64
import secrets
import time
from urllib.parse import quote

from sqlalchemy.orm import Session

from app.core.security import decrypt_secret, encrypt_secret
from app.db.models import AdminUser
from app.models.sentinel import ConsoleMFA
from app.services.mfa_service import _totp_at


def get(db: Session, admin_id: int) -> ConsoleMFA | None:
    return db.query(ConsoleMFA).filter(ConsoleMFA.admin_id == admin_id).first()


def is_enabled(db: Session, admin_id: int) -> bool:
    rec = get(db, admin_id)
    return bool(rec and rec.enabled)


def begin_setup(db: Session, admin: AdminUser) -> dict:
    rec = get(db, admin.id)
    if rec and rec.enabled:
        raise ValueError("MFA is already enabled. Disable it first to re-enrol.")
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    if not rec:
        rec = ConsoleMFA(admin_id=admin.id, secret_enc="")
        db.add(rec)
    rec.secret_enc, rec.enabled, rec.last_counter = encrypt_secret(secret), False, 0
    db.commit()
    uri = f"otpauth://totp/{quote('NEXUS SENTINEL')}:{quote(admin.username)}?secret={secret}&issuer={quote('NEXUS SENTINEL')}&period=30&digits=6"
    return {"secret": secret, "otpauth_uri": uri}


def check_code(db: Session, admin_id: int, code: str | None) -> bool:
    rec = get(db, admin_id)
    if not rec or not code:
        return False
    secret = decrypt_secret(rec.secret_enc)
    code = code.strip().replace(" ", "")
    now = int(time.time()) // 30
    for counter in (now - 1, now, now + 1):
        if counter > rec.last_counter and secrets.compare_digest(_totp_at(secret, counter), code):
            rec.last_counter = counter  # a code can only be used once
            db.commit()
            return True
    return False


def enable(db: Session, admin_id: int, code: str) -> None:
    rec = get(db, admin_id)
    if not rec:
        raise ValueError("Start MFA setup first.")
    if not check_code(db, admin_id, code):
        raise ValueError("Invalid authenticator code.")
    rec.enabled = True
    db.commit()


def disable(db: Session, admin_id: int) -> None:
    rec = get(db, admin_id)
    if rec:
        db.delete(rec)
        db.commit()
