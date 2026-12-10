"""Backup and recovery for the SENTINEL SQLite database.

Backups use SQLite's online backup API (consistent while the app runs) and are stored in
``<data>/backups`` with a JSON sidecar holding the SHA-256 and metadata. The sidecars live on disk
rather than in the database so the catalogue survives a restore to an older snapshot.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from app.core.config import DATA_DIR, DB_PATH
from app.db.database import engine
from app.services.sentinel_core import utcnow

BACKUP_DIR = DATA_DIR / "backups"
NAME_RE = re.compile(r"^sentinel-\d{8}-\d{6}(-\d+)?-[a-z_]+\.db$")


class BackupError(ValueError):
    pass


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _meta_path(p: Path) -> Path:
    return p.with_suffix(".json")


def safe_backup_path(filename: str) -> Path:
    if not NAME_RE.match(filename):
        raise BackupError("Invalid backup file name.")
    p = BACKUP_DIR / filename
    if not p.exists():
        raise BackupError("Backup not found.")
    return p


def create_backup(actor: str, kind: str = "manual", note: str = "") -> dict[str, Any]:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    stamp = utcnow().strftime("%Y%m%d-%H%M%S")
    name = f"sentinel-{stamp}-{kind}.db"
    i = 1
    while (BACKUP_DIR / name).exists():
        name = f"sentinel-{stamp}-{i}-{kind}.db"
        i += 1
    dest = BACKUP_DIR / name
    src = sqlite3.connect(str(DB_PATH))
    dst = sqlite3.connect(str(dest))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    dest.chmod(0o600)
    meta = {"filename": name, "size_bytes": dest.stat().st_size, "sha256": _sha256(dest), "kind": kind, "note": note[:300],
            "created_by": actor, "created_at": utcnow().isoformat(), "last_verified_at": None, "last_verify_ok": None}
    _meta_path(dest).write_text(json.dumps(meta, indent=2))
    return meta


def list_backups() -> list[dict[str, Any]]:
    if not BACKUP_DIR.exists():
        return []
    out = []
    for p in sorted(BACKUP_DIR.glob("sentinel-*.db"), reverse=True):
        mp = _meta_path(p)
        meta = json.loads(mp.read_text()) if mp.exists() else {"filename": p.name, "size_bytes": p.stat().st_size, "sha256": "", "kind": "unknown"}
        out.append(meta)
    return out


def verify_backup(filename: str) -> dict[str, Any]:
    p = safe_backup_path(filename)
    mp = _meta_path(p)
    meta = json.loads(mp.read_text()) if mp.exists() else {"filename": filename}
    actual = _sha256(p)
    hash_ok = bool(meta.get("sha256")) and actual == meta["sha256"]
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        con.close()
    except sqlite3.DatabaseError as exc:
        integrity, tables = f"error: {exc}", []
    ok = hash_ok and integrity == "ok" and "admin_users" in tables
    meta.update({"last_verified_at": utcnow().isoformat(), "last_verify_ok": ok})
    mp.write_text(json.dumps(meta, indent=2))
    return {"filename": filename, "ok": ok, "sha256_match": hash_ok, "integrity": integrity, "tables": len(tables)}


def restore_backup(filename: str, actor: str) -> dict[str, Any]:
    check = verify_backup(filename)
    if not check["ok"]:
        raise BackupError(f"Backup failed verification; refusing to restore ({check}).")
    safety = create_backup(actor, kind="pre_restore", note=f"Automatic safety copy before restoring {filename}")
    src = sqlite3.connect(str(safe_backup_path(filename)))
    engine.dispose()
    dst = sqlite3.connect(str(DB_PATH))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    engine.dispose()
    return {"restored": filename, "safety_backup": safety["filename"]}


def delete_backup(filename: str) -> None:
    p = safe_backup_path(filename)
    p.unlink()
    _meta_path(p).unlink(missing_ok=True)


def latest_backup_age_hours() -> float | None:
    from datetime import datetime

    items = [b for b in list_backups() if b.get("created_at")]
    if not items:
        return None
    newest = max(datetime.fromisoformat(b["created_at"]) for b in items)
    return (utcnow() - newest).total_seconds() / 3600


def disk_usage() -> dict[str, Any]:
    total, used, free = shutil.disk_usage(DATA_DIR)
    return {"total_bytes": total, "used_bytes": used, "free_bytes": free,
            "db_bytes": DB_PATH.stat().st_size if DB_PATH.exists() else 0}
