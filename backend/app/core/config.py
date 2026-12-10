"""Core configuration and key management for NEXUS AD MANAGER."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from cryptography.fernet import Fernet


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.getenv("NEXUS_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.getenv("NEXUS_DB_PATH", str(DATA_DIR / "nexus_ad.db")))
DATABASE_URL = f"sqlite:///{DB_PATH.as_posix()}"

SESSION_EXPIRE_MINUTES = int(os.getenv("NEXUS_SESSION_EXPIRE_MINUTES", "120"))
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "NEXUS_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173",
    ).split(",")
    if origin.strip()
]


def _load_or_create_secret(filename: str, generator) -> str:
    path = DATA_DIR / filename
    if path.exists():
        content = path.read_text(encoding="utf-8").strip()
        if content:
            return content
    value = generator()
    path.write_text(value, encoding="utf-8")
    return value


def get_jwt_secret() -> str:
    env_val = os.getenv("NEXUS_JWT_SECRET", "").strip()
    if env_val:
        return env_val
    return _load_or_create_secret(".jwt.key", lambda: secrets.token_urlsafe(48))


def get_fernet() -> Fernet:
    env_val = os.getenv("NEXUS_FERNET_KEY", "").strip()
    key = env_val or _load_or_create_secret(".fernet.key", lambda: Fernet.generate_key().decode("ascii"))
    return Fernet(key.encode("ascii"))
