"""Fernet secret encryption backed by a local 0600 key file."""

from __future__ import annotations

import logging
import os
import stat
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger(__name__)


def _default_key_path() -> Path:
    explicit = os.environ.get("RELAY_KEY_PATH", "").strip()
    if explicit:
        return Path(explicit)
    db_path = Path(os.environ.get("DATABASE_PATH", "./data/relay.db"))
    return db_path.parent / ".relay_key"


def _load_or_create_fernet(key_path: Path) -> Fernet:
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        mode = stat.S_IMODE(key_path.stat().st_mode)
        if mode & 0o077:
            logger.warning(
                "Relay encryption key %s has overly permissive mode %04o; expected 0600.",
                key_path,
                mode,
            )
        raw = key_path.read_bytes().strip()
        return Fernet(raw)
    key = Fernet.generate_key()
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    return Fernet(key)


@lru_cache(maxsize=8)
def _cached_fernet(key_path_str: str) -> Fernet:
    return _load_or_create_fernet(Path(key_path_str))


def clear_crypto_cache() -> None:
    _cached_fernet.cache_clear()


def encrypt_secret(value: str) -> str:
    if not value:
        return ""
    fernet = _cached_fernet(str(_default_key_path().resolve()))
    return fernet.encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_secret(token: str) -> str:
    if not token:
        return ""
    fernet = _cached_fernet(str(_default_key_path().resolve()))
    try:
        return fernet.decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        logger.warning("Failed to decrypt stored Relay secret (invalid token or corrupted key).")
        return ""
