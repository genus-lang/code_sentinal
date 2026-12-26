"""Authenticated encryption for linked GitHub tokens + HMAC-signed OAuth CSRF state tokens."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import secrets
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings

_OAUTH_STATE_TTL_SECONDS = 600  # 10 minutes


def _load_or_create_master_secret() -> bytes:
    settings = get_settings()
    if settings.secret_key.strip():
        return settings.secret_key.strip().encode("utf-8")

    # Persist an auto-generated local dev key so linked GitHub accounts survive restarts.
    key_file = settings.storage_dir.parent / ".token_master_key"
    key_file.parent.mkdir(parents=True, exist_ok=True)
    if key_file.is_file():
        data = key_file.read_bytes().strip()
        if data:
            return data

    generated = secrets.token_urlsafe(48).encode("utf-8")
    key_file.write_bytes(generated)
    with contextlib.suppress(OSError):
        key_file.chmod(0o600)
    return generated


def _get_fernet() -> Fernet:
    digest = hashlib.sha256(_load_or_create_master_secret()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_token(plain_token: str) -> str:
    return _get_fernet().encrypt(plain_token.encode("utf-8")).decode("ascii")


def decrypt_token(encrypted_token: str) -> str | None:
    try:
        return _get_fernet().decrypt(encrypted_token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def generate_oauth_state() -> str:
    nonce = secrets.token_urlsafe(16)
    ts = str(int(time.time()))
    payload = f"{nonce}.{ts}"
    sig = hmac.new(_load_or_create_master_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def verify_oauth_state(state: str | None) -> bool:
    if not state:
        return False
    parts = state.split(".")
    if len(parts) != 3:
        return False
    nonce, ts_str, provided_sig = parts
    if not nonce or not ts_str.isdigit():
        return False
    ts = int(ts_str)
    if abs(int(time.time()) - ts) > _OAUTH_STATE_TTL_SECONDS:
        return False
    payload = f"{nonce}.{ts_str}"
    expected_sig = hmac.new(_load_or_create_master_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_sig, provided_sig)


def ensure_storage_key_file() -> Path:
    return get_settings().storage_dir.parent / ".token_master_key"
