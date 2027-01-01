"""Authenticated encryption for linked GitHub tokens + HMAC-signed OAuth CSRF state tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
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
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(key_file), flags, 0o600)
        try:
            os.write(fd, generated)
        finally:
            os.close(fd)
        return generated
    except FileExistsError:
        existing = key_file.read_bytes().strip()
        if existing:
            return existing
        return generated


def _load_legacy_key_file_secret() -> bytes | None:
    key_file = get_settings().storage_dir.parent / ".token_master_key"
    if key_file.is_file():
        data = key_file.read_bytes().strip()
        if data:
            return data
    return None


def _fernet_for_secret(secret: bytes) -> Fernet:
    digest = hashlib.sha256(secret).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _get_fernet() -> Fernet:
    return _fernet_for_secret(_load_or_create_master_secret())


def encrypt_token(plain_token: str) -> str:
    return _get_fernet().encrypt(plain_token.encode("utf-8")).decode("ascii")


def decrypt_token(encrypted_token: str) -> str | None:
    raw = encrypted_token.encode("ascii")
    try:
        return _get_fernet().decrypt(raw).decode("utf-8")
    except (InvalidToken, ValueError):
        pass
    # Read-only fallback for tokens encrypted with storage/.token_master_key before SECRET_KEY was set.
    legacy_secret = _load_legacy_key_file_secret()
    if legacy_secret is not None:
        try:
            return _fernet_for_secret(legacy_secret).decrypt(raw).decode("utf-8")
        except (InvalidToken, ValueError):
            return None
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
    if not nonce or not ts_str.isascii() or not ts_str.isdigit():
        return False
    try:
        ts = int(ts_str)
    except ValueError:
        return False
    now = int(time.time())
    if ts > now + 60 or now - ts > _OAUTH_STATE_TTL_SECONDS:
        return False
    payload = f"{nonce}.{ts_str}"
    expected_sig = hmac.new(_load_or_create_master_secret(), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_sig, provided_sig)


def ensure_storage_key_file() -> Path:
    return get_settings().storage_dir.parent / ".token_master_key"
