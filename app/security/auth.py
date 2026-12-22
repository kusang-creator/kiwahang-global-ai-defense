import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from pathlib import Path

from fastapi import Header, HTTPException, Request

from app.security.auth_store import (
    is_session_active,
    register_session,
    revoke_session,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = PROJECT_ROOT / ".env"

if ENV_FILE.exists():
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "")
ADMIN_PASSWORD_SALT = os.environ.get("ADMIN_PASSWORD_SALT", "")
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH", "")
SESSION_SECRET = os.environ.get("SESSION_SECRET", "")

SESSION_COOKIE_NAME = "kiwahang_session"
SESSION_MAX_AGE = 3600
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "false").lower() == "true"


if not all([
    ADMIN_USERNAME,
    ADMIN_PASSWORD_SALT,
    ADMIN_PASSWORD_HASH,
    SESSION_SECRET,
]):
    raise RuntimeError("Authentication configuration is incomplete")

if len(SESSION_SECRET.encode("utf-8")) < 32:
    raise RuntimeError("SESSION_SECRET must be at least 32 bytes")


def verify_admin_password(username: str, password: str) -> bool:
    if not secrets.compare_digest(username, ADMIN_USERNAME):
        return False

    try:
        salt = bytes.fromhex(ADMIN_PASSWORD_SALT)
    except ValueError:
        return False

    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        310000,
    ).hex()

    return secrets.compare_digest(candidate, ADMIN_PASSWORD_HASH)


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode(value: str) -> bytes:
    if not value or any(
        char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for char in value
    ):
        raise ValueError("Invalid URL-safe Base64 characters")

    if len(value) % 4 == 1:
        raise ValueError("Invalid URL-safe Base64 length")

    padding = "=" * (-len(value) % 4)
    decoded = base64.b64decode(
        value + padding,
        altchars=b"-_",
        validate=True,
    )

    if _encode(decoded) != value:
        raise ValueError("Non-canonical URL-safe Base64 encoding")

    return decoded


def create_session() -> tuple[str, str]:
    csrf_token = secrets.token_urlsafe(32)
    session_id = secrets.token_urlsafe(32)
    expires_at = int(time.time()) + SESSION_MAX_AGE

    payload = {
        "sub": ADMIN_USERNAME,
        "exp": expires_at,
        "csrf": csrf_token,
        "sid": session_id,
    }

    payload_bytes = json.dumps(
        payload,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")

    encoded_payload = _encode(payload_bytes)
    signature = hmac.new(
        SESSION_SECRET.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).digest()

    try:
        register_session(session_id, ADMIN_USERNAME, expires_at)
    except Exception:
        try:
            revoke_session(session_id)
        except Exception:
            logging.exception("Failed to revoke session after registration error")
        raise

    return f"{encoded_payload}.{_encode(signature)}", csrf_token


def revoke_created_session(token: str) -> None:
    try:
        encoded_payload, encoded_signature = token.split(".", 1)

        supplied_signature = _decode(encoded_signature)
        expected_signature = hmac.new(
            SESSION_SECRET.encode("utf-8"),
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()

        if not hmac.compare_digest(supplied_signature, expected_signature):
            raise ValueError("Invalid session signature")

        payload = json.loads(_decode(encoded_payload))

        if not isinstance(payload, dict):
            raise ValueError("Invalid created session payload")

        session_id = payload.get("sid")
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("Invalid created session")

    except (AttributeError, TypeError, ValueError, UnicodeError, binascii.Error) as exc:
        raise ValueError("Invalid created session") from exc

    revoke_session(session_id)


def get_session_payload(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE_NAME)

    if not token or "." not in token:
        raise HTTPException(status_code=401, detail="Authentication required")

    try:
        encoded_payload, encoded_signature = token.split(".", 1)
        supplied_signature = _decode(encoded_signature)

        expected_signature = hmac.new(
            SESSION_SECRET.encode("utf-8"),
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()

        if not hmac.compare_digest(supplied_signature, expected_signature):
            raise ValueError("Invalid signature")

        payload = json.loads(_decode(encoded_payload))

        if not isinstance(payload, dict):
            raise ValueError("Invalid session payload")

        if payload.get("sub") != ADMIN_USERNAME:
            raise ValueError("Invalid user")

        if type(payload.get("exp")) is not int:
            raise ValueError("Invalid expiry")

        if payload["exp"] <= int(time.time()):
            raise ValueError("Session expired")

        if not isinstance(payload.get("csrf"), str) or not payload["csrf"]:
            raise ValueError("Invalid CSRF token")

        session_id = payload.get("sid")
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("Invalid session ID")

        if not is_session_active(session_id, payload["sub"]):
            raise ValueError("Session revoked or unknown")

        return payload

    except (ValueError, TypeError, KeyError, json.JSONDecodeError, binascii.Error, UnicodeError):
        raise HTTPException(status_code=401, detail="Invalid or expired session")


def revoke_current_session(request: Request) -> None:
    payload = get_session_payload(request)
    revoke_session(payload["sid"])


def require_auth(request: Request) -> str:
    payload = get_session_payload(request)
    return payload["sub"]


def require_csrf(
    request: Request,
    x_csrf_token: str | None = Header(default=None),
) -> str:
    payload = get_session_payload(request)

    if not x_csrf_token or not secrets.compare_digest(
        x_csrf_token,
        payload["csrf"],
    ):
        raise HTTPException(status_code=403, detail="CSRF validation failed")

    return payload["sub"]
