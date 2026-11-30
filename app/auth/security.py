"""Argon2id password hashing, JWT issuance/verification, HMAC API keys, and RBAC."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Depends, Header, HTTPException, Request, status

from app.config import get_settings
from app.db.repository import record_audit_log, utc_now_iso
from app.db.session import db_session
from app.schemas.auth import Principal, UserRole

_password_hasher = PasswordHasher()

ROLE_RANK: dict[UserRole, int] = {
    "viewer": 1,
    "developer": 2,
    "security_admin": 3,
}


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password against its Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def hash_api_key_secret(secret: str) -> str:
    """Compute keyed HMAC-SHA256 digest of an API key secret."""
    pepper = get_settings().api_key_pepper.encode("utf-8")
    return hmac.new(pepper, secret.encode("utf-8"), hashlib.sha256).hexdigest()


def create_access_token(user_id: str, email: str, role: UserRole) -> tuple[str, int]:
    """Mint a short-lived JWT access token."""
    settings = get_settings()
    now = datetime.now(UTC)
    ttl_seconds = settings.access_token_expire_minutes * 60
    payload: dict[str, Any] = {
        "sub": user_id,
        "email": email,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, ttl_seconds


def decode_access_token(token: str) -> Principal:
    """Decode and validate a JWT bearer token."""
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired bearer token.",
        ) from exc

    role = payload.get("role", "viewer")
    if role not in ROLE_RANK:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token role.")

    return Principal(
        user_id=str(payload["sub"]),
        email=str(payload.get("email", "")),
        role=role,
        scopes=["scan:read", "scan:write"],
        auth_type="jwt",
    )


def create_user(
    email: str,
    password: str,
    role: UserRole = "developer",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Register a new user in SQLite."""
    normalized_email = email.strip().lower()
    user_id = f"usr_{uuid.uuid4().hex[:16]}"
    now = utc_now_iso()
    pw_hash = hash_password(password)
    with db_session(db_path) as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE email = ?", (normalized_email,)
        ).fetchone()
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )
        conn.execute(
            """
            INSERT INTO users (id, email, password_hash, role, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (user_id, normalized_email, pw_hash, role, now),
        )
    return {"id": user_id, "email": normalized_email, "role": role, "created_at": now}


def authenticate_user(
    email: str, password: str, db_path: Path | None = None
) -> dict[str, Any] | None:
    """Verify email/password credentials and return active user row."""
    normalized_email = email.strip().lower()
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (normalized_email,)).fetchone()
    if row is None or not row["is_active"]:
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    return dict(row)


def mint_api_key(
    user_id: str,
    name: str,
    scopes: list[str],
    expires_days: int | None = 90,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Create a scoped API key and store only its prefix + keyed HMAC hash."""
    prefix = f"sf_{secrets.token_hex(4)}"
    secret = secrets.token_urlsafe(32)
    full_key = f"{prefix}.{secret}"
    key_hash = hash_api_key_secret(secret)
    key_id = f"key_{uuid.uuid4().hex[:16]}"
    now_dt = datetime.now(UTC)
    now = now_dt.isoformat()
    expires_at = (now_dt + timedelta(days=expires_days)).isoformat() if expires_days else None

    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, scopes_json, expires_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (key_id, user_id, name, prefix, key_hash, json.dumps(scopes), expires_at, now),
        )
    return {
        "id": key_id,
        "name": name,
        "key_prefix": prefix,
        "api_key": full_key,
        "scopes": scopes,
        "expires_at": expires_at,
        "created_at": now,
    }


def verify_api_key(raw_key: str, db_path: Path | None = None) -> Principal:
    """Validate an X-API-Key token in constant time."""
    if "." not in raw_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed API key.")
    prefix, secret = raw_key.split(".", 1)
    computed_hash = hash_api_key_secret(secret)

    with db_session(db_path) as conn:
        row = conn.execute(
            """
            SELECT k.*, u.email, u.role, u.is_active
            FROM api_keys k
            JOIN users u ON u.id = k.user_id
            WHERE k.key_prefix = ? AND k.revoked_at IS NULL
            """,
            (prefix,),
        ).fetchone()
        if row is None or not row["is_active"]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked API key."
            )
        if not hmac.compare_digest(computed_hash, row["key_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked API key."
            )
        if row["expires_at"] is not None:
            exp_dt = datetime.fromisoformat(row["expires_at"])
            if exp_dt < datetime.now(UTC):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED, detail="API key has expired."
                )
        conn.execute(
            "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
            (utc_now_iso(), row["id"]),
        )
        return Principal(
            user_id=row["user_id"],
            email=row["email"],
            role=row["role"],
            scopes=json.loads(row["scopes_json"]),
            auth_type="api_key",
        )


def ensure_local_dev_user(db_path: Path | None = None) -> None:
    """Ensure local_dev synthetic user row exists for foreign-key consistency."""
    with db_session(db_path) as conn:
        row = conn.execute("SELECT id FROM users WHERE id = 'usr_local_dev'").fetchone()
        if row is None:
            conn.execute(
                """
                INSERT INTO users (id, email, password_hash, role, is_active, created_at)
                VALUES ('usr_local_dev', 'local@secflow.internal', '!disabled', 'security_admin', 1, ?)
                """,
                (utc_now_iso(),),
            )


async def get_current_principal(
    request: Request,
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> Principal:
    """Resolve authenticated caller from Bearer JWT, X-API-Key, or local_dev mode."""
    settings = get_settings()

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        return decode_access_token(token)

    if x_api_key:
        return verify_api_key(x_api_key.strip())

    if settings.auth_mode == "local_dev":
        ensure_local_dev_user()
        return Principal(
            user_id="usr_local_dev",
            email="local@secflow.internal",
            role="security_admin",
            scopes=["scan:read", "scan:write", "dataset:write"],
            auth_type="local_dev",
        )

    record_audit_log(
        action="auth_rejected",
        resource_type="auth",
        ip_address=request.client.host if request.client else None,
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required (Bearer JWT or X-API-Key).",
    )


def require_role(min_role: UserRole) -> Any:
    """FastAPI dependency enforcing minimum RBAC role."""

    async def _dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if ROLE_RANK[principal.role] < ROLE_RANK[min_role]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{min_role}' or higher is required.",
            )
        return principal

    return _dependency
