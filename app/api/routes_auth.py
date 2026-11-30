"""Authentication, JWT token issuance, and API key management routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.auth.security import (
    authenticate_user,
    create_access_token,
    create_user,
    get_current_principal,
    mint_api_key,
)
from app.config import get_settings
from app.db.repository import record_audit_log, utc_now_iso
from app.db.session import db_session
from app.schemas.auth import (
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    Principal,
    TokenRequest,
    TokenResponse,
    UserCreateRequest,
    UserResponse,
)

router = APIRouter(prefix="/v1/auth", tags=["auth"])


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register_user(payload: UserCreateRequest) -> UserResponse:
    """Register a new user account."""
    settings = get_settings()
    if not settings.registration_open:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Self-registration is disabled.",
        )
    user = create_user(email=payload.email, password=payload.password, role=payload.role)
    record_audit_log(action="user_registered", resource_type="user", user_id=user["id"], resource_id=user["id"])
    return UserResponse(**user)


@router.post("/token", response_model=TokenResponse)
async def login_for_token(payload: TokenRequest) -> TokenResponse:
    """Verify email/password credentials and return a signed JWT access token."""
    user = authenticate_user(payload.email, payload.password)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password.",
        )
    token, expires_in = create_access_token(user["id"], user["email"], user["role"])
    record_audit_log(action="jwt_issued", resource_type="user", user_id=user["id"], resource_id=user["id"])
    return TokenResponse(access_token=token, expires_in=expires_in, role=user["role"])


@router.post("/api-keys", response_model=ApiKeyCreateResponse, status_code=status.HTTP_201_CREATED)
async def create_api_key(
    payload: ApiKeyCreateRequest,
    principal: Principal = Depends(get_current_principal),
) -> ApiKeyCreateResponse:
    """Mint a scoped X-API-Key token (shown once)."""
    created = mint_api_key(
        user_id=principal.user_id,
        name=payload.name,
        scopes=payload.scopes,
        expires_days=payload.expires_days,
    )
    record_audit_log(
        action="api_key_created",
        resource_type="api_key",
        user_id=principal.user_id,
        resource_id=created["id"],
    )
    return ApiKeyCreateResponse(**created)


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_api_key(
    key_id: str,
    principal: Principal = Depends(get_current_principal),
) -> None:
    """Revoke an existing API key."""
    with db_session() as conn:
        row = conn.execute("SELECT id, user_id FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found.")
        if row["user_id"] != principal.user_id and principal.role != "security_admin":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not permitted to revoke this key.")
        conn.execute("UPDATE api_keys SET revoked_at = ? WHERE id = ?", (utc_now_iso(), key_id))
    record_audit_log(
        action="api_key_revoked",
        resource_type="api_key",
        user_id=principal.user_id,
        resource_id=key_id,
    )
