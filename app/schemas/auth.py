"""Schemas for authentication, users, JWT tokens, and API keys."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

UserRole = Literal["viewer", "developer", "security_admin"]


class UserCreateRequest(BaseModel):
    """Registration payload."""

    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=10, max_length=128)
    role: UserRole = "developer"


class UserResponse(BaseModel):
    """Public user representation."""

    id: str
    email: str
    role: UserRole
    created_at: str


class TokenRequest(BaseModel):
    """Login credentials for JWT issuance."""

    email: str
    password: str


class TokenResponse(BaseModel):
    """JWT access token response."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    role: UserRole


class ApiKeyCreateRequest(BaseModel):
    """Request to create a scoped X-API-Key."""

    name: str = Field(..., min_length=1, max_length=100)
    scopes: list[str] = Field(default_factory=lambda: ["scan:read", "scan:write"])
    expires_days: int | None = Field(default=90, ge=1, le=3650)


class ApiKeyCreateResponse(BaseModel):
    """Returned once upon API key creation."""

    id: str
    name: str
    key_prefix: str
    api_key: str
    scopes: list[str]
    expires_at: str | None = None
    created_at: str


class Principal(BaseModel):
    """Authenticated caller identity attached to request state."""

    user_id: str
    email: str
    role: UserRole
    scopes: list[str] = Field(default_factory=list)
    auth_type: Literal["jwt", "api_key", "local_dev"]
