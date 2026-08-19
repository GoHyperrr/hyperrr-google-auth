from __future__ import annotations

from hyperrr.domain.schemas import Schema


class OAuthProfile(Schema):
    """Normalized OAuth / OpenID Connect profile."""

    provider_id: str = "google"
    provider_uid: str
    email: str
    name: str | None = None
    avatar_url: str | None = None


class GoogleAuthUrlRequest(Schema):
    """Request schema for generating Google authorization URL."""

    state: str | None = None
    nonce: str | None = None


class GoogleAuthUrlResponse(Schema):
    """Response containing authorization URL and transaction tokens."""

    authorization_url: str
    state: str
    nonce: str


class GoogleAuthCallbackRequest(Schema):
    """Request schema for OAuth callback authorization code exchange."""

    code: str
    state: str
    nonce: str | None = None


class GoogleAuthLoginResponse(Schema):
    """Response returned upon successful Google authentication."""

    customer_id: str
    email: str
    display_name: str
    is_new_customer: bool
    session_token: str
    profile: OAuthProfile
