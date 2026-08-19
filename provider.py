"""
Hyperrr Google Authentication Provider.

Implements Google OAuth 2.0 / OpenID Connect as an installable
Hyperrr authentication provider.

This package does NOT own:

    - Customer creation
    - Session creation
    - Credential persistence
    - Identity linking
    - Authorization
    - Password authentication

Those responsibilities remain inside Hyperrr Identity.

This provider only performs:

    1. Authorization URL generation.
    2. OAuth authorization-code exchange.
    3. Google ID-token verification.
    4. Normalization into Hyperrr's OAuthProfile.

Flow:

    Browser
       │
       ▼
    /auth/google
       │
       ▼
    Google
       │
       ▼
    /auth/google/callback
       │
       ▼
    GoogleAuthProvider
       │
       ├── exchange code
       ├── verify ID token
       └── return OAuthProfile
              │
              ▼
       Identity Workflow
              │
       ┌──────┴────────┐
       │               │
    existing        new customer
    credential          │
       │                ▼
       └──────────► Session
"""

from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlencode

import httpx2 as httpx
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token

from hyperrr.core.errors import (
    UnauthorizedError,
    ValidationError,
)
from hyperrr.registry.provider_registry import provider

from .schemas import OAuthProfile
from .settings import GoogleAuthSettings


@provider(
    capability="auth.provider",
    name="google",
    version="1.0.0",
    display_name="Google OAuth 2.0 / OIDC Provider",
    description="Stateless Google OAuth 2.0 / OpenID Connect Identity Provider",
    settings=GoogleAuthSettings,
)
class GoogleAuthProvider:
    """
    Google OAuth/OIDC capability provider.

    The provider is intentionally stateless.

    Store-level configuration is supplied through GoogleAuthSettings.
    """

    PROVIDER = "google"

    AUTHORIZATION_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
    TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"

    SCOPES = (
        "openid",
        "email",
        "profile",
    )

    def __init__(
        self,
        settings: GoogleAuthSettings,
    ) -> None:
        """
        Initialize the Google authentication provider.
        """
        self.settings = settings

    # ======================================================================
    # AUTHORIZATION
    # ======================================================================

    def authorization_url(
        self,
        *,
        state: str,
        nonce: str,
    ) -> str:
        """
        Build the Google OAuth authorization URL.

        `state` MUST be generated and persisted by the Identity workflow.

        `nonce` MUST also be generated and bound to the authentication
        transaction when OIDC is used.

        This provider does not persist either value.
        """
        if not state:
            raise ValidationError("OAuth state is required.")

        if not nonce:
            raise ValidationError("OAuth nonce is required.")

        params = {
            "client_id": self.settings.client_id,
            "redirect_uri": self.settings.redirect_uri,
            "response_type": "code",
            "scope": " ".join(self.SCOPES),
            "state": state,
            "nonce": nonce,
            "access_type": "offline",
            "prompt": "select_account",
        }

        return f"{self.AUTHORIZATION_ENDPOINT}?{urlencode(params)}"

    # ======================================================================
    # CODE EXCHANGE
    # ======================================================================

    async def exchange_code(
        self,
        *,
        code: str,
    ) -> dict[str, Any]:
        """
        Exchange a Google authorization code for OAuth tokens.

        The authorization code is single-use and is never persisted by the
        provider.
        """
        if not code:
            raise ValidationError("Google authorization code is required.")

        payload = {
            "client_id": self.settings.client_id,
            "client_secret": self.settings.client_secret.get_secret_value(),
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": self.settings.redirect_uri,
        }

        try:
            async with httpx.AsyncClient(
                timeout=self.settings.timeout_seconds,
            ) as client:
                response = await client.post(
                    self.TOKEN_ENDPOINT,
                    data=payload,
                )
        except httpx.HTTPError as exc:
            raise UnauthorizedError("Unable to communicate with Google.") from exc

        if response.status_code != 200:
            raise UnauthorizedError("Google authorization failed.")

        data: dict[str, Any] = response.json()

        if not data.get("id_token"):
            raise UnauthorizedError("Google did not return an ID token.")

        return data

    # ======================================================================
    # ID TOKEN
    # ======================================================================

    async def verify_id_token(
        self,
        *,
        raw_id_token: str,
        nonce: str | None = None,
    ) -> OAuthProfile:
        """
        Verify and normalize Google's OpenID Connect ID token.

        Verification includes:

            - Google signature
            - issuer
            - audience/client ID
            - token validity

        The returned OAuthProfile contains only the identity information
        required by Hyperrr Identity.
        """
        if not raw_id_token:
            raise UnauthorizedError("Google ID token is required.")

        try:
            claims: dict[str, Any] = dict(
                id_token.verify_oauth2_token(
                    raw_id_token,
                    google_requests.Request(),
                    self.settings.client_id,
                )
            )
        except Exception as exc:
            raise UnauthorizedError("Invalid Google identity token.") from exc

        issuer = claims.get("iss")

        if issuer not in {
            "accounts.google.com",
            "https://accounts.google.com",
        }:
            raise UnauthorizedError("Invalid Google token issuer.")

        if nonce is not None:
            token_nonce = claims.get("nonce")

            if not token_nonce:
                raise UnauthorizedError("Google token nonce is missing.")

            if not secrets.compare_digest(str(token_nonce), nonce):
                raise UnauthorizedError("Google token nonce mismatch.")

        provider_uid = claims.get("sub")
        email = claims.get("email")

        if not provider_uid:
            raise UnauthorizedError("Google identity does not contain a subject.")

        if not email:
            raise UnauthorizedError("Google identity does not contain an email.")

        email_verified = claims.get("email_verified", False)

        if not email_verified:
            raise UnauthorizedError("Google email address is not verified.")

        given_name = str(claims.get("given_name", "")).strip()
        family_name = str(claims.get("family_name", "")).strip()
        full_name = str(claims.get("name", "")).strip()

        if not full_name:
            full_name = f"{given_name} {family_name}".strip()

        return OAuthProfile(
            provider_id="google_oauth2",
            provider_uid=str(provider_uid),
            email=str(email).lower(),
            name=full_name,
            avatar_url=(str(claims["picture"]) if claims.get("picture") else None),
        )

    # ======================================================================
    # COMPLETE AUTHENTICATION
    # ======================================================================

    async def authenticate(
        self,
        *,
        code: str,
        nonce: str | None = None,
    ) -> OAuthProfile:
        """
        Execute the complete Google OAuth/OIDC provider flow.

        Returns a normalized OAuthProfile.

        Identity is responsible for deciding what happens to that profile.
        """
        tokens = await self.exchange_code(code=code)
        return await self.verify_id_token(
            raw_id_token=str(tokens["id_token"]),
            nonce=nonce,
        )
