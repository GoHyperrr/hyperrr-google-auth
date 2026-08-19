from __future__ import annotations

from fastapi import Request

from hyperrr import Secret
from hyperrr.domain.routes import get, post

from .schemas import (
    GoogleAuthCallbackRequest,
    GoogleAuthLoginResponse,
    GoogleAuthUrlResponse,
)
from .settings import GoogleAuthSettings
from .workflows import GenerateGoogleAuthUrlWorkflow, GoogleLoginWorkflow


def _resolve_settings(request: Request | None = None) -> GoogleAuthSettings:
    """Resolve GoogleAuthSettings from environment configuration with optional request override."""
    cfg = GoogleAuthSettings.from_env()
    if request:
        client_id = request.headers.get("X-Google-Client-ID")
        client_secret = request.headers.get("X-Google-Client-Secret")
        redirect_uri = request.headers.get("X-Google-Redirect-URI")
        if client_id:
            cfg.client_id = client_id
        if client_secret:
            cfg.client_secret = Secret(client_secret)
        if redirect_uri:
            cfg.redirect_uri = redirect_uri
    return cfg


@get("/api/v1/auth/google/url", summary="Get Google OAuth Authorization URL")
async def get_google_auth_url(
    request: Request,
    state: str | None = None,
    nonce: str | None = None,
) -> GoogleAuthUrlResponse:
    settings = _resolve_settings(request)
    return await GenerateGoogleAuthUrlWorkflow().run(
        settings=settings,
        state=state,
        nonce=nonce,
    )


@post("/api/v1/auth/google/callback", summary="Google OAuth Callback Handler")
async def google_auth_callback(
    request: Request,
    body: GoogleAuthCallbackRequest,
) -> GoogleAuthLoginResponse:
    settings = _resolve_settings(request)
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("User-Agent")

    return await GoogleLoginWorkflow().run(
        settings=settings,
        code=body.code,
        state=body.state,
        nonce=body.nonce,
        ip_address=ip_address,
        user_agent=user_agent,
    )
