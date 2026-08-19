from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from hyperrr import Secret
from hyperrr.core.errors import UnauthorizedError, ValidationError

from ...manifest import manifest
from ...package import GoogleAuthPackage
from ...provider import GoogleAuthProvider
from ...settings import GoogleAuthSettings


@pytest.fixture
def dummy_settings() -> GoogleAuthSettings:
    return GoogleAuthSettings(
        client_id="dummy_google_client_id.apps.googleusercontent.com",
        client_secret=Secret("dummy_client_secret_xyz"),
        redirect_uri="https://store.example.com/api/v1/auth/google/callback",
        timeout_seconds=5.0,
    )


@pytest.fixture
def google_provider(dummy_settings: GoogleAuthSettings) -> GoogleAuthProvider:
    return GoogleAuthProvider(settings=dummy_settings)


# ============================================================================
# MANIFEST & PACKAGE
# ============================================================================


def test_google_auth_manifest_and_package():
    manifest.validate()
    assert manifest.name == "google_auth"
    assert manifest.version == "1.0.0"
    assert "auth" in manifest.provides
    assert "auth.google" in manifest.provides
    assert "accounts.google.com" in manifest.network_outbound
    assert "oauth2.googleapis.com" in manifest.network_outbound

    pkg = GoogleAuthPackage()
    assert pkg.name == "google_auth"
    assert GoogleAuthSettings in pkg.schemas()
    assert len(pkg.routes()) == 2
    assert len(pkg.lifecycle()) == 4


# ============================================================================
# AUTHORIZATION URL TESTS
# ============================================================================


def test_authorization_url_generation(google_provider: GoogleAuthProvider):
    url = google_provider.authorization_url(state="state123", nonce="nonce456")

    assert "https://accounts.google.com/o/oauth2/v2/auth" in url
    assert "client_id=dummy_google_client_id" in url
    assert "state=state123" in url
    assert "nonce=nonce456" in url
    assert "scope=openid+email+profile" in url
    assert "response_type=code" in url
    assert "access_type=offline" in url


def test_authorization_url_missing_parameters(google_provider: GoogleAuthProvider):
    with pytest.raises(ValidationError, match="OAuth state is required"):
        google_provider.authorization_url(state="", nonce="nonce123")

    with pytest.raises(ValidationError, match="OAuth nonce is required"):
        google_provider.authorization_url(state="state123", nonce="")


# ============================================================================
# CODE EXCHANGE TESTS
# ============================================================================


@pytest.mark.asyncio
async def test_exchange_code_success(google_provider: GoogleAuthProvider):
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "access_token": "ya29.sample_token",
        "id_token": "eyJhbGciOiJSUzI1NiIs...",
        "token_type": "Bearer",
        "expires_in": 3599,
    }

    with patch("httpx2.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_response

        tokens = await google_provider.exchange_code(code="sample_auth_code_123")

        assert tokens["access_token"] == "ya29.sample_token"
        assert tokens["id_token"] == "eyJhbGciOiJSUzI1NiIs..."


@pytest.mark.asyncio
async def test_exchange_code_failure_status(google_provider: GoogleAuthProvider):
    mock_response = MagicMock()
    mock_response.status_code = 400
    mock_response.json.return_value = {"error": "invalid_grant"}

    with patch("httpx2.AsyncClient.post", new_callable=AsyncMock) as mock_post:
        mock_post.return_value = mock_response

        with pytest.raises(UnauthorizedError, match="Google authorization failed"):
            await google_provider.exchange_code(code="bad_code")


# ============================================================================
# ID TOKEN VERIFICATION TESTS
# ============================================================================


@pytest.mark.asyncio
async def test_verify_id_token_success(google_provider: GoogleAuthProvider):
    valid_claims = {
        "iss": "https://accounts.google.com",
        "sub": "google_uid_10923840912",
        "email": "user.test@example.com",
        "email_verified": True,
        "name": "Jane Doe",
        "given_name": "Jane",
        "family_name": "Doe",
        "picture": "https://lh3.googleusercontent.com/a/sample",
        "nonce": "test_nonce_999",
    }

    with patch("google.oauth2.id_token.verify_oauth2_token", return_value=valid_claims):
        profile = await google_provider.verify_id_token(
            raw_id_token="valid_jwt_string",
            nonce="test_nonce_999",
        )

        assert profile.provider_id == "google_oauth2"
        assert profile.provider_uid == "google_uid_10923840912"
        assert profile.email == "user.test@example.com"
        assert profile.name == "Jane Doe"
        assert profile.avatar_url == "https://lh3.googleusercontent.com/a/sample"


@pytest.mark.asyncio
async def test_verify_id_token_nonce_mismatch(google_provider: GoogleAuthProvider):
    claims = {
        "iss": "https://accounts.google.com",
        "sub": "google_uid_123",
        "email": "user@example.com",
        "email_verified": True,
        "nonce": "correct_nonce",
    }

    with patch("google.oauth2.id_token.verify_oauth2_token", return_value=claims):
        with pytest.raises(UnauthorizedError, match="Google token nonce mismatch"):
            await google_provider.verify_id_token(
                raw_id_token="jwt_string",
                nonce="wrong_nonce",
            )


@pytest.mark.asyncio
async def test_verify_id_token_unverified_email(google_provider: GoogleAuthProvider):
    claims = {
        "iss": "https://accounts.google.com",
        "sub": "google_uid_123",
        "email": "unverified@example.com",
        "email_verified": False,
    }

    with patch("google.oauth2.id_token.verify_oauth2_token", return_value=claims):
        with pytest.raises(UnauthorizedError, match="email address is not verified"):
            await google_provider.verify_id_token(raw_id_token="jwt_string")
