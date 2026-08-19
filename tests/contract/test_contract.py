from __future__ import annotations

import inspect

from hyperrr import Secret

from ...provider import GoogleAuthProvider
from ...settings import GoogleAuthSettings


def test_google_auth_provider_contract():
    """Verify that GoogleAuthProvider satisfies the social auth provider contract."""
    settings = GoogleAuthSettings(
        client_id="test_client_id",
        client_secret=Secret("test_secret"),
        redirect_uri="https://test.com/callback",
    )
    provider = GoogleAuthProvider(settings=settings)

    assert provider.PROVIDER == "google"
    assert "openid" in provider.SCOPES
    assert "email" in provider.SCOPES
    assert "profile" in provider.SCOPES

    # Verify method signatures
    assert hasattr(provider, "authorization_url")
    assert hasattr(provider, "exchange_code")
    assert hasattr(provider, "verify_id_token")
    assert hasattr(provider, "authenticate")

    assert inspect.iscoroutinefunction(provider.exchange_code)
    assert inspect.iscoroutinefunction(provider.verify_id_token)
    assert inspect.iscoroutinefunction(provider.authenticate)
