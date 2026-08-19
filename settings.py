"""
Google Authentication Provider Settings.
"""

from __future__ import annotations

from hyperrr import Secret, Settings


class GoogleAuthSettings(Settings):
    """
    Store-level Google OAuth configuration.

    Secrets are wrapped in Hyperrr Secret so they are automatically excluded
    from serialization and logging.
    """

    __prefix__: str = "HYPERRR_GOOGLE_"

    client_id: str = "dummy_google_client_id"
    client_secret: Secret = Secret("dummy_google_client_secret")
    redirect_uri: str = "http://localhost:8000/api/v1/auth/google/callback"
    timeout_seconds: float = 10.0
