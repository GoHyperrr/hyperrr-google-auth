from __future__ import annotations

from hyperrr.domain.manifest import Manifest

manifest = Manifest(
    name="google_auth",
    version="1.0.0",
    description="Google OAuth 2.0 / OpenID Connect authentication provider for Hyperrr.",
    type="provider",
    provides=[
        "auth",
        "auth.google",
        "auth.social",
    ],
    dependencies=[
        "customer>=1.0.0",
    ],
    python_dependencies=[
        "httpx2>=2.0,<3.0",
        "google-auth>=2.0,<3.0",
    ],
    permissions=[
        "auth.social",
        "auth.google",
    ],
    network_outbound=[
        "accounts.google.com",
        "oauth2.googleapis.com",
    ],
)
