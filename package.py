from __future__ import annotations

from typing import Any

from hyperrr.domain.manifest import Package

from .hooks import GoogleAuthHooks
from .lifecycle import handle_activate, handle_deactivate, handle_install, handle_uninstall
from .manifest import manifest
from .routes import get_google_auth_url, google_auth_callback
from .schemas import (
    GoogleAuthCallbackRequest,
    GoogleAuthLoginResponse,
    GoogleAuthUrlRequest,
    GoogleAuthUrlResponse,
    OAuthProfile,
)
from .settings import GoogleAuthSettings


class GoogleAuthPackage(Package):
    """
    Installable Google authentication provider package.
    """

    name = "google_auth"
    version = "1.0.0"
    manifest = manifest

    def schemas(self) -> list[type[Any]]:
        return [
            GoogleAuthSettings,
            OAuthProfile,
            GoogleAuthUrlRequest,
            GoogleAuthUrlResponse,
            GoogleAuthCallbackRequest,
            GoogleAuthLoginResponse,
        ]

    def routes(self) -> list[Any]:
        return [
            get_google_auth_url,
            google_auth_callback,
        ]

    def hooks(self) -> list[Any]:
        return [
            GoogleAuthHooks.on_google_auth_login_success,
        ]

    def lifecycle(self) -> list[Any]:
        return [
            handle_install,
            handle_activate,
            handle_deactivate,
            handle_uninstall,
        ]
