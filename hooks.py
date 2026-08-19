from __future__ import annotations

from typing import Any

from hyperrr.services.hooks import Hook, hook
from hyperrr.services.observability import logging_service


class GoogleAuthHooks:
    """Extension points exported by Google Auth."""

    AFTER_LOGIN = Hook(
        "auth.login.success",
        description="Triggered after successful social login.",
    )

    @staticmethod
    @hook("auth.login.success")
    async def on_google_auth_login_success(event: dict[str, Any] | None = None) -> None:
        """Telemetry listener for successful social authentication."""
        if event and event.get("provider") == "google":
            logging_service.info("google_auth.login.audit", customer_id=event.get("customer_id"))
