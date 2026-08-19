from __future__ import annotations

from typing import Any

from hyperrr.domain.lifecycle import on_activate, on_deactivate, on_install, on_uninstall
from hyperrr.services.observability import logging_service


@on_install
async def handle_install(context: Any = None) -> None:
    """Initialize Google Auth provider on installation."""
    logging_service.info("google_auth.package.installed", context=str(context))


@on_activate
async def handle_activate(context: Any = None) -> None:
    """Enable Google Auth provider."""
    logging_service.info("google_auth.package.activated", context=str(context))


@on_deactivate
async def handle_deactivate(context: Any = None) -> None:
    """Disable Google Auth provider."""
    logging_service.info("google_auth.package.deactivated", context=str(context))


@on_uninstall
async def handle_uninstall(context: Any = None) -> None:
    """Clean up Google Auth provider on uninstall."""
    logging_service.info("google_auth.package.uninstalled", context=str(context))
