from __future__ import annotations

import secrets
import uuid

from hyperrr.domain.events import Event, event_bus
from hyperrr.infrastructure.database.repository import Repository
from hyperrr.packages.customer.enums import CustomerStatus
from hyperrr.packages.customer.objects import Customer

from .provider import GoogleAuthProvider
from .schemas import (
    GoogleAuthLoginResponse,
    GoogleAuthUrlResponse,
)
from .settings import GoogleAuthSettings


class GenerateGoogleAuthUrlWorkflow:
    """Generate state, nonce, and Google OAuth authorization URL."""

    async def run(
        self,
        settings: GoogleAuthSettings,
        state: str | None = None,
        nonce: str | None = None,
    ) -> GoogleAuthUrlResponse:
        auth_state = state or secrets.token_urlsafe(24)
        auth_nonce = nonce or secrets.token_urlsafe(24)

        provider = GoogleAuthProvider(settings=settings)
        url = provider.authorization_url(state=auth_state, nonce=auth_nonce)

        return GoogleAuthUrlResponse(
            authorization_url=url,
            state=auth_state,
            nonce=auth_nonce,
        )


class GoogleLoginWorkflow:
    """
    Handle Google OAuth callback, verify ID token, reconcile Customer, and generate session token.
    """

    async def run(
        self,
        *,
        settings: GoogleAuthSettings,
        code: str,
        state: str,
        nonce: str | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
    ) -> GoogleAuthLoginResponse:
        provider = GoogleAuthProvider(settings=settings)
        profile = await provider.authenticate(code=code, nonce=nonce)

        repo = Repository(Customer)
        customer = await repo.find_one(email=profile.email)

        is_new = False
        if not customer:
            is_new = True
            names = (profile.name or "Customer").split(" ", 1)
            first_name = names[0]
            last_name = names[1] if len(names) > 1 else ""

            customer = Customer(
                id=f"cst_{uuid.uuid4().hex[:16]}",
                identity_user_id=f"usr_{uuid.uuid4().hex[:16]}",
                status=CustomerStatus.ACTIVE,
                first_name=first_name,
                last_name=last_name,
                display_name=profile.name or profile.email,
                email=profile.email,
                metadata={
                    "oauth_provider": "google",
                    "oauth_provider_uid": profile.provider_uid,
                    "avatar_url": profile.avatar_url,
                },
            )
            await repo.create(customer)

            await event_bus.publish(
                Event(
                    name="customer.created",
                    payload={
                        "customer_id": customer.id,
                        "email": customer.email,
                        "source": "google_oauth2",
                    },
                ),
            )
        else:
            meta = customer.metadata or {}
            meta["oauth_provider"] = "google"
            meta["oauth_provider_uid"] = profile.provider_uid
            if profile.avatar_url:
                meta["avatar_url"] = profile.avatar_url
            customer.metadata = meta
            await repo.save(customer)

        session_token = f"sess_goog_{secrets.token_urlsafe(32)}"

        await event_bus.publish(
            Event(
                name="auth.login.success",
                payload={
                    "customer_id": customer.id,
                    "provider": "google",
                    "email": customer.email,
                    "ip_address": ip_address,
                },
            ),
        )

        return GoogleAuthLoginResponse(
            customer_id=customer.id,
            email=customer.email,
            display_name=customer.display_name,
            is_new_customer=is_new,
            session_token=session_token,
            profile=profile,
        )

