from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from httpx2 import ASGITransport, AsyncClient

import hyperrr
from hyperrr.infrastructure.database.repository import _in_memory_store
from hyperrr.infrastructure.http.app import create_app
from hyperrr.infrastructure.http.compiler import AppCompiler
from hyperrr.packages.customer.package import CustomerPackage
from hyperrr.registry.package_registry import PackageRegistry

from ...package import GoogleAuthPackage
from ...schemas import OAuthProfile


@pytest.mark.asyncio
async def test_live_google_auth_http_endpoints():
    _in_memory_store.clear()

    registry = PackageRegistry()
    registry.register(CustomerPackage())
    registry.register(GoogleAuthPackage())

    runtime = hyperrr.HyperrrRuntime()
    app = create_app(runtime=runtime)
    compiler = AppCompiler(runtime=runtime, registry=registry)
    compiler.compile(app=app)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. GET /api/v1/auth/google/url
        res_url = await client.get("/api/v1/auth/google/url?state=test_state_1&nonce=test_nonce_1")
        assert res_url.status_code == 200
        url_data = res_url.json()
        assert "authorization_url" in url_data
        assert "accounts.google.com" in url_data["authorization_url"]
        assert url_data["state"] == "test_state_1"

        # 2. POST /api/v1/auth/google/callback (First login -> New customer created)
        mock_profile = OAuthProfile(
            provider_id="google_oauth2",
            provider_uid="goog_uid_998877",
            email="sam.google@example.com",
            name="Sam Altman",
            avatar_url="https://lh3.googleusercontent.com/avatar.png",
        )

        with patch(
            "extensions.google_auth.provider.GoogleAuthProvider.authenticate",
            new_callable=AsyncMock,
        ) as mock_auth:
            mock_auth.return_value = mock_profile

            res_login1 = await client.post(
                "/api/v1/auth/google/callback",
                json={
                    "code": "auth_code_xyz",
                    "state": "test_state_1",
                    "nonce": "test_nonce_1",
                },
            )

            assert res_login1.status_code in (200, 201)
            data1 = res_login1.json()
            assert data1["email"] == "sam.google@example.com"
            assert data1["is_new_customer"] is True
            assert "sess_goog_" in data1["session_token"]
            assert data1["customer_id"].startswith("cst_")

            # 3. POST /api/v1/auth/google/callback (Second login -> Existing customer reconciled)
            res_login2 = await client.post(
                "/api/v1/auth/google/callback",
                json={
                    "code": "auth_code_2",
                    "state": "test_state_2",
                    "nonce": "test_nonce_2",
                },
            )

            assert res_login2.status_code in (200, 201)
            data2 = res_login2.json()
            assert data2["email"] == "sam.google@example.com"
            assert data2["is_new_customer"] is False
            assert data2["customer_id"] == data1["customer_id"]


