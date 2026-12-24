"""Cloudflare Access sign-in: token verification, rights and gate wiring."""

from __future__ import annotations

import base64
import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.hashes import SHA256
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

TEAM = "example-team.cloudflareaccess.com"
AUD = "a" * 64
MASTER = "MASTER_DO_NOT_LEAK_access"
ORIGIN = "https://voice.example.test"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _token(key=KEY, alg="RS256", kid="k1", **overrides) -> str:
    claims = {
        "iss": f"https://{TEAM}",
        "aud": [AUD],
        "exp": time.time() + 600,
        "nbf": time.time() - 5,
        "email": "member@example.test",
        **overrides,
    }
    claims = {name: value for name, value in claims.items() if value is not None}
    body = ".".join(
        _b64(json.dumps(part).encode()) for part in ({"alg": alg, "kid": kid}, claims)
    )
    return f"{body}.{_b64(key.sign(body.encode(), PKCS1v15(), SHA256()))}"


@pytest.fixture
def access(monkeypatch):
    from core import cloudflare_access

    numbers = KEY.public_key().public_numbers()
    jwk = {
        "kid": "k1",
        "kty": "RSA",
        "n": _b64(numbers.n.to_bytes(256, "big")),
        "e": _b64(numbers.e.to_bytes(3, "big")),
    }
    monkeypatch.setenv("OMNIVOICE_ACCESS_TEAM_DOMAIN", TEAM)
    monkeypatch.setenv("OMNIVOICE_ACCESS_AUD", AUD)
    monkeypatch.setenv("OMNIVOICE_ACCESS_ADMIN_EMAILS", "Owner@example.test")
    monkeypatch.setenv("OMNIVOICE_API_KEY", MASTER)
    monkeypatch.setenv("OMNIVOICE_SERVER_MODE", "1")
    monkeypatch.delenv("OMNIVOICE_TRUSTED_NETWORKS", raising=False)
    monkeypatch.setattr(cloudflare_access, "_keys", cloudflare_access._KeyCache())
    monkeypatch.setattr(cloudflare_access, "_fetch_jwks", lambda team: [jwk])
    return cloudflare_access


@pytest.fixture
def client(access):
    from api.dependencies import require_admin, require_admin_action
    from core.auth import principal_for

    app = FastAPI()

    def who(request: Request):
        principal = principal_for(request)
        return {"kind": principal.kind.value, "admin": principal.remote_admin}

    app.get("/who")(who)
    app.get("/system/info", dependencies=[Depends(require_admin)])(who)
    app.get("/system/logs", dependencies=[Depends(require_admin)])(who)
    app.post("/clean-audio", dependencies=[Depends(require_admin)])(who)
    app.post("/system/set-env", dependencies=[Depends(require_admin)])(who)
    app.get("/system/diagnose", dependencies=[Depends(require_admin_action)])(who)
    app.add_middleware(access.CloudflareAccessMiddleware)
    return TestClient(app, base_url=ORIGIN)


def _headers(token, **extra):
    return {"Cf-Access-Jwt-Assertion": token, **extra}


SAFE = {"Origin": ORIGIN, "X-VoiceStudio-CSRF": "1", "Sec-Fetch-Site": "same-origin"}


def test_member_consumes_but_does_not_administer(client):
    headers = _headers(_token(), **SAFE)
    assert client.get("/who", headers=headers).json() == {
        "kind": "cloudflare_access",
        "admin": False,
    }
    assert client.get("/system/info", headers=headers).status_code == 200
    assert client.post("/clean-audio", headers=headers).status_code == 200
    for refused in (
        client.get("/system/logs", headers=headers),
        client.post("/system/set-env", headers=headers),
        client.get("/system/diagnose", headers=headers),
    ):
        assert refused.status_code == 403
        # Naming the key would swap the whole app for the login form.
        assert "admin api key" not in refused.json()["detail"].lower()


def test_listed_admin_administers_and_stays_behind_csrf(client):
    token = _token(email="owner@example.test")
    assert client.get("/system/logs", headers=_headers(token)).status_code == 200
    assert client.post("/system/set-env", headers=_headers(token, **SAFE)).status_code == 200
    assert client.post("/system/set-env", headers=_headers(token)).status_code == 403
    foreign = {**SAFE, "Origin": "https://evil.example"}
    assert client.post("/system/set-env", headers=_headers(token, **foreign)).status_code == 403


def test_member_post_without_csrf_is_refused(client):
    assert client.post("/clean-audio", headers=_headers(_token())).status_code == 403


@pytest.mark.parametrize(
    "token",
    [
        _token(key=OTHER_KEY),
        _token(alg="none"),
        _token(kid="unknown"),
        _token(aud=["b" * 64]),
        _token(iss="https://other.cloudflareaccess.com"),
        _token(exp=time.time() - 1),
        _token(exp=None),
        _token(nbf=time.time() + 600),
        _token(email=None, common_name="service.access"),
        _token(email=""),
        "not-a-token",
        "a.b.c",
        "",
    ],
)
def test_unproven_identity_gets_nothing(client, token):
    assert client.get("/who", headers=_headers(token)).json()["kind"] == "anonymous"


@pytest.mark.parametrize(
    "missing", ["OMNIVOICE_ACCESS_TEAM_DOMAIN", "OMNIVOICE_ACCESS_AUD", "OMNIVOICE_API_KEY"]
)
def test_inert_unless_configured(client, monkeypatch, missing):
    monkeypatch.delenv(missing)
    assert client.get("/who", headers=_headers(_token())).json()["kind"] == "anonymous"


def test_unavailable_keys_fail_closed_without_hammering(client, access, monkeypatch):
    calls = []

    def fail(team):
        calls.append(team)
        raise OSError("offline")

    monkeypatch.setattr(access, "_fetch_jwks", fail)
    for _ in range(3):
        assert client.get("/who", headers=_headers(_token())).json()["kind"] == "anonymous"
    assert len(calls) == 1


def test_explicit_credentials_win_and_stale_cookie_does_not_lock_out(client):
    key = _headers(_token(), Authorization=f"Bearer {MASTER}")
    assert client.get("/who", headers=key).json()["kind"] == "api_key"
    wrong = _headers(_token(), Authorization="Bearer wrong")
    assert client.get("/who", headers=wrong).json()["kind"] == "anonymous"
    stale = _headers(_token(), Cookie="ov_session=expired")
    assert client.get("/who", headers=stale).json()["kind"] == "cloudflare_access"


def test_real_app_verifies_identity_outside_the_gates():
    """Middleware added later runs earlier; the first principal read is final."""
    from pathlib import Path

    source = (Path(__file__).parents[1] / "backend" / "main.py").read_text(encoding="utf-8")
    order = [
        source.index(f"app.add_middleware({name}")
        for name in ("BearerKeyMiddleware", "BrowserGuardMiddleware", "CloudflareAccessMiddleware")
    ]
    assert order == sorted(order)
    assert "PrincipalKind.ACCESS," in source
