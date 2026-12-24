"""Sign-in through a Cloudflare Access application in front of the backend.

Opt-in: inert unless both ``OMNIVOICE_ACCESS_TEAM_DOMAIN`` and
``OMNIVOICE_ACCESS_AUD`` are set. Access adds a signed ``Cf-Access-Jwt-Assertion``
header to every request it lets through. The signature, issuer, audience and
expiry are verified here, so a client that reaches the backend directly cannot
forge an identity. Who may enter is decided by the Access policy; members get
consumption rights, and only ``OMNIVOICE_ACCESS_ADMIN_EMAILS`` get administration.

Service tokens carry no e-mail and gain nothing here: they keep presenting the
API key.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import threading
import time
import urllib.request

logger = logging.getLogger("omnivoice.access")

HEADER = b"cf-access-jwt-assertion"
STATE_KEY = "cf_access_email"
_TEAM_RE = re.compile(r"^[a-z0-9-]+\.cloudflareaccess\.com$")
_MAX_TOKEN_BYTES = 16 * 1024
_KEYS_TTL_SECONDS = 6 * 60 * 60
_RETRY_SECONDS = 30
_CLOCK_SKEW_SECONDS = 30


def team_domain() -> str | None:
    value = os.environ.get("OMNIVOICE_ACCESS_TEAM_DOMAIN", "").strip().lower()
    return value if _TEAM_RE.match(value) else None


def audience() -> str | None:
    return os.environ.get("OMNIVOICE_ACCESS_AUD", "").strip() or None


def is_admin_email(email: str) -> bool:
    configured = os.environ.get("OMNIVOICE_ACCESS_ADMIN_EMAILS", "")
    return email in {item.strip().lower() for item in configured.split(",") if item.strip()}


def _b64(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def _fetch_jwks(team: str) -> list[dict]:
    with urllib.request.urlopen(  # noqa: S310 - https and a validated host
        f"https://{team}/cdn-cgi/access/certs", timeout=5
    ) as response:
        return json.loads(response.read(256 * 1024))["keys"]


class _KeyCache:
    """Signing keys of one team, refreshed when stale or on an unknown key id."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._team: str | None = None
        self._keys: dict = {}
        self._loaded_at = 0.0
        self._tried_at = float("-inf")

    def cached(self, team: str, kid: str):
        if self._team == team and time.monotonic() - self._loaded_at < _KEYS_TTL_SECONDS:
            return self._keys.get(kid)
        return None

    def get(self, team: str, kid: str):
        """Blocking: call from a worker thread."""
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

        with self._lock:
            key = self.cached(team, kid)
            now = time.monotonic()
            if key is not None or (self._team == team and now - self._tried_at < _RETRY_SECONDS):
                return key
            self._team, self._tried_at = team, now
            try:
                keys = {
                    item["kid"]: RSAPublicNumbers(
                        int.from_bytes(_b64(item["e"]), "big"),
                        int.from_bytes(_b64(item["n"]), "big"),
                    ).public_key()
                    for item in _fetch_jwks(team)
                    if item.get("kty") == "RSA"
                }
            except Exception as exc:  # network or malformed reply: fail closed
                logger.warning("Cloudflare Access keys unavailable: %s", type(exc).__name__)
                self._keys = {}
                return None
            self._keys, self._loaded_at = keys, now
            return keys.get(kid)


_keys = _KeyCache()


async def verified_email(token: str) -> str | None:
    """The e-mail a valid Access token proves, or None."""
    team, aud = team_domain(), audience()
    if not team or not aud or not token or len(token) > _MAX_TOKEN_BYTES:
        return None
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
    from cryptography.hazmat.primitives.hashes import SHA256

    try:
        head, body, signature = token.split(".")
        header = json.loads(_b64(head))
        kid = header["kid"]
        if header["alg"] != "RS256" or not isinstance(kid, str):
            return None
        key = _keys.cached(team, kid) or await asyncio.to_thread(_keys.get, team, kid)
        if key is None:
            return None
        key.verify(_b64(signature), f"{head}.{body}".encode("ascii"), PKCS1v15(), SHA256())
        claims = json.loads(_b64(body))
        audiences = claims["aud"]
        if isinstance(audiences, str):
            audiences = [audiences]
        now = time.time()
        if (
            claims["iss"] != f"https://{team}"
            or aud not in audiences
            or float(claims["exp"]) <= now
            or float(claims.get("nbf", 0)) > now + _CLOCK_SKEW_SECONDS
        ):
            return None
        email = claims.get("email")
        return email.strip().lower() or None if isinstance(email, str) else None
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return None


class CloudflareAccessMiddleware:
    """Record the verified identity before any gate resolves the principal."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            state = scope.setdefault("state", {})
            state.pop(STATE_KEY, None)
            for name, value in scope.get("headers") or ():
                if name.lower() == HEADER:
                    email = await verified_email(value.decode("latin-1"))
                    if email:
                        state[STATE_KEY] = email
                    break
        await self.app(scope, receive, send)
