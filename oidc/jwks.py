"""Verification of JWTs against a JWK Set (JWKS).

Used to validate an access token that carries the groups claim. Only the
signature, the ``iss`` and the expiry of the token are verified; ``aud`` is
deliberately *not* verified because access tokens of popular identity
providers (e.g. Keycloak) are issued for the ``account`` audience rather than
the SSO client's audience.
"""

from __future__ import annotations

import base64
import json
import logging
import time
from typing import Any

import requests

from .exceptions import GroupSyncConfigurationError

logger = logging.getLogger("sentry.auth.oidc")

#: Allowed signature algorithms. Restricted to asymmetric algorithms that are
#: served by identity provider JWKS endpoints (RSA and EC key pairs).
ALLOWED_ALGORITHMS = ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512")

#: Lifetime of the JWKS cache per endpoint.
JWKS_CACHE_TTL_SECONDS = 60 * 60

_JWKS_CACHE: dict[str, tuple[float, dict[str, dict[str, Any]]]] = {}


def _b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def jwk_to_public_key(jwk: dict[str, Any]):
    """Convert a JWK (JSON Web Key) document into a ``cryptography`` public key."""
    key_id = jwk.get("kid")
    kty = jwk.get("kty")
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
    except ImportError as exc:  # pragma: no cover
        raise GroupSyncConfigurationError(
            "The 'cryptography' package is required for group synchronization"
        ) from exc

    if kty == "RSA":
        try:
            modulus = int.from_bytes(_b64url_decode(jwk["n"]), "big")
            exponent = int.from_bytes(_b64url_decode(jwk["e"]), "big")
            return rsa.RSAPublicNumbers(exponent, modulus).public_key()
        except (KeyError, TypeError, ValueError) as exc:
            raise GroupSyncConfigurationError(f"JWK key {key_id!r} is not a valid RSA key") from exc

    if kty == "EC":
        curves = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}
        curve = curves.get(jwk.get("crv", ""))
        if curve is None:
            raise GroupSyncConfigurationError(
                f"JWK key {key_id!r} uses an unsupported elliptic curve {jwk.get('crv')!r}"
            )
        try:
            numbers = ec.EllipticCurvePublicNumbers(
                x=int.from_bytes(_b64url_decode(jwk["x"]).lstrip(b"\x00"), "big"),
                y=int.from_bytes(_b64url_decode(jwk["y"]).lstrip(b"\x00"), "big"),
                curve=curve(),
            )
            return numbers.public_key()
        except (KeyError, TypeError, ValueError) as exc:
            raise GroupSyncConfigurationError(f"JWK key {key_id!r} is not a valid EC key") from exc

    raise GroupSyncConfigurationError(
        f"Unsupported JWK key type {kty!r} (kid={key_id!r}); supported types are 'RSA' and 'EC'"
    )


def fetch_jwks(
    url: str, *, force_refresh: bool = False, ttl: float = JWKS_CACHE_TTL_SECONDS
) -> dict[str, dict[str, Any]]:
    """Fetch and cache the JWKS at ``url``, keyed by ``kid``.

    The cache is refreshed transparently after ``ttl`` seconds. Callers may
    force a refresh, for example when a ``kid`` is not found yet (key rotation).
    """
    now = time.monotonic()
    cached = _JWKS_CACHE.get(url)
    if cached is not None and not force_refresh and now - cached[0] < ttl:
        return cached[1]

    if not url:
        raise GroupSyncConfigurationError("No JWKS endpoint is configured")

    try:
        response = requests.get(url, timeout=20.0)
        payload = response.json()
    except Exception as exc:
        raise GroupSyncConfigurationError(f"Could not fetch the JWKS from {url}") from exc

    keys: dict[str, dict[str, Any]] = {}
    for key in payload.get("keys", []):
        kid = key.get("kid")
        if isinstance(kid, str) and kid:
            keys[kid] = key

    _JWKS_CACHE[url] = (now, keys)
    return keys


def get_jwk(url: str, kid: str) -> dict[str, Any] | None:
    jwk = fetch_jwks(url).get(kid)
    if jwk is None:
        # The key may have rotated: reload the JWKS once, uncached.
        jwk = fetch_jwks(url, force_refresh=True).get(kid)
    return jwk


def clear_jwks_cache() -> None:
    """Drop all cached JWKS (exposed for tests)."""
    _JWKS_CACHE.clear()


def decode_header(token: str) -> dict[str, Any]:
    try:
        segments = token.split(".")
        if len(segments) != 3:
            raise ValueError("unexpected token format")
        header = json.loads(_b64url_decode(segments[0]))
    except Exception as exc:
        raise GroupSyncConfigurationError("Could not parse the access token") from exc
    if not isinstance(header, dict):
        raise GroupSyncConfigurationError("Could not parse the access token header")
    return header


def decode_payload(token: str) -> dict[str, Any]:
    try:
        segments = token.split(".")
        if len(segments) != 3:
            raise ValueError("unexpected token format")
        payload = json.loads(_b64url_decode(segments[1]))
    except Exception as exc:
        raise GroupSyncConfigurationError("Could not parse the access token payload") from exc
    if not isinstance(payload, dict):
        raise GroupSyncConfigurationError("Could not parse the access token payload")
    return payload


def verify_jwt(token: str, *, issuer: str, jwks_url: str) -> dict[str, Any]:
    """Verify the signature of ``token`` against the JWKS and check ``iss``/``exp``.

    Returns the token payload. Raises :class:`~oidc.exceptions.GroupSyncConfigurationError`
    when the token is malformed, unsigned by a known key, issued by a different
    issuer, or expired. ``aud`` is not checked.
    """
    try:
        import jwt
    except ImportError as exc:  # pragma: no cover
        raise GroupSyncConfigurationError(
            "The 'pyjwt' package is required for group synchronization"
        ) from exc

    header = decode_header(token)
    algorithm = header.get("alg")
    if algorithm not in ALLOWED_ALGORITHMS:
        raise GroupSyncConfigurationError(
            f"The access token uses an unsupported signature algorithm {algorithm!r}"
        )
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise GroupSyncConfigurationError("The access token header is missing a 'kid'")

    jwk = get_jwk(jwks_url, kid)
    if jwk is None:
        raise GroupSyncConfigurationError(
            "No key matching the access token was found at the JWKS endpoint"
        )
    public_key = jwk_to_public_key(jwk)

    try:
        # PyJWT verifies the signature, the issuer (via ``issuer``) and the
        # expiration date. ``aud`` is deliberately not verified (see module doc).
        return jwt.decode(
            token,
            key=public_key,
            algorithms=[algorithm],
            issuer=issuer,
            options={"verify_aud": False},
        )
    except GroupSyncConfigurationError:
        raise
    except Exception as exc:
        logger.debug("Access token verification failed: %s", exc)
        raise GroupSyncConfigurationError("The access token could not be validated") from exc
