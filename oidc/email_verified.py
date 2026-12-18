"""Trust the IdP's ``email_verified`` claim (``OIDC_TRUST_EMAIL_VERIFIED``).

When the setting is active, the provider key is registered in Sentry's list
of trusted providers
(``sentry.auth.email_verification.TRUSTED_EMAIL_VERIFIED_PROVIDERS``), which
makes Sentry honor the claim during signup (no confirmation email, the new
user's email is marked verified), and the plugin marks the email of
existing users verified on login/refresh.
"""

from __future__ import annotations

import logging

logger = logging.getLogger("sentry.auth.oidc")

#: Provider key the trust registration applies to.
PROVIDER_KEY = "oidc"


def normalize_email_verified(value) -> bool:
    """Coerce the IdP's ``email_verified`` claim to a real ``bool``.

    Some providers (e.g. Keycloak) deliver JSON booleans, others the string
    ``"true"``/``"false"`` (cf. ``normalize_email_verified`` in Sentry's
    Google/GitHub providers). Only ``True`` or a case-insensitive
    ``"true"`` counts as verified; anything else (including missing) is
    ``False``. Sentry's trust check requires a strict ``is True``, so the
    normalization must happen before the identity is built.
    """
    if isinstance(value, bool):
        return value
    return isinstance(value, str) and value.strip().lower() == "true"


def trust_oidc_email_verified_claims() -> None:
    """Register ``PROVIDER_KEY`` in Sentry's trusted-provider registry.

    Sentry consults ``sentry.auth.email_verification.TRUSTED_EMAIL_VERIFIED_PROVIDERS``
    at call time (``is_email_verified_by_trusted_provider``), so replacing the
    module attribute with a superset is sufficient; no other module copies
    the constant at import time. Versions without the module or constant
    (different Sentry releases) degrade to a warning.
    """
    try:
        from sentry.auth import email_verification as ev
    except Exception:  # noqa: BLE001 - unexpected Sentry layout
        logger.warning(
            "OIDC_TRUST_EMAIL_VERIFIED: sentry.auth.email_verification is not "
            "available in this Sentry version; the email_verified claim cannot "
            "be trusted. The confirmation email flow behaves as before."
        )
        return

    registry = getattr(ev, "TRUSTED_EMAIL_VERIFIED_PROVIDERS", None)
    if registry is None:
        logger.warning(
            "OIDC_TRUST_EMAIL_VERIFIED: TRUSTED_EMAIL_VERIFIED_PROVIDERS not found "
            "in this Sentry version; the email_verified claim cannot be trusted. "
            "The confirmation email flow behaves as before."
        )
        return

    if PROVIDER_KEY in registry:
        return
    try:
        ev.TRUSTED_EMAIL_VERIFIED_PROVIDERS = frozenset(registry) | {PROVIDER_KEY}
    except TypeError as exc:
        logger.warning(
            "OIDC_TRUST_EMAIL_VERIFIED: could not extend TRUSTED_EMAIL_VERIFIED_PROVIDERS: %s",
            exc,
        )


def mark_email_verified_from_idp(*, user_id, email) -> bool:
    """Mark the user's ``UserEmail`` row for exactly this address as verified.

    Uses Sentry's user-service API (``verify_user_email``), which handles
    the outbox bookkeeping of ``UserEmail`` writes and is a no-op (returning
    ``False``) when the address does not match or is already verified.
    """
    if not email:
        return False
    try:
        from sentry.users.services.user.service import user_service
    except ImportError:
        # Different Sentry layout: announce once-visible degradation, never
        # break the login or the refresh.
        logger.warning(
            "OIDC_TRUST_EMAIL_VERIFIED: the Sentry user service API is not "
            "available in this version; skipping the email verification mark "
            "(user %s)",
            user_id,
        )
        return False
    return bool(user_service.verify_user_email(email=str(email), user_id=user_id))
