import logging
from inspect import signature

from django.apps import AppConfig
from django.contrib.auth.signals import user_logged_in

logger = logging.getLogger("sentry.auth.oidc")


def on_sso_user_logged_in(sender, request=None, user=None, **kwargs):
    """Mark the user's email as verified from the trusted IdP claim.

    Runs after every login with ``OIDC_TRUST_EMAIL_VERIFIED`` active. It is a
    no-op when the current request is not the tail of an SSO login pipeline
    (e.g. a plain password login). The pipeline state's ``user`` entry is the
    identity ``build_identity`` produced, which carries the normalized
    ``email_verified`` claim and the IdP address it applies to.
    """
    try:
        if request is None or user is None or user.id is None:
            return
        if getattr(user, "is_authenticated", False) is False:
            return

        from .constants import OIDC_TRUST_EMAIL_VERIFIED
        from .email_verified import mark_email_verified_from_idp

        if not OIDC_TRUST_EMAIL_VERIFIED:
            return

        helper = _get_auth_helper_for_request(request)
        if helper is None:
            return

        identity = helper.fetch_state("user") or {}
        if identity.get("email_verified") is not True or not identity.get("email"):
            return
        if mark_email_verified_from_idp(user_id=user.id, email=identity["email"]):
            logger.info(
                "the trusted IdP email_verified claim marked the user's email verified (user %s)",
                user.id,
            )
    except Exception:  # noqa: BLE001 - a signal handler must never break the login
        logger.exception("email_verified mark (user_logged_in receiver) failed")


def _get_auth_helper_for_request(request):
    try:
        from sentry.auth.helper import AuthHelper
    except Exception:  # noqa: BLE001 - import problems must never break the login
        return None
    get_for_request = getattr(AuthHelper, "get_for_request", None)
    if get_for_request is None:
        return None
    try:
        return get_for_request(request)
    except Exception:  # noqa: BLE001 - no in-flight SSO pipeline state
        return None


class Config(AppConfig):
    name = "oidc"

    def ready(self):
        from sentry import auth

        from .provider import OIDCProvider

        # In Sentry 25.3.0, the signature of `ProviderManager.register()` changed:
        # Instead of providing the key as a parameter, it is now expected to be a
        # property of the provider class.
        if len(signature(auth.register).parameters) == 1:
            auth.register(OIDCProvider)
        else:
            auth.register("oidc", OIDCProvider)

        # The receiver is registered unconditionally and checks the feature
        # flag itself.
        user_logged_in.connect(on_sso_user_logged_in, weak=False)

        # Register the provider in Sentry's trusted-provider registry so the
        # IdP's email_verified claim suppresses the signup confirmation email
        # (new accounts); existing accounts are covered by the receiver.
        from . import constants
        from .email_verified import trust_oidc_email_verified_claims

        if constants.OIDC_TRUST_EMAIL_VERIFIED:
            trust_oidc_email_verified_claims()
