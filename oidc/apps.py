import logging
from inspect import signature

from django.apps import AppConfig
from django.contrib.auth.signals import user_logged_in

logger = logging.getLogger("sentry.auth.oidc")


def on_sso_user_logged_in(sender, request=None, user=None, **kwargs):
    """Finish the group sync for logins that bypass ``update_identity``.

    New accounts (created during the login) and logins interrupted by a
    two-factor challenge never pass through ``update_identity``; for them
    this receiver runs the sync right after the login is finalized. It is a
    no-op when the current request is not the tail of an SSO login pipeline
    (e.g. a plain password login) or when group synchronization is disabled.
    """
    try:
        if request is None or user is None or user.id is None:
            return
        if getattr(user, "is_authenticated", False) is False:
            return
        if not _group_sync_enabled():
            return

        from .constants import (
            GROUP_MAPPING_FILE,
            GROUP_MAPPING_INLINE,
            GROUPS_STATE_KEY,
        )

        helper = _get_auth_helper_for_request(request)
        if helper is None:
            return

        from .group_sync import (
            apply_group_sync,
            has_matching_org_role,
            load_group_mapping,
            log_sync_result,
        )

        groups = helper.fetch_state(GROUPS_STATE_KEY)
        if groups is None:
            return

        # Sanity check: the groups belong to the user the pipeline resolved
        # for this organization; never apply them to a different account.
        identity = helper.fetch_state("user") or {}
        expected_email = identity.get("email")
        if expected_email and user.email and str(expected_email).lower() != user.email.lower():
            logger.warning(
                "group-sync aborted: the user logging in (%s) does not match "
                "the SSO pipeline identity (%s)",
                user.email,
                expected_email,
            )
            return

        organization_id = getattr(helper.organization, "id", None)
        if organization_id is None:
            return

        mapping = load_group_mapping(GROUP_MAPPING_FILE, GROUP_MAPPING_INLINE)
        if mapping.deny_unmapped and not has_matching_org_role(mapping, groups):
            # Such a login was already rejected at build_identity; never sync
            # a state that is supposed to be denied. Consume the state and bail.
            logger.warning(
                "group-sync skipped (user_logged_in receiver): denyUnmapped is set "
                "and no orgRoles group matches for user %s",
                user.id,
            )
            try:
                helper.bind_state(GROUPS_STATE_KEY, None)
            except Exception:  # noqa: BLE001 - consuming the state is best effort
                logger.exception("group-sync failed to consume the pipeline groups state")
            return
        result = apply_group_sync(
            organization_id=organization_id,
            user_id=user.id,
            mapping=mapping,
            groups=groups,
        )
        log_sync_result(
            result,
            mapping=mapping,
            groups=groups,
            organization_id=organization_id,
            user_id=user.id,
        )

        # Consume the state so a later login in the same session (e.g. after
        # a two-factor round trip) cannot re-trigger the sync.
        try:
            helper.bind_state(GROUPS_STATE_KEY, None)
        except Exception:  # noqa: BLE001 - consuming the state is best effort
            logger.exception("group-sync failed to consume the pipeline groups state")
    except Exception:  # noqa: BLE001 - a signal handler must never break the login
        logger.exception("group-sync (user_logged_in receiver) failed")


def _group_sync_enabled() -> bool:
    from . import constants

    return bool(constants.GROUP_SYNC_ENABLED)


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
        # flag itself, so toggling the setting does not require an app reload
        # of the registration.
        user_logged_in.connect(on_sso_user_logged_in, weak=False)
