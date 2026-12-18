from __future__ import annotations

import logging
import time
from collections.abc import Callable

import requests
from django.http import HttpRequest
from sentry.auth.exceptions import IdentityNotValid
from sentry.auth.provider import MigratingIdentityId
from sentry.auth.providers.oauth2 import OAuth2Callback, OAuth2Login, OAuth2Provider
from sentry.auth.services.auth.model import RpcAuthProvider
from sentry.organizations.services.organization.model import RpcOrganization
from sentry.plugins.base.response import DeferredResponse

from .constants import (
    AUTHORIZATION_ENDPOINT,
    CLIENT_ID,
    CLIENT_SECRET,
    DATA_VERSION,
    GROUP_MAPPING_FILE,
    GROUP_MAPPING_INLINE,
    GROUP_SYNC_ENABLED,
    GROUPS_CLAIM_SOURCE,
    GROUPS_STATE_KEY,
    PROVIDER_NAME,
    SCOPE,
    TOKEN_ENDPOINT,
    USERINFO_ENDPOINT,
    USERINFO_NAME_CLAIM,
)
from .exceptions import GroupSyncConfigurationError, GroupSyncError
from .views import FetchUser, oidc_configure_view

logger = logging.getLogger("sentry.auth.oidc")


class OIDCLogin(OAuth2Login):
    authorize_url = AUTHORIZATION_ENDPOINT
    client_id = CLIENT_ID
    scope = SCOPE

    def __init__(self, client_id, domains=None):
        self.domains = domains
        super().__init__(client_id=client_id)

    def get_authorize_params(self, state, redirect_uri):
        params = super().get_authorize_params(state, redirect_uri)
        # TODO(dcramer): ideally we could look at the current resulting state
        # when an existing auth happens, and if they're missing a refresh_token
        # we should re-prompt them a second time with ``approval_prompt=force``
        params["approval_prompt"] = "force"
        params["access_type"] = "offline"
        return params


class OIDCProvider(OAuth2Provider):
    name = PROVIDER_NAME
    key = "oidc"

    def __init__(self, domain=None, domains=None, version=None, **config):
        if domain:
            if domains:
                domains.append(domain)
            else:
                domains = [domain]
        self.domains = domains
        # if a domain is not configured this is part of the setup pipeline
        # this is a bit complex in Sentry's SSO implementation as we don't
        # provide a great way to get initial state for new setup pipelines
        # vs missing state in case of migrations.
        version = DATA_VERSION if domains is None else None
        self.version = version
        super().__init__(**config)

    def get_client_id(self):
        return CLIENT_ID

    def get_client_secret(self):
        return CLIENT_SECRET

    def get_configure_view(
        self,
    ) -> Callable[[HttpRequest, RpcOrganization, RpcAuthProvider], DeferredResponse]:
        return oidc_configure_view

    def get_auth_pipeline(self):
        return [
            OIDCLogin(domains=self.domains, client_id=self.get_client_id()),
            OAuth2Callback(
                access_token_url=TOKEN_ENDPOINT,
                client_id=self.get_client_id(),
                client_secret=self.get_client_secret(),
            ),
            FetchUser(domains=self.domains, version=self.version),
        ]

    def get_refresh_token_url(self):
        return TOKEN_ENDPOINT

    def build_config(self, state):
        return {"domains": [state["domain"]], "version": DATA_VERSION}

    def get_user_info(self, bearer_token):
        endpoint = USERINFO_ENDPOINT
        bearer_auth = "Bearer " + bearer_token
        retry_codes = [429, 500, 502, 503, 504]
        for retry in range(10):
            if retry > 10:
                return {}
            r = requests.get(
                endpoint + "?schema=openid",
                headers={"Authorization": bearer_auth},
                timeout=20.0,
            )
            if r.status_code in retry_codes:
                wait_time = 2**retry * 0.1
                time.sleep(wait_time)
                continue
            return r.json()

    def build_identity(self, state):
        data = state["data"]
        user_data = state["user"]

        bearer_token = data["access_token"]
        user_info = self.get_user_info(bearer_token)

        # XXX(epurkhiser): We initially were using the email as the id key.
        # This caused account dupes on domain changes. Migrate to the
        # account-unique sub key.
        user_id = MigratingIdentityId(id=user_data["sub"], legacy_id=user_data["email"])

        identity = {
            "id": user_id,
            "email": user_info.get("email"),
            "name": user_info.get(USERINFO_NAME_CLAIM),
            "data": self.get_oauth_data(data),
            "email_verified": user_info.get("email_verified"),
        }

        if GROUP_SYNC_ENABLED:
            # Imported lazily: with the feature disabled the group-sync
            # module (and its Sentry dependencies) stay unloaded.
            from . import group_sync

            # Validate the mapping and the groups claim up front. Any problem
            # here rejects the interactive login with a user-facing message
            # (IdentityNotValid renders the pipeline error screen); the
            # detailed reason is kept in the logs. The actual membership sync
            # runs once the identity and the organization membership are
            # established.
            try:
                groups = group_sync.resolve_groups_for_login(
                    id_token_payload=user_data,
                    userinfo=user_info,
                    access_token=bearer_token,
                )
                _bind_groups_to_pipeline_state(self, groups)
                # Re-loading the mapping here surfaces a missing or corrupt
                # mapping file to the user at login time instead
                # of only in the logs of a later sync.
                mapping = group_sync.load_group_mapping(GROUP_MAPPING_FILE, GROUP_MAPPING_INLINE)
            except GroupSyncError as exc:
                logger.error("group-sync rejected the login: %s", exc)
                raise IdentityNotValid(
                    "The login was rejected because group-based access "
                    "synchronization failed. Please contact your "
                    "organization administrator."
                ) from exc

            if mapping.deny_unmapped and not group_sync.has_matching_org_role(mapping, groups):
                # Explicit access denial by the mapping: none of the user's
                # groups maps to an organization role. (No group list in the
                # log: that data is not needed to act on the denial.)
                logger.warning(
                    "group-sync denied the login: denyUnmapped is set and none of "
                    "the user's groups matches an orgRoles entry"
                )
                raise IdentityNotValid(
                    "Your user's identity provider groups do not grant access to "
                    "this Sentry installation. Please contact your organization "
                    "administrator."
                )
        return identity

    def get_oauth_data(self, payload):
        data = super().get_oauth_data(payload)
        if GROUP_SYNC_ENABLED and GROUPS_CLAIM_SOURCE == "id_token" and payload.get("id_token"):
            # Keep the id token on the identity so the periodic identity
            # refresh can re-resolve the groups claim without it being
            # available anywhere else.
            data["id_token"] = payload["id_token"]
        return data

    def update_identity(self, new_data, current_data):
        # Hook used by Sentry once the identity and the organization
        # membership are (re-)established during a login; run the group sync
        # then, if we carried the resolved groups in the pipeline state.
        base_update_identity = getattr(super(), "update_identity", None)
        data = (
            base_update_identity(new_data, current_data)
            if base_update_identity is not None
            else new_data
        )
        _run_login_group_sync(self)
        return data

    def refresh_identity(self, auth_identity):
        super().refresh_identity(auth_identity)
        if not GROUP_SYNC_ENABLED:
            return

        # A sync failure (missing mapping, missing claim, unreachable JWKS,
        # ...) must not invalidate the identity: the token itself was
        # refreshed successfully, so only the sync is skipped and logged.
        # The single deliberate exception is an explicit denyUnmapped
        # rejection, which invalidates the identity on purpose.
        try:
            _run_refresh_group_sync(self, auth_identity)
        except IdentityNotValid:
            raise
        except GroupSyncError as exc:
            logger.warning(
                "group-sync skipped during identity refresh (auth identity %s): %s",
                auth_identity.id,
                exc,
            )
        except Exception:  # noqa: BLE001 - never propagate from the refresh task
            logger.exception(
                "group-sync failed during identity refresh (auth identity %s)",
                auth_identity.id,
            )


def _pipeline_of(provider):
    pipeline = getattr(provider, "pipeline", None)
    return pipeline


def _peek_groups_from_pipeline_state(provider) -> list[str] | None:
    pipeline = _pipeline_of(provider)
    if pipeline is None:
        return None
    return pipeline.fetch_state(GROUPS_STATE_KEY)


def _bind_groups_to_pipeline_state(provider, groups) -> None:
    pipeline = _pipeline_of(provider)
    if pipeline is None:
        return
    try:
        pipeline.bind_state(GROUPS_STATE_KEY, groups)
    except Exception:  # noqa: BLE001 - state is best effort
        logger.exception("group-sync failed to bind groups to the pipeline state")


def _consume_groups_from_pipeline_state(provider) -> list[str] | None:
    pipeline = _pipeline_of(provider)
    if pipeline is None:
        return None
    groups = pipeline.fetch_state(GROUPS_STATE_KEY)
    if groups is None:
        return None
    try:
        pipeline.bind_state(GROUPS_STATE_KEY, None)
    except Exception:  # noqa: BLE001
        logger.exception("group-sync failed to consume the pipeline groups state")
    return groups


def _login_user_id(pipeline):
    """Resolve the user the pipeline is logging in, without raising.

    Newer Sentry versions (26.11) do not expose a ``user`` attribute on the
    pipeline object (``AuthHelper``); there, ``None`` is returned and the
    caller hands the sync over to the ``user_logged_in`` receiver (which runs
    with the authenticated user available and is guaranteed by Sentry's
    login paths to fire after every SSO login via ``auth.login``). An email
    based identity attribution on this path is deliberately NOT performed.
    """
    user = getattr(pipeline, "user", None)
    return getattr(user, "id", None)


def _run_login_group_sync(provider) -> None:
    if not GROUP_SYNC_ENABLED:
        return
    pipeline = _pipeline_of(provider)
    if pipeline is None:
        return
    # Peek without consuming: the groups are consumed only after a
    # successful sync, so on every other outcome (no resolvable user,
    # denied-by-mapping, transient sync error) the user_logged_in receiver —
    # or a later login — can still pick them up.
    groups = _peek_groups_from_pipeline_state(provider)
    if groups is None:
        return

    organization_id = getattr(pipeline.organization, "id", None)
    user_id = _login_user_id(pipeline)
    if organization_id is None or user_id is None:
        # Not an error condition on modern Sentry: the receiver covers this
        # login (see _login_user_id).
        logger.debug(
            "group-sync deferring to the user_logged_in receiver "
            "(organization %s): the pipeline does not expose the user",
            organization_id,
        )
        return

    from .group_sync import (
        GroupSyncError,
        apply_group_sync,
        has_matching_org_role,
        load_group_mapping,
        log_sync_result,
    )

    try:
        mapping = load_group_mapping(GROUP_MAPPING_FILE, GROUP_MAPPING_INLINE)
        if mapping.deny_unmapped and not has_matching_org_role(mapping, groups):
            logger.warning(
                "group-sync skipped during login (organization %s, user %s): "
                "denyUnmapped is set and no orgRoles group matches (the login "
                "itself was already gated at identity build time)",
                organization_id,
                user_id,
            )
            return
        result = apply_group_sync(
            organization_id=organization_id,
            user_id=user_id,
            mapping=mapping,
            groups=groups,
        )
        # Consume the state only now, i.e. iff the sync actually ran: the
        # user_logged_in receiver must not sync a second time.
        _consume_groups_from_pipeline_state(provider)
        log_sync_result(
            result,
            mapping=mapping,
            groups=groups,
            organization_id=organization_id,
            user_id=user_id,
        )
    except GroupSyncError as exc:
        # Expected configuration/claim problems were already surfaced at
        # build_identity time; everything else is a runtime hiccup: log it and
        # keep the login going, the next login or refresh retries the sync.
        logger.warning(
            "group-sync skipped during login (organization %s, user %s): %s",
            organization_id,
            user_id,
            exc,
        )
    except Exception:  # noqa: BLE001 - a login must never fail because of a sync bug
        logger.exception(
            "group-sync failed during login (organization %s, user %s)",
            organization_id,
            user_id,
        )


def _run_refresh_group_sync(provider, auth_identity) -> None:
    from . import constants
    from .group_sync import (
        apply_group_sync,
        extract_groups_claim,
        has_matching_org_role,
        load_group_mapping,
        log_sync_result,
        resolve_groups_for_login,
        verify_jwt,
    )

    data = auth_identity.data or {}
    organization_id = auth_identity.auth_provider.organization_id

    source = GROUPS_CLAIM_SOURCE
    if source == "id_token":
        # After the token refresh, ``data`` carries the *new* id token from
        # the refresh response (persisted by get_oauth_data). Like the access
        # token, it is cryptographically verified against the JWKS before the
        # claim is trusted.
        new_id_token = data.get("id_token")
        if not new_id_token:
            # The IdP did not return an id token on refresh: skip the sync
            # with a warning (raised and logged by the caller) instead of
            # trusting a stale token.
            raise GroupSyncConfigurationError(
                "the token refresh response did not include an id token; "
                "group synchronization was skipped"
            )
        if not constants.JWKS_ENDPOINT:
            raise GroupSyncConfigurationError(
                "OIDC_JWKS_ENDPOINT (or a discovery document exposing jwks_uri) "
                "is required to verify the id token; group synchronization was skipped"
            )
        payload = verify_jwt(
            new_id_token,
            issuer=constants.ISSUER or "",
            jwks_url=constants.JWKS_ENDPOINT,
        )
        groups = extract_groups_claim(payload, constants.GROUPS_CLAIM)
    elif source == "userinfo":
        userinfo = provider.get_user_info(data.get("access_token", ""))
        groups = resolve_groups_for_login(userinfo=userinfo)
    else:
        groups = resolve_groups_for_login(access_token=data.get("access_token"))

    mapping = load_group_mapping(GROUP_MAPPING_FILE, GROUP_MAPPING_INLINE)
    if mapping.deny_unmapped and not has_matching_org_role(mapping, groups):
        # Explicit rejection by the mapping: the token is valid and the claim
        # present, but none of the user's groups maps to an organization
        # role. Invalidate the identity (check_single_auth_identity treats
        # IdentityNotValid as invalidation) and deliberately run no sync.
        logger.warning(
            "group-sync revoking access on refresh: denyUnmapped is set and none "
            "of the user's groups matches an orgRoles entry (organization %s, "
            "auth identity %s)",
            organization_id,
            auth_identity.id,
        )
        raise IdentityNotValid(
            "The user's groups no longer map to any organization role; access "
            "has been revoked by the group mapping."
        )
    result = apply_group_sync(
        organization_id=organization_id,
        user_id=auth_identity.user_id,
        mapping=mapping,
        groups=groups,
    )
    log_sync_result(
        result,
        mapping=mapping,
        groups=groups,
        organization_id=organization_id,
        user_id=auth_identity.user_id,
    )
