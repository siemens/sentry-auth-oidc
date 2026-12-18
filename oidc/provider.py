from __future__ import annotations

import logging
import time
from collections.abc import Callable

import requests
from django.http import HttpRequest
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
    OIDC_TRUST_EMAIL_VERIFIED,
    PROVIDER_NAME,
    SCOPE,
    TOKEN_ENDPOINT,
    USERINFO_ENDPOINT,
    USERINFO_NAME_CLAIM,
)
from .email_verified import mark_email_verified_from_idp, normalize_email_verified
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

        # Normalize to a real bool (some IdPs, e.g. Keycloak, deliver the
        # claim as the string "true"/"false"); Sentry's trusted-provider
        # check compares with `is True`, so the normalized value must go
        # into the identity.
        email_verified = normalize_email_verified(user_info.get("email_verified"))
        data = self.get_oauth_data(data)
        if OIDC_TRUST_EMAIL_VERIFIED:
            # Persist the normalized claim in the identity data, which is the
            # only part of the identity Sentry carries into the periodic
            # identity refresh — the refresh can then honor the claim for
            # existing users' email addresses (nothing is claimed when it
            # was false; absence is read as "not verified").
            data["email_verified"] = email_verified

        return {
            "id": user_id,
            "email": user_info.get("email"),
            "name": user_info.get(USERINFO_NAME_CLAIM),
            "data": data,
            "email_verified": email_verified,
        }

    def refresh_identity(self, auth_identity):
        super().refresh_identity(auth_identity)
        _mark_refresh_email_verified(auth_identity)


def _mark_refresh_email_verified(auth_identity) -> None:
    """Verify the user's email if a trusted claim was recorded at login.

    The claim is honored only when it is actually available — ``build_identity`` persists the
    normalized claim into the identity data when the feature is enabled, and
    the periodic refresh only carries that data. Failures here must never
    invalidate the refreshed identity.
    """
    if not OIDC_TRUST_EMAIL_VERIFIED:
        return
    try:
        data = auth_identity.data or {}
        if data.get("email_verified") is not True:
            # No claim recorded (feature off at the login time, or IdP said
            # unverified): nothing to verify on this path.
            return
        user_id = auth_identity.user_id
        email = auth_identity.user.email
    except Exception:  # noqa: BLE001 - the mark is best effort
        logger.debug("email_verified mark skipped during identity refresh (no usable identity)")
        return
    try:
        if mark_email_verified_from_idp(user_id=user_id, email=email):
            logger.info(
                "the trusted IdP email_verified claim marked the user's email "
                "verified (identity refresh, user %s)",
                user_id,
            )
    except Exception:  # noqa: BLE001 - never propagate from the refresh task
        logger.exception(
            "email_verified mark failed during identity refresh (user %s)",
            user_id,
        )
