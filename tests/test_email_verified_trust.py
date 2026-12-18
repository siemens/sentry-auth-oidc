"""Tests for trusting the IdP's ``email_verified`` claim
(``OIDC_TRUST_EMAIL_VERIFIED``): the Sentry registry registration, the claim
normalization in ``build_identity``, the new-user signup flow (no
confirmation email), and the login/refresh marking of existing users'
``UserEmail`` rows."""

from __future__ import annotations

import contextlib
import logging
from unittest import mock

import pytest
from django.contrib.auth.models import AnonymousUser
from django.test import Client, RequestFactory
from sentry.organizations.services.organization.serial import serialize_rpc_organization
from sentry.silo.base import SiloMode
from sentry.testutils.cases import TestCase
from sentry.testutils.silo import assume_test_silo_mode, control_silo_test, no_silo_test

import oidc.constants as constants
import oidc.provider as provider_module

EMAIL = "trust-me@example.com"


# ---------------------------------------------------------------------------
# Helpers (kept local so the suite does not couple across test modules)
# ---------------------------------------------------------------------------


class _PipelineStandIn:
    """Shaped like the AuthHelper pipeline object (26.11: no ``user`` attr)."""

    def __init__(self, organization=None, state=None):
        self.organization = organization
        self.state = state if state is not None else {}

    def bind_state(self, key, value):
        self.state[key] = value

    def fetch_state(self, key):
        return self.state.get(key)


@contextlib.contextmanager
def _swap_attr(module, name, value):
    """Swap a module attribute for the duration of the block (tests only)."""
    original = getattr(module, name)
    setattr(module, name, value)
    try:
        yield
    finally:
        setattr(module, name, original)


class _RecordingHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


@pytest.fixture(autouse=True)
def _restore_module_state():
    """Snapshot and restore the module-level settings the tests toggle."""
    names = ("OIDC_TRUST_EMAIL_VERIFIED",)
    snapshots = {
        module: {name: getattr(module, name) for name in names if hasattr(module, name)}
        for module in (constants, provider_module)
    }
    yield
    for module, snap in snapshots.items():
        for name, value in snap.items():
            setattr(module, name, value)


def _ev_module():
    import sentry.auth.email_verification as ev

    return ev


def _build_trusted_identity(provider, *, claim):
    """An identity exactly as ``build_identity`` produces it (normalized)."""
    provider.get_user_info = lambda bearer: {"email": EMAIL, "name": "T", "email_verified": claim}
    return provider.build_identity(
        {
            "data": {"access_token": "tok", "token_type": "bearer", "id_token": "opaque"},
            "user": {"sub": "sub-123", "email": EMAIL},
        }
    )


def _extend_registry(case):
    """Add "oidc" to Sentry's trusted-provider registry (as AppConfig.ready
    would) and restore it after the test."""
    ev = _ev_module()
    original = ev.TRUSTED_EMAIL_VERIFIED_PROVIDERS
    ev.TRUSTED_EMAIL_VERIFIED_PROVIDERS = frozenset(original) | {"oidc"}
    case.addCleanup(setattr, ev, "TRUSTED_EMAIL_VERIFIED_PROVIDERS", original)


# ---------------------------------------------------------------------------
# Registry registration (what AppConfig.ready does when the setting is on)
# ---------------------------------------------------------------------------


class TrustRegistrationTest:
    def test_registration_adds_provider_key_and_predicate_honors_it(self):
        ev = _ev_module()
        assert "oidc" not in ev.TRUSTED_EMAIL_VERIFIED_PROVIDERS
        originals = frozenset(ev.TRUSTED_EMAIL_VERIFIED_PROVIDERS)
        self.addCleanup(setattr, ev, "TRUSTED_EMAIL_VERIFIED_PROVIDERS", originals)

        from oidc.email_verified import trust_oidc_email_verified_claims

        trust_oidc_email_verified_claims()
        assert "oidc" in ev.TRUSTED_EMAIL_VERIFIED_PROVIDERS
        # Pre-existing trusted providers are preserved.
        assert originals <= ev.TRUSTED_EMAIL_VERIFIED_PROVIDERS
        # Idempotent: a second registration does not grow or fail.
        trust_oidc_email_verified_claims()
        assert ev.TRUSTED_EMAIL_VERIFIED_PROVIDERS - frozenset(originals) == {"oidc"}

        # The predicate Sentry's handle_unknown_identity applies (helper.py)
        # now accepts the claim for the oidc key.
        assert ev.is_email_verified_by_trusted_provider("oidc", {"email_verified": True}) is True

    def test_predicate_strictly_requires_a_real_bool(self):
        # Legacy/string values ("true") must not satisfy the strict `is True`
        # check — hence the plugin normalizes the claim in build_identity.
        ev = _ev_module()
        assert ev.is_email_verified_by_trusted_provider("oidc", {"email_verified": "true"}) is False
        # Unregistered providers stay untrusted.
        assert ev.is_email_verified_by_trusted_provider("oidc", {"email_verified": True}) is False

    def test_missing_constant_degrades_to_warning_without_raising(self):
        import types

        import sentry.auth

        from oidc.email_verified import trust_oidc_email_verified_claims

        bare_module = types.ModuleType("bare_email_verification")
        logger = logging.getLogger("sentry.auth.oidc")
        handler = _RecordingHandler()
        logger.addHandler(handler)
        try:
            with _swap_attr(sentry.auth, "email_verification", bare_module):
                trust_oidc_email_verified_claims()  # must not raise
        finally:
            logger.removeHandler(handler)
        warnings = [
            r
            for r in handler.records
            if r.levelno >= logging.WARNING and "TRUSTED_EMAIL_VERIFIED_PROVIDERS" in r.getMessage()
        ]
        assert warnings, "a degraded registry must be announced with a warning"


# ---------------------------------------------------------------------------
# Claim normalization in build_identity
# ---------------------------------------------------------------------------


class NormalizeClaimTest(TestCase):
    def _provider(self):
        provider = provider_module.OIDCProvider(domains=["example.com"])
        return provider

    def test_string_claims_are_normalized_to_real_bools(self):
        for claim, expected in (("true", True), ("TRUE", True), (" false", False), ("nope", False)):
            identity = _build_trusted_identity(self._provider(), claim=claim)
            assert identity["email_verified"] is expected, claim
        # Absent claim normalizes to False (a real bool, not None).
        identity = _build_trusted_identity(self._provider(), claim=None)
        assert identity["email_verified"] is False

    def test_feature_off_keeps_the_claim_out_of_identity_data(self):
        assert provider_module.OIDC_TRUST_EMAIL_VERIFIED is False
        identity = _build_trusted_identity(self._provider(), claim="true")
        assert "email_verified" not in identity["data"]

    def test_feature_on_persists_normalized_claim_into_identity_data(self):
        provider_module.OIDC_TRUST_EMAIL_VERIFIED = True
        identity = _build_trusted_identity(self._provider(), claim="true")
        assert identity["data"]["email_verified"] is True
        identity = _build_trusted_identity(self._provider(), claim="false")
        assert identity["data"]["email_verified"] is False

    def test_normalized_feed_of_the_strict_sentry_predicate(self):
        # End to end at the seam: the claim as delivered by an IdP string
        # passes Sentry's strict check only thanks to the normalization.
        ev = _ev_module()
        original = ev.TRUSTED_EMAIL_VERIFIED_PROVIDERS
        ev.TRUSTED_EMAIL_VERIFIED_PROVIDERS = frozenset(original) | {"oidc"}
        self.addCleanup(setattr, ev, "TRUSTED_EMAIL_VERIFIED_PROVIDERS", original)

        identity = _build_trusted_identity(self._provider(), claim="true")
        assert ev.is_email_verified_by_trusted_provider("oidc", identity) is True


# ---------------------------------------------------------------------------
# New-user signup flow (the reported defect: confirmation email although
# the IdP certified the address)
# ---------------------------------------------------------------------------


@control_silo_test
class NewUserSignupFlowTest(TestCase):
    """Feeds the identity into Sentry's 26.11 ``AuthIdentityHandler`` exactly
    like the SSO pipeline does; the trust predicate evaluated here is the
    same expression ``handle_unknown_identity`` uses (auth/helper.py ~794)."""

    def _provider(self):
        return provider_module.OIDCProvider(domains=["example.com"])

    def setUp(self):
        super().setUp()
        request = RequestFactory().post("/auth/sso/")
        request.user = AnonymousUser()
        request.auth = None
        request.session = Client().session
        self.request = request
        self.auth_provider_row = self.create_auth_provider(
            organization_id=self.organization.id, provider="oidc"
        )

    def _handler(self, identity):
        from sentry.auth.helper import AuthIdentityHandler

        with assume_test_silo_mode(SiloMode.CELL):
            rpc_organization = serialize_rpc_organization(self.organization)
        provider = provider_module.OIDCProvider(domains=["example.com"])
        return AuthIdentityHandler(
            self.auth_provider_row, provider, rpc_organization, self.request, identity
        )

    def test_trusted_claim_new_user_gets_no_confirmation_email(self):
        from sentry.users.models.user import User
        from sentry.users.models.useremail import UserEmail

        identity = _build_trusted_identity(self._provider(), claim="true")
        _extend_registry(self)
        flag = _ev_module().is_email_verified_by_trusted_provider("oidc", identity)
        assert flag is True

        with mock.patch.object(User, "send_confirm_emails") as mock_send:
            auth_identity = self._handler(identity).handle_new_user(email_verified=flag)
        mock_send.assert_not_called()
        # The new user's email arrives verified — without the confirmation mail.
        row = UserEmail.objects.get(user=auth_identity.user, email=EMAIL)
        assert row.is_verified is True

    def test_untrusted_claim_new_user_gets_confirmation_email_as_before(self):
        from sentry.users.models.user import User
        from sentry.users.models.useremail import UserEmail

        assert "oidc" not in _ev_module().TRUSTED_EMAIL_VERIFIED_PROVIDERS
        identity = _build_trusted_identity(self._provider(), claim="true")
        flag = _ev_module().is_email_verified_by_trusted_provider("oidc", identity)
        assert flag is False

        with mock.patch.object(User, "send_confirm_emails") as mock_send:
            auth_identity = self._handler(identity).handle_new_user(email_verified=flag)
        mock_send.assert_called_once()
        row = UserEmail.objects.get(user=auth_identity.user, email=EMAIL)
        assert row.is_verified is False


# ---------------------------------------------------------------------------
# Existing users: the user_logged_in receiver
# ---------------------------------------------------------------------------


@no_silo_test
class EmailTrustReceiverTest(TestCase):
    """The receiver marks the user's email verified when the trusted claim is
    in the pipeline state."""

    def setUp(self):
        super().setUp()
        import sentry.auth.helper as auth_helper_module
        from sentry.users.models.useremail import UserEmail

        self.helper_module = auth_helper_module
        # The test framework already provisions a UserEmail row for the user;
        # fetch it (no duplicate insert) and reset it to the unverified state.
        self.user_email = UserEmail.objects.get(user=self.user, email=self.user.email)
        UserEmail.objects.filter(pk=self.user_email.pk).update(is_verified=False)
        self.user_email.refresh_from_db()

    def _fire_receiver(self, *, state_email=None, email_verified=True):
        from oidc.apps import on_sso_user_logged_in

        pipeline = _PipelineStandIn(
            organization=self.organization,
            state={
                "user": {
                    "sub": "sub-123",
                    # The user's own address (the test framework user), as
                    # the IdP would return it.
                    "email": state_email if state_email is not None else self.user.email,
                    "email_verified": email_verified,
                }
            },
        )
        with _swap_attr(
            self.helper_module.AuthHelper,
            "get_for_request",
            staticmethod(lambda request: pipeline),
        ):
            on_sso_user_logged_in(None, request=object(), user=self.user)
        self.user_email.refresh_from_db()

    def test_receives_verified_mark_when_claim_present_and_feature_on(self):
        constants.OIDC_TRUST_EMAIL_VERIFIED = True
        # The identity email differs in case from the (lowercased) address —
        # the match must be case-insensitive.
        self._fire_receiver(state_email=self.user.email.upper())
        assert self.user_email.is_verified is True

    def test_no_mark_when_claim_false(self):
        constants.OIDC_TRUST_EMAIL_VERIFIED = True
        self._fire_receiver(email_verified=False)
        assert self.user_email.is_verified is False

    def test_no_mark_when_feature_off(self):
        constants.OIDC_TRUST_EMAIL_VERIFIED = False
        self._fire_receiver()
        assert self.user_email.is_verified is False

    def test_no_mark_for_address_that_does_not_match(self):
        constants.OIDC_TRUST_EMAIL_VERIFIED = True
        self._fire_receiver(state_email="someone-else@example.com")
        assert self.user_email.is_verified is False


# ---------------------------------------------------------------------------
# Existing users: the identity refresh (claim honored only when available)
# ---------------------------------------------------------------------------


@no_silo_test
class EmailTrustRefreshTest(TestCase):
    """``refresh_identity`` honors the claim persisted into the identity data
    by ``build_identity``; it must neither touch anything when the claim is
    unavailable, nor when the feature is off."""

    def setUp(self):
        super().setUp()
        import sentry.auth.providers.oauth2 as oauth2_module
        from sentry.models import AuthProvider
        from sentry.users.models.useremail import UserEmail

        self.oauth2 = oauth2_module
        self.provider_row = AuthProvider.objects.create(
            provider="oidc", organization_id=self.organization.id
        )
        # The test framework already provisions a UserEmail row for the user;
        # fetch it (no duplicate insert) and reset it to the unverified state.
        self.user_email = UserEmail.objects.get(user=self.user, email=self.user.email)
        UserEmail.objects.filter(pk=self.user_email.pk).update(is_verified=False)
        self.user_email.refresh_from_db()
        self._token_response = {
            "access_token": "new-access",
            "token_type": "bearer",
            "refresh_token": "fresh-refresh",
        }

    @contextlib.contextmanager
    def _patched_http(self):
        import json
        from types import SimpleNamespace

        with (
            _swap_attr(
                self.oauth2,
                "safe_urlopen",
                lambda *a, **k: SimpleNamespace(status_code=200),
            ),
            _swap_attr(
                self.oauth2,
                "safe_urlread",
                lambda *a, **k: json.dumps(self._token_response).encode(),
            ),
        ):
            yield

    def _refresh(self, data):
        from sentry.models import AuthIdentity

        identity = AuthIdentity.objects.create(
            auth_provider=self.provider_row, user=self.user, data=dict(data)
        )
        provider = provider_module.OIDCProvider(domains=["example.com"])
        with self._patched_http():
            provider.refresh_identity(identity)
        identity.refresh_from_db()
        self.user_email.refresh_from_db()
        return identity

    def test_refresh_marks_verified_when_claim_available(self):
        provider_module.OIDC_TRUST_EMAIL_VERIFIED = True
        identity = self._refresh(
            {"access_token": "old", "refresh_token": "rt", "email_verified": True}
        )
        assert identity.data["access_token"] == "new-access"
        assert self.user_email.is_verified is True

    def test_refresh_ignores_absent_claim(self):
        provider_module.OIDC_TRUST_EMAIL_VERIFIED = True
        self._refresh({"access_token": "old", "refresh_token": "rt"})
        assert self.user_email.is_verified is False

    def test_refresh_ignores_false_claim(self):
        provider_module.OIDC_TRUST_EMAIL_VERIFIED = True
        self._refresh({"access_token": "old", "refresh_token": "rt", "email_verified": False})
        assert self.user_email.is_verified is False

    def test_refresh_noop_when_feature_off(self):
        provider_module.OIDC_TRUST_EMAIL_VERIFIED = False
        self._refresh({"access_token": "old", "refresh_token": "rt", "email_verified": True})
        assert self.user_email.is_verified is False
