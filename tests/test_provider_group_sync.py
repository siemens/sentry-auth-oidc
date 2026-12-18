"""Tests for the provider hooks: build_identity validation/rejection, the
update_identity sync (steady-state logins), and refresh_identity behavior
(including that sync failures never invalidate the identity)."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import tempfile

import pytest
from django.db import router
from sentry.auth.exceptions import IdentityNotValid
from sentry.models import (
    AuthIdentity,
    AuthProvider,
    OrganizationMember,
    OrganizationMemberTeam,
    Team,
)
from sentry.silo.safety import unguarded_write
from sentry.testutils.cases import TestCase
from sentry.testutils.silo import no_silo_test

import oidc.apps as apps_module
import oidc.constants as constants
import oidc.provider as provider_module


def _oauth2_module():
    import sentry.auth.providers.oauth2

    return sentry.auth.providers.oauth2


def _rsa_key():
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _rsa_pem(key=None):
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    key = key or _rsa_key()
    return key.private_bytes(
        encoding=Encoding.PEM, format=PrivateFormat.PKCS8, encryption_algorithm=NoEncryption()
    )


def _signed_token(payload, *, key=None, kid="test-kid"):
    """Build a locally signed JWT."""
    import jwt as pyjwt

    return pyjwt.encode(payload, _rsa_pem(key), algorithm="RS256", headers={"kid": kid})


def _b64url_int(number):
    import base64

    raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _install_fake_jwks(case, kid, rsa_key):
    """Patch ``oidc.jwks`` HTTP with a JWKS document serving ``rsa_key``.

    Restored automatically after the test; the JWKS cache is cleared before
    and after."""
    from oidc import jwks

    public_numbers = rsa_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _b64url_int(public_numbers.n),
        "e": _b64url_int(public_numbers.e),
    }

    class _FakeResponse:
        status_code = 200

        def json(self):
            return {"keys": [jwk]}

    original_requests = jwks.requests
    jwks.requests = type(
        "_FakeRequests", (), {"get": staticmethod(lambda url, **kw: _FakeResponse())}
    )
    jwks.clear_jwks_cache()

    def _restore():
        jwks.requests = original_requests
        jwks.clear_jwks_cache()

    case.addCleanup(_restore)


@contextlib.contextmanager
def _swap_attr(module, name, value):
    """Swap a module attribute for the duration of the block (tests only)."""
    original = getattr(module, name)
    setattr(module, name, value)
    try:
        yield
    finally:
        setattr(module, name, original)


# ---------------------------------------------------------------------------
# Settings-snapshot management
#
# The plugin evaluates its settings once per module at import time, so the
# tests mutate the module attributes directly and restore them per test.
# ---------------------------------------------------------------------------

#: Modules carrying their own snapshot copies of the plugin settings.
TARGET_MODULES = (constants, provider_module, apps_module)

STATE_NAMES = (
    "GROUP_SYNC_ENABLED",
    "GROUPS_CLAIM",
    "GROUPS_CLAIM_SOURCE",
    "GROUP_MAPPING_FILE",
    "GROUP_MAPPING_INLINE",
    "ISSUER",
    "JWKS_ENDPOINT",
)


def _enable_group_sync(mapping_file_path, claim_source="id_token"):
    """Activate the feature in every module that carries the settings snapshot."""
    for module in TARGET_MODULES:
        module.GROUP_SYNC_ENABLED = True
        module.GROUPS_CLAIM = "groups"
        module.GROUPS_CLAIM_SOURCE = claim_source
        module.GROUP_MAPPING_FILE = mapping_file_path
        module.GROUP_MAPPING_INLINE = None


@pytest.fixture(autouse=True)
def _restore_module_state():
    """Snapshot and restore the module-level settings (evaluated once at import)."""
    snapshots = {
        module: {name: (hasattr(module, name), getattr(module, name, None)) for name in STATE_NAMES}
        for module in TARGET_MODULES
    }

    yield

    for module, snap in snapshots.items():
        for name, (had_attr, value) in snap.items():
            if had_attr:
                setattr(module, name, value)
            elif hasattr(module, name):
                delattr(module, name)


def _write_mapping(case, doc):
    fd, path = tempfile.mkstemp(prefix="oidc-map-", suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump(doc, fh)
    case.addCleanup(os.unlink, path)
    return path


def _mapping_doc(**overrides):
    base = {"version": 1, "defaultOrgRole": "member", "orgRoles": [], "teams": []}
    base.update(overrides)
    return base


MAPPING_TEAMS = [
    {"team": "alpha", "group": "developers", "role": "admin"},
    {"team": "beta", "group": "contributors", "role": "contributor"},
]


class FakePipeline:
    """Stand-in for the AuthHelper (which is the pipeline the provider sees)."""

    def __init__(self, user=None, organization=None):
        self.state = {}
        self.user = user
        self.organization = organization

    def bind_state(self, key, value):
        self.state[key] = value

    def fetch_state(self, key):
        return self.state.get(key)


class PipelineWithoutUser:
    """Like FakePipeline, but shaped like Sentry 26.11: the pipeline object
    (AuthHelper) has no ``user`` attribute at all."""

    def __init__(self, organization=None, state=None):
        self.organization = organization
        self.state = state if state is not None else {}

    def bind_state(self, key, value):
        self.state[key] = value

    def fetch_state(self, key):
        return self.state.get(key)


class _RecordingHandler(logging.Handler):
    """Collect emitted log records (pytest's caplog is not available in
    unittest-style test cases)."""

    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


class _GroupSyncCaseBase(TestCase):
    """Shared DB fixture: organization user in two teams (role: member)."""

    def setUp(self):
        super().setUp()
        with unguarded_write(using=router.db_for_write(OrganizationMember)):
            self._set_up_member()

    def _set_up_member(self):
        # The test environment keeps the default org between tests and
        # pre-links its users, so the setup below is idempotent.
        self.team_alpha, _ = Team.objects.update_or_create(
            organization=self.organization, slug="alpha", defaults={"name": "Alpha"}
        )
        self.team_beta, _ = Team.objects.update_or_create(
            organization=self.organization, slug="beta", defaults={"name": "Beta"}
        )
        # A sentinel owner keeps the "at least one owner" save signal quiet
        # while the test member is normalized to the "member" role.
        from sentry.users.models.user import User

        self.backstop_user, _ = User.objects.get_or_create(email="sentinel-owner@sentry.test")
        self.backstop, _ = OrganizationMember.objects.get_or_create(
            organization_id=self.organization.id,
            user_id=self.backstop_user.id,
            defaults={"email": self.backstop_user.email},
        )
        self.backstop.role = "owner"
        self.backstop.save()
        self.member, _ = OrganizationMember.objects.get_or_create(
            organization_id=self.organization.id,
            user_id=self.user.id,
            defaults={"email": self.user.email},
        )
        self.member.role = "member"
        self.member.save()
        OrganizationMemberTeam.objects.filter(organizationmember=self.member).delete()
        for team in (self.team_alpha, self.team_beta):
            OrganizationMemberTeam.objects.create(team=team, organizationmember=self.member)

    def _member_slugs(self):
        self.member.refresh_from_db()
        return sorted(team.slug for team in self.member.teams.all())


@no_silo_test
class GroupSyncProviderTest(_GroupSyncCaseBase):
    def _make_provider(self, mapping_doc=None, claim_source="id_token"):
        mapping_file = _write_mapping(self, mapping_doc) if mapping_doc else None
        _enable_group_sync(mapping_file, claim_source=claim_source)
        provider = provider_module.OIDCProvider(domains=["example.com"])
        provider.pipeline = FakePipeline(user=self.user, organization=self.organization)
        provider.get_user_info = lambda bearer: {"email": self.user.email}
        return provider, provider.pipeline

    def _login_state(self, *, with_claim=True, groups=("developers",)):
        user_payload = {"sub": "some-sub", "email": self.user.email}
        if with_claim:
            user_payload["groups"] = list(groups)
        return {
            "data": {
                "access_token": "access-token-value",
                "token_type": "bearer",
                "id_token": "opaque-id-token",
            },
            "user": user_payload,
        }

    def test_feature_off_leaves_everything_untouched(self):
        provider, pipeline = self._make_provider(mapping_doc=_mapping_doc(teams=MAPPING_TEAMS))
        for module in TARGET_MODULES:
            module.GROUP_SYNC_ENABLED = False
        identity = provider.build_identity(self._login_state(with_claim=False))
        assert identity["email"] == self.user.email
        assert "id_token" not in identity["data"]
        provider.update_identity(identity, {})
        assert pipeline.fetch_state(constants.GROUPS_STATE_KEY) is None
        assert self._member_slugs() == ["alpha", "beta"]

    def test_missing_claim_rejects_the_login(self):
        provider, _ = self._make_provider(mapping_doc=_mapping_doc(teams=MAPPING_TEAMS))
        with pytest.raises(IdentityNotValid) as exc:
            provider.build_identity(self._login_state(with_claim=False))
        assert "group-based access synchronization failed" in str(exc.value)

    def test_missing_mapping_rejects_the_login(self):
        provider, _ = self._make_provider(mapping_doc=None)
        with pytest.raises(IdentityNotValid):
            provider.build_identity(self._login_state())

    def test_successful_login_applies_full_sync_via_update_identity(self):
        provider, pipeline = self._make_provider(mapping_doc=_mapping_doc(teams=MAPPING_TEAMS))
        identity = provider.build_identity(self._login_state())
        assert pipeline.fetch_state(constants.GROUPS_STATE_KEY) == ["developers"]

        provider.update_identity(identity, {})

        assert self._member_slugs() == ["alpha"]
        omt = OrganizationMemberTeam.objects.get(
            organizationmember=self.member, team=self.team_alpha
        )
        assert omt.role == "admin"
        # The resolved groups were consumed from the pipeline state.
        assert pipeline.fetch_state(constants.GROUPS_STATE_KEY) is None

    def test_deny_unmapped_rejects_login_without_matching_org_role(self):
        provider, _ = self._make_provider(
            mapping_doc=_mapping_doc(
                teams=MAPPING_TEAMS,
                orgRoles=[{"group": "admins", "role": "admin"}],
                denyUnmapped=True,
            )
        )
        with pytest.raises(IdentityNotValid) as exc:
            provider.build_identity(self._login_state(groups=("random-group",)))
        assert "do not grant access" in str(exc.value)

    def test_deny_unmapped_allows_login_with_matching_org_role(self):
        provider, _ = self._make_provider(
            mapping_doc=_mapping_doc(
                teams=MAPPING_TEAMS,
                orgRoles=[{"group": "developers", "role": "admin"}],
                denyUnmapped=True,
            )
        )
        identity = provider.build_identity(self._login_state(groups=("developers",)))
        assert identity["email"] == self.user.email

    def test_deny_unmapped_false_keeps_old_behavior(self):
        # Unmapped groups with denyUnmapped=false still log in and sync to
        # the default role.
        provider, _ = self._make_provider(
            mapping_doc=_mapping_doc(
                teams=MAPPING_TEAMS,
                orgRoles=[{"group": "admins", "role": "admin"}],
                denyUnmapped=False,
            )
        )
        identity = provider.build_identity(self._login_state(groups=("random-group",)))
        assert identity["email"] == self.user.email

    def test_login_guard_skip_sync_when_denied_by_mapping(self):
        # Defense in depth: if groups reach update_identity although the
        # mapping denies them, the login-path sync must not run.
        provider, pipeline = self._make_provider(
            mapping_doc=_mapping_doc(
                teams=MAPPING_TEAMS,
                orgRoles=[{"group": "admins", "role": "admin"}],
                denyUnmapped=True,
            )
        )
        pipeline.bind_state(constants.GROUPS_STATE_KEY, ["random-group"])
        provider.update_identity({}, {})
        assert self._member_slugs() == ["alpha", "beta"]

    def test_26_11_pipeline_handoffs_sync_to_user_logged_in_receiver(self):
        # Sentry 26.11 pipeline objects (AuthHelper) have no `user` attribute
        # and no email-based fallback is attempted on this path, so
        # update_identity must quietly (DEBUG only) leave the groups in the
        # pipeline state for the user_logged_in receiver, which applies the
        # sync and consumes the state — exactly one sync per login.
        import sentry.auth.helper as auth_helper_module

        from oidc.apps import on_sso_user_logged_in

        provider, pipeline = self._make_provider(mapping_doc=_mapping_doc(teams=MAPPING_TEAMS))
        state = self._login_state(groups=("developers", "noise-a", "noise-b"))
        identity = provider.build_identity(state)

        no_user_pipeline = PipelineWithoutUser(organization=self.organization, state=pipeline.state)
        # The pipeline state Sentry stores alongside the groups key (the
        # receiver sanity-checks it against the logged-in user).
        no_user_pipeline.bind_state("user", state["user"])
        provider.pipeline = no_user_pipeline

        logger = logging.getLogger("sentry.auth.oidc")
        old_level = logger.level
        logger.setLevel(logging.DEBUG)
        handler = _RecordingHandler()
        logger.addHandler(handler)
        try:
            # Leg 1 — the update_identity path (runs before django's login):
            # no user resolvable there, so no sync; the state is preserved
            # for the receiver and the hand-off is logged at DEBUG at most.
            provider.update_identity(identity, {})
            assert self._member_slugs() == ["alpha", "beta"]
            assert no_user_pipeline.fetch_state(constants.GROUPS_STATE_KEY) == [
                "developers",
                "noise-a",
                "noise-b",
            ]
            handoff_notes = [
                r for r in handler.records if "user_logged_in receiver" in r.getMessage()
            ]
            assert len(handoff_notes) == 1
            assert all(r.levelno <= logging.DEBUG for r in handoff_notes)
            assert not [r for r in handler.records if r.levelno >= logging.WARNING]

            # Leg 2 — the receiver (Sentry fires user_logged_in via auth.login
            # after every SSO login, 26.11 included; the pipeline object is
            # retrieved from the request the same way the real signal
            # delivery would).
            with _swap_attr(
                auth_helper_module.AuthHelper,
                "get_for_request",
                staticmethod(lambda request: no_user_pipeline),
            ):
                on_sso_user_logged_in(None, request=object(), user=self.user)
            assert self._member_slugs() == ["alpha"]
            # The receiver consumed the state after the sync: no second sync
            # can run for this login.
            assert no_user_pipeline.fetch_state(constants.GROUPS_STATE_KEY) is None
            # Exactly one INFO sync-result line for the whole login, listing
            # only the mapped groups; unmapped groups appear at most on DEBUG
            # (the full-list detail line).
            sync_lines = [
                r
                for r in handler.records
                if r.levelno == logging.INFO and "group-sync finished" in r.getMessage()
            ]
            assert len(sync_lines) == 1
            assert getattr(sync_lines[0], "mappedGroups", None) == ["developers"]
            assert all(
                "noise-a" not in r.getMessage()
                for r in handler.records
                if r.levelno >= logging.INFO
            )
            assert not [r for r in handler.records if r.levelno >= logging.ERROR]
        finally:
            logger.removeHandler(handler)
            logger.setLevel(old_level)

    def test_receiver_applies_sync_with_authenticated_user(self):
        # Exercise the user_logged_in receiver directly (it runs with the
        # logged-in user available, covering logins the update_identity path
        # could not resolve).
        import sentry.auth.helper as auth_helper_module

        from oidc.apps import on_sso_user_logged_in

        self._make_provider(mapping_doc=_mapping_doc(teams=MAPPING_TEAMS))
        fake_pipeline = FakePipeline(user=self.user, organization=self.organization)
        fake_pipeline.state[constants.GROUPS_STATE_KEY] = ["developers"]
        fake_pipeline.state["user"] = {"email": self.user.email, "sub": "s"}

        with _swap_attr(
            auth_helper_module.AuthHelper,
            "get_for_request",
            staticmethod(lambda request: fake_pipeline),
        ):
            on_sso_user_logged_in(None, request=object(), user=self.user)

        assert self._member_slugs() == ["alpha"]
        # The receiver consumed the state after the sync.
        assert fake_pipeline.fetch_state(constants.GROUPS_STATE_KEY) is None

    def test_empty_claim_still_fullsyncs_membership_down(self):
        provider, _ = self._make_provider(mapping_doc=_mapping_doc(teams=MAPPING_TEAMS))
        identity = provider.build_identity(self._login_state(groups=()))
        provider.update_identity(identity, {})
        assert self._member_slugs() == []


@no_silo_test
class GroupSyncRefreshTest(_GroupSyncCaseBase):
    """Refresh behavior. The id_token source verifies the *new* id token from
    the refresh response against a fake JWKS (installed per test)."""

    _jwt_key = None
    _jwt_kid = "jwks-kid"

    def setUp(self):
        super().setUp()
        self._jwt_key = _rsa_key()
        self._install_jwks()

    def _install_jwks(self):
        _install_fake_jwks(self, self._jwt_kid, self._jwt_key)

    def _signed(self, payload, *, kid=None, key=None):
        payload = dict(payload)
        # verify_jwt checks the issuer; keep it consistent with the patched
        # module settings.
        payload.setdefault("iss", "https://idp.example.com/")
        payload.setdefault("sub", "some-sub")
        return _signed_token(
            payload,
            key=key if key is not None else self._jwt_key,
            kid=kid or self._jwt_kid,
        )

    def _prepared_refresh(self, *, claim_source, initial_data, token_response, mapping_doc=None):
        doc = mapping_doc if mapping_doc is not None else _mapping_doc(teams=MAPPING_TEAMS)
        _enable_group_sync(_write_mapping(self, doc), claim_source=claim_source)
        issuer = "https://idp.example.com/"
        for module in TARGET_MODULES:
            module.ISSUER = issuer
            module.JWKS_ENDPOINT = issuer + "certs"

        auth_provider = AuthProvider.objects.create(
            provider="oidc", organization_id=self.organization.id
        )
        identity = AuthIdentity.objects.create(
            auth_provider=auth_provider,
            user=self.user,
            data=dict(initial_data),
        )

        from types import SimpleNamespace

        oauth2 = _oauth2_module()

        @contextlib.contextmanager
        def _patches():
            with (
                _swap_attr(
                    oauth2, "safe_urlopen", lambda *a, **k: SimpleNamespace(status_code=200)
                ),
                _swap_attr(
                    oauth2,
                    "safe_urlread",
                    lambda *a, **k: json.dumps(token_response).encode(),
                ),
            ):
                yield

        provider = provider_module.OIDCProvider(domains=["example.com"])
        return provider, identity, _patches

    def _token_response(self, *, with_id_token=True, id_token=None):
        response = {
            "access_token": "new-access",
            "token_type": "bearer",
            "refresh_token": "fresh-refresh",
        }
        if with_id_token:
            response["id_token"] = id_token
        return response

    def _initial_data(self, *, with_id_token=True, id_token=None):
        data = {"access_token": "old", "refresh_token": "rt"}
        if with_id_token:
            data["id_token"] = id_token
        return data

    def test_refresh_applies_group_sync_after_token_update(self):
        token = self._signed({"groups": ["developers"], "sub": "some-sub"})
        provider, identity, patches = self._prepared_refresh(
            claim_source="id_token",
            initial_data=self._initial_data(id_token=token),
            token_response=self._token_response(id_token=token),
        )
        with patches():
            provider.refresh_identity(identity)

        identity.refresh_from_db()
        assert identity.data["access_token"] == "new-access"
        assert self._member_slugs() == ["alpha"]
        omt = OrganizationMemberTeam.objects.get(
            organizationmember=self.member, team=self.team_alpha
        )
        assert omt.role == "admin"

    def test_refresh_verifies_new_id_token_signature(self):
        # Signed with a key that is not in the JWKS: the new id token must be
        # rejected by verification, and the failure must only be logged.
        rogue_key = _rsa_key()
        rogue_token = _signed_token(
            {"groups": ["developers"], "sub": "some-sub"}, key=rogue_key, kid="rogue-kid"
        )
        provider, identity, patches = self._prepared_refresh(
            claim_source="id_token",
            initial_data=self._initial_data(),
            token_response=self._token_response(id_token=rogue_token),
        )
        with patches():
            provider.refresh_identity(identity)  # must not raise

        identity.refresh_from_db()
        assert identity.data["access_token"] == "new-access"
        # Membership untouched because the id token did not verify.
        assert self._member_slugs() == ["alpha", "beta"]

    def test_refresh_without_id_token_in_response_skips_sync(self):
        provider, identity, patches = self._prepared_refresh(
            claim_source="id_token",
            initial_data=self._initial_data(with_id_token=False),
            token_response=self._token_response(with_id_token=False),
        )
        with patches():
            provider.refresh_identity(identity)  # must not raise, only warns

        identity.refresh_from_db()
        assert identity.data["access_token"] == "new-access"
        # Membership untouched (sync skipped).
        assert self._member_slugs() == ["alpha", "beta"]

    def test_refresh_with_invalid_claim_does_not_invalidate(self):
        token = self._signed({"sub": "some-sub"})  # valid signature, no groups claim
        provider, identity, patches = self._prepared_refresh(
            claim_source="id_token",
            initial_data=self._initial_data(id_token=token),
            token_response=self._token_response(id_token=token),
        )
        with patches():
            provider.refresh_identity(identity)

        identity.refresh_from_db()
        assert identity.data["access_token"] == "new-access"
        # Membership untouched.
        assert self._member_slugs() == ["alpha", "beta"]

    def test_refresh_access_token_source_without_jwks_only_logs(self):
        provider, identity, patches = self._prepared_refresh(
            claim_source="access_token",
            initial_data=self._initial_data(with_id_token=False),
            token_response=self._token_response(with_id_token=False),
        )
        for module in TARGET_MODULES:
            module.JWKS_ENDPOINT = None  # verification impossible -> sync skipped

        with patches():
            provider.refresh_identity(identity)  # must not raise

        identity.refresh_from_db()
        assert identity.data["access_token"] == "new-access"
        assert self._member_slugs() == ["alpha", "beta"]

    # -- denyUnmapped on the refresh path ---------------------------------

    def _deny_mapping(self):
        return _mapping_doc(
            teams=MAPPING_TEAMS,
            orgRoles=[{"group": "developers", "role": "admin"}],
            denyUnmapped=True,
        )

    def test_refresh_denied_by_mapping_invalidates_identity(self):
        token = self._signed({"groups": ["unrelated-group"], "sub": "some-sub"})
        provider, identity, patches = self._prepared_refresh(
            claim_source="id_token",
            initial_data=self._initial_data(id_token=token),
            token_response=self._token_response(id_token=token),
            mapping_doc=self._deny_mapping(),
        )
        raised = None
        with patches():
            try:
                provider.refresh_identity(identity)
            except IdentityNotValid as exc:
                raised = exc
        assert raised is not None

        # No sync ran at all: membership is untouched.
        assert self._member_slugs() == ["alpha", "beta"]

    def test_refresh_denied_by_mapping_with_matching_groups_syncs(self):
        token = self._signed({"groups": ["developers"], "sub": "some-sub"})
        provider, identity, patches = self._prepared_refresh(
            claim_source="id_token",
            initial_data=self._initial_data(id_token=token),
            token_response=self._token_response(id_token=token),
            mapping_doc=self._deny_mapping(),
        )
        with patches():
            provider.refresh_identity(identity)  # mapped -> allowed, sync runs

        assert self._member_slugs() == ["alpha"]
