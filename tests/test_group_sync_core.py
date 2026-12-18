"""Unit tests for the group mapping, the groups claim, role resolution and the
JWKS-based access token verification. These tests do not need a database.
"""

from __future__ import annotations

import base64
import json
import time
from types import SimpleNamespace

import pytest

from oidc import jwks
from oidc.exceptions import GroupSyncConfigurationError
from oidc.group_sync import (
    compute_desired_state,
    extract_groups_claim,
    has_matching_org_role,
    load_group_mapping,
    parse_group_mapping,
)


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def _int_to_b64url(number: int) -> str:
    return _b64url(number.to_bytes((number.bit_length() + 7) // 8, "big"))


# ---------------------------------------------------------------------------
# JWKS test environment
# ---------------------------------------------------------------------------


def _rsa_jwk(kid, private_key):
    public_numbers = private_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _int_to_b64url(public_numbers.n),
        "e": _int_to_b64url(public_numbers.e),
    }


@pytest.fixture
def jwks_env(monkeypatch):
    """Patch ``oidc.jwks`` network access with a controllable JWKS endpoint."""
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    initial_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rotated_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = "initial-key"
    rotated_kid = "rotated-key"

    state = SimpleNamespace(
        document={"keys": [_rsa_jwk(kid, initial_key)]},
        calls={},
    )

    class FakeResponse:
        def __init__(self, payload, status_code=200):
            self.payload = payload
            self.status_code = status_code

        def json(self):
            return self.payload

    def fake_get(url, **kwargs):
        state.calls[url] = state.calls.get(url, 0) + 1
        return FakeResponse(state.document)

    monkeypatch.setattr(
        jwks, "requests", type("_FakeRequests", (), {"get": staticmethod(fake_get)})
    )
    jwks.clear_jwks_cache()

    def make_token(key, token_kid, payload):
        pem = key.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )
        return jwt.encode(payload, pem, algorithm="RS256", headers={"kid": token_kid})

    return SimpleNamespace(
        issuer="https://idp.example.com/",
        kid=kid,
        rotated_kid=rotated_kid,
        initial_key=initial_key,
        rotated_key=rotated_key,
        make_token=make_token,
        doc=state.document,
        calls=state.calls,
    )


def _rotate(env, monkeypatch):
    env.doc["keys"] = [_rsa_jwk(env.rotated_kid, env.rotated_key)]


# ---------------------------------------------------------------------------
# Mapping
# ---------------------------------------------------------------------------


def test_parse_group_mapping_happy_path():
    mapping = parse_group_mapping(
        {
            "version": 1,
            "defaultOrgRole": "member",
            "orgRoles": [{"group": "admins", "role": "owner"}],
            "teams": [{"team": "payments", "group": "team-payments", "role": "admin"}],
        }
    )
    assert mapping.version == 1
    assert mapping.default_org_role == "member"
    assert mapping.org_roles == (("admins", "owner"),)
    assert mapping.teams == (("payments", "team-payments", "admin"),)


def test_parse_group_mapping_defaults_lists():
    mapping = parse_group_mapping({"version": 1, "defaultOrgRole": "manager"})
    assert mapping.org_roles == ()
    assert mapping.teams == ()
    assert mapping.default_org_role == "manager"
    assert mapping.deny_unmapped is False


@pytest.mark.parametrize(("value", "expected"), [(True, True), (False, False)])
def test_parse_group_mapping_deny_unmapped(value, expected):
    mapping = parse_group_mapping({"version": 1, "defaultOrgRole": "member", "denyUnmapped": value})
    assert mapping.deny_unmapped is expected


@pytest.mark.parametrize("bad", ["yes", 1, 0, [1], {"x": 1}])
def test_parse_group_mapping_deny_unmapped_requires_bool(bad):
    with pytest.raises(GroupSyncConfigurationError):
        parse_group_mapping({"version": 1, "defaultOrgRole": "member", "denyUnmapped": bad})


@pytest.mark.parametrize("bad_version", [None, 2, "1"])
def test_parse_group_mapping_unknown_version(bad_version):
    with pytest.raises(GroupSyncConfigurationError):
        parse_group_mapping({"version": bad_version, "defaultOrgRole": "member"})


@pytest.mark.parametrize(
    "document",
    [
        None,
        "string",
        {"version": 1},  # missing defaultOrgRole
        {"version": 1, "defaultOrgRole": "boss"},
        {"version": 1, "defaultOrgRole": "member", "orgRoles": "nope"},
        {"version": 1, "defaultOrgRole": "member", "orgRoles": [{"group": "g"}]},
        {"version": 1, "defaultOrgRole": "member", "orgRoles": [{"group": "g", "role": "boss"}]},
        {
            "version": 1,
            "defaultOrgRole": "member",
            "teams": [{"team": "t", "group": "g", "role": "superadmin"}],
        },
        {"version": 1, "defaultOrgRole": "member", "teams": [{"group": "g", "role": "admin"}]},
    ],
)
def test_parse_group_mapping_invalid_documents(document):
    with pytest.raises(GroupSyncConfigurationError):
        parse_group_mapping(document)


def test_load_group_mapping_reads_file_every_call(tmp_path):
    mapping_file = tmp_path / "mapping.json"
    mapping_file.write_text(json.dumps({"version": 1, "defaultOrgRole": "member"}))
    first = load_group_mapping(str(mapping_file))
    mapping_file.write_text(json.dumps({"version": 1, "defaultOrgRole": "owner"}))
    second = load_group_mapping(str(mapping_file))
    assert first.default_org_role == "member"
    assert second.default_org_role == "owner"


def test_load_group_mapping_missing_file():
    with pytest.raises(GroupSyncConfigurationError):
        load_group_mapping("/nonexistent/mapping.json")


def test_load_group_mapping_invalid_file_content(tmp_path):
    mapping_file = tmp_path / "broken.json"
    mapping_file.write_text("{ not json")
    with pytest.raises(GroupSyncConfigurationError):
        load_group_mapping(str(mapping_file))


def test_load_group_mapping_inline_fallback_and_precedence(tmp_path):
    inline = {"version": 1, "defaultOrgRole": "member"}
    assert load_group_mapping(None, inline).default_org_role == "member"

    mapping_file = tmp_path / "mapping.json"
    mapping_file.write_text(json.dumps({"version": 1, "defaultOrgRole": "owner"}))
    # the file wins over the inline mapping
    assert load_group_mapping(str(mapping_file), inline).default_org_role == "owner"


def test_load_group_mapping_nothing_configured():
    with pytest.raises(GroupSyncConfigurationError):
        load_group_mapping(None, None)


# ---------------------------------------------------------------------------
# Claim extraction
# ---------------------------------------------------------------------------


def test_extract_groups_claim_flat_list():
    assert extract_groups_claim({"groups": ["a", "b"]}, "groups") == ["a", "b"]


def test_extract_groups_claim_single_string():
    assert extract_groups_claim({"groups": "a"}, "groups") == ["a"]


def test_extract_groups_claim_dotted_path():
    payload = {"realm_access": {"roles": ["cicd_VW_administrators", "stash-VWNI-users"]}}
    assert extract_groups_claim(payload, "realm_access.roles") == [
        "cicd_VW_administrators",
        "stash-VWNI-users",
    ]


def test_extract_groups_claim_dotted_path_nested_string():
    payload = {"resource_access": {"sentry": {"roles": "admin"}}}
    assert extract_groups_claim(payload, "resource_access.sentry.roles") == ["admin"]


def test_extract_groups_claim_empty_list_is_valid():
    assert extract_groups_claim({"groups": []}, "groups") == []


def test_extract_groups_claim_whitespace_only_entries_are_dropped():
    assert extract_groups_claim({"groups": ["  a ", "   ", "b"]}, "groups") == ["a", "b"]


@pytest.mark.parametrize(
    "payload,path",
    [
        ({}, "groups"),
        ({"groups": {"not": "a list"}}, "groups"),
        ({"groups": ["a", 5]}, "groups"),
        ({"groups": "a"}, "realm_access.roles"),
        ({"groups": None}, "groups"),
    ],
)
def test_extract_groups_claim_errors(payload, path):
    with pytest.raises(GroupSyncConfigurationError):
        extract_groups_claim(payload, path)


# ---------------------------------------------------------------------------
# Role resolution
# ---------------------------------------------------------------------------


def test_compute_desired_state_highest_roles_win():
    mapping = parse_group_mapping(
        {
            "version": 1,
            "defaultOrgRole": "member",
            "orgRoles": [
                {"group": "ops", "role": "manager"},
                {"group": "admins", "role": "owner"},
                {"group": "ignored", "role": "owner"},
            ],
            "teams": [
                {"team": "a", "group": "g1", "role": "contributor"},
                {"team": "a", "group": "g2", "role": "admin"},
                {"team": "b", "group": "g3", "role": "admin"},
                {"team": "c", "group": "missing", "role": "admin"},
            ],
        }
    )
    teams, org_role = compute_desired_state(mapping, ["g1", "g2", "g3", "admins"])
    assert teams == {"a": "admin", "b": "admin"}
    assert org_role == "owner"


def test_compute_desired_state_falls_back_to_default_role():
    mapping = parse_group_mapping(
        {
            "version": 1,
            "defaultOrgRole": "manager",
            "orgRoles": [{"group": "admins", "role": "owner"}],
            "teams": [],
        }
    )
    teams, org_role = compute_desired_state(mapping, ["random-group"])
    assert teams == {}
    assert org_role == "manager"


def test_compute_desired_state_empty_groups_yields_only_default():
    mapping = parse_group_mapping(
        {
            "version": 1,
            "defaultOrgRole": "member",
            "orgRoles": [{"group": "admins", "role": "owner"}],
            "teams": [{"team": "a", "group": "admins", "role": "admin"}],
        }
    )
    teams, org_role = compute_desired_state(mapping, [])
    assert teams == {}
    assert org_role == "member"


@pytest.mark.parametrize(
    ("groups", "expected"),
    [
        (["admins"], True),
        (["random", "admins"], True),
        (["random"], False),
        ([], False),
    ],
)
def test_has_matching_org_role(groups, expected):
    mapping = parse_group_mapping(
        {
            "version": 1,
            "defaultOrgRole": "member",
            "orgRoles": [{"group": "admins", "role": "owner"}],
        }
    )
    assert has_matching_org_role(mapping, groups) is expected


def test_has_matching_org_role_without_org_roles_never_matches():
    mapping = parse_group_mapping({"version": 1, "defaultOrgRole": "member"})
    assert has_matching_org_role(mapping, ["admins", "whatever"]) is False


# ---------------------------------------------------------------------------
# JWKS / JWT verification
# ---------------------------------------------------------------------------

JWKS_URL = "https://idp.example.com/protocol/openid-connect/certs"


def test_verify_jwt_valid_ignores_audience(jwks_env):
    payload = {
        "iss": jwks_env.issuer,
        "sub": "123",
        "exp": int(time.time()) + 3600,
        "aud": ["account"],  # deliberately not checked
    }
    token = jwks_env.make_token(jwks_env.initial_key, jwks_env.kid, payload)
    claims = jwks.verify_jwt(token, issuer=jwks_env.issuer, jwks_url=JWKS_URL)
    assert claims["sub"] == "123"


def test_verify_jwt_wrong_issuer(jwks_env):
    token = jwks_env.make_token(
        jwks_env.initial_key,
        jwks_env.kid,
        {"iss": "https://evil.example.com/", "exp": int(time.time()) + 3600},
    )
    with pytest.raises(GroupSyncConfigurationError):
        jwks.verify_jwt(token, issuer=jwks_env.issuer, jwks_url=JWKS_URL)


def test_verify_jwt_expired(jwks_env):
    token = jwks_env.make_token(
        jwks_env.initial_key,
        jwks_env.kid,
        {"iss": jwks_env.issuer, "exp": int(time.time()) - 10},
    )
    with pytest.raises(GroupSyncConfigurationError):
        jwks.verify_jwt(token, issuer=jwks_env.issuer, jwks_url=JWKS_URL)


def test_verify_jwt_wrong_signing_key(jwks_env):
    # Signed with the rotated (foreign) key while the JWKS serves the initial
    # key under the same kid => the signature must not verify.
    token = jwks_env.make_token(
        jwks_env.rotated_key, jwks_env.kid, {"iss": jwks_env.issuer, "exp": int(time.time()) + 3600}
    )
    with pytest.raises(GroupSyncConfigurationError):
        jwks.verify_jwt(token, issuer=jwks_env.issuer, jwks_url=JWKS_URL)


def test_verify_jwt_key_rotation_reloads_jwks(jwks_env, monkeypatch):
    # Warm the cache with the initial key material.
    assert jwks.fetch_jwks(JWKS_URL)
    # Rotate the key set; the new kid is unknown to the warmed cache, so the
    # lookup forces a reload and the new key is used.
    _rotate(jwks_env, monkeypatch)
    token = jwks_env.make_token(
        jwks_env.rotated_key,
        jwks_env.rotated_kid,
        {"iss": jwks_env.issuer, "exp": int(time.time()) + 3600},
    )
    claims = jwks.verify_jwt(token, issuer=jwks_env.issuer, jwks_url=JWKS_URL)
    assert claims["iss"] == jwks_env.issuer
    assert jwks_env.calls[JWKS_URL] == 2  # initial fetch + forced reload


def test_fetch_jwks_caches_between_calls(jwks_env):
    assert jwks.fetch_jwks(JWKS_URL)
    again = jwks.fetch_jwks(JWKS_URL)
    assert jwks_env.calls[JWKS_URL] == 1
    assert set(again) == {jwks_env.kid}


def test_verify_jwt_garbage_token(jwks_env):
    with pytest.raises(GroupSyncConfigurationError):
        jwks.verify_jwt("not-a-jwt", issuer=jwks_env.issuer, jwks_url=JWKS_URL)


def test_verify_jwt_missing_kid_header(jwks_env):
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = other_key.private_bytes(
        encoding=Encoding.PEM, format=PrivateFormat.PKCS8, encryption_algorithm=NoEncryption()
    )
    # RS256 without a kid in the header
    token = jwt.encode({"iss": jwks_env.issuer}, pem, algorithm="RS256")
    with pytest.raises(GroupSyncConfigurationError):
        jwks.verify_jwt(token, issuer=jwks_env.issuer, jwks_url=JWKS_URL)


def test_jwk_ec_conversion():
    from cryptography.hazmat.primitives.asymmetric import ec

    ec_key = ec.generate_private_key(ec.SECP256R1())
    public_numbers = ec_key.public_key().public_numbers()
    document = {
        "kty": "EC",
        "crv": "P-256",
        "kid": "ec-1",
        "x": _int_to_b64url(public_numbers.x),
        "y": _int_to_b64url(public_numbers.y),
    }
    key = jwks.jwk_to_public_key(document)
    assert type(key) is type(ec_key.public_key())


def test_jwk_unsupported_kty():
    with pytest.raises(GroupSyncConfigurationError):
        jwks.jwk_to_public_key({"kty": "oct", "kid": "k"})
