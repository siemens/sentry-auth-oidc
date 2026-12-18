import requests
from django.conf import settings

AUTHORIZATION_ENDPOINT = getattr(settings, "OIDC_AUTHORIZATION_ENDPOINT", None)
TOKEN_ENDPOINT = getattr(settings, "OIDC_TOKEN_ENDPOINT", None)
CLIENT_ID = getattr(settings, "OIDC_CLIENT_ID", None)
CLIENT_SECRET = getattr(settings, "OIDC_CLIENT_SECRET", None)
USERINFO_ENDPOINT = getattr(settings, "OIDC_USERINFO_ENDPOINT", None)
USERINFO_NAME_CLAIM = getattr(settings, "OIDC_USERINFO_NAME_CLAIM", "name")
SCOPE = getattr(settings, "OIDC_SCOPE", "openid email")
WELL_KNOWN_SCHEME = "/.well-known/openid-configuration"
ERR_INVALID_RESPONSE = "Unable to fetch user information from provider.  Please check the log."
ISSUER = None
JWKS_URI = None

DATA_VERSION = "1"

OIDC_DOMAIN = getattr(settings, "OIDC_DOMAIN", None)
if OIDC_DOMAIN:
    WELL_KNOWN_URL = OIDC_DOMAIN.strip("/") + WELL_KNOWN_SCHEME
    well_known_values = requests.get(WELL_KNOWN_URL, timeout=2.0).json()
    if well_known_values:
        USERINFO_ENDPOINT = well_known_values["userinfo_endpoint"]
        AUTHORIZATION_ENDPOINT = well_known_values["authorization_endpoint"]
        TOKEN_ENDPOINT = well_known_values["token_endpoint"]
        ISSUER = well_known_values["issuer"]
        JWKS_URI = well_known_values.get("jwks_uri")


config_issuer = getattr(settings, "OIDC_ISSUER", None)
if config_issuer:
    ISSUER = config_issuer

# Optional group-based access synchronization (off by default, see
# ``oidc/group_sync.py`` for details). The mapping file is re-read on every
# sync, but the settings below are snapshot at import time like the other
# provider settings.
GROUP_SYNC_ENABLED = getattr(settings, "OIDC_GROUP_SYNC_ENABLED", False)
GROUPS_CLAIM = getattr(settings, "OIDC_GROUPS_CLAIM", "groups")
GROUPS_CLAIM_SOURCE = getattr(settings, "OIDC_GROUPS_CLAIM_SOURCE", "id_token")
GROUP_MAPPING_FILE = getattr(settings, "OIDC_GROUP_MAPPING_FILE", None)
# Inline mapping (usually a dict) for tests and setups without a file; the
# file takes precedence when both are configured.
GROUP_MAPPING_INLINE = getattr(settings, "OIDC_GROUP_MAPPING", None)
JWKS_ENDPOINT = getattr(settings, "OIDC_JWKS_ENDPOINT", None) or JWKS_URI

#: Pipeline state key holding the resolved list of group names for the
#: current login attempt.
GROUPS_STATE_KEY = "oidc_group_sync_groups"

# Provider name for display in the Sentry UI.
PROVIDER_NAME = getattr(settings, "OIDC_PROVIDER_NAME", None) or ISSUER or "OIDC"
