OpenIDConnect Auth for Sentry
=============================

An SSO provider for Sentry which enables `OpenID Connect <http://openid.net/connect/>`_ Apps authentication.

This is a fork of `sentry-auth-google <https://github.com/getsentry/sentry-auth-google/>`_.

Why fork, instead of adapting sentry-auth-google to work with every OpenID Connect provider?
--------------------------------------------------------------------------------------------
The maintainer has different ideas with sentry-auth-google. See:

* https://github.com/getsentry/sentry-auth-google/pull/29
* https://github.com/getsentry/sentry/issues/5650

Install
-------

::

    $ pip install sentry-auth-oidc

Example Setup for Google
------------------------

Start by `creating a project in the Google Developers Console <https://console.developers.google.com>`_.

In the **Authorized redirect URIs** add the SSO endpoint for your installation::

    https://sentry.example.com/auth/sso/

Naturally other providers, that are supporting OpenID-Connect can also be used (like GitLab).

Finally, obtain the API keys and the well-known account URL and plug them into your ``sentry.conf.py``:

.. code-block:: python

    OIDC_CLIENT_ID = ""

    OIDC_CLIENT_SECRET = ""

    OIDC_SCOPE = "openid email"

    OIDC_DOMAIN = "https://accounts.google.com"  # e.g. for Google

    # Optional: UserInfo claim to use as Sentry's display name.
    # Defaults to "name".
    OIDC_USERINFO_NAME_CLAIM = "name"

The ``OIDC_DOMAIN`` defines where the OIDC configuration is going to be pulled from.
Basically it specifies the OIDC server and adds the path ``.well-known/openid-configuration`` to it.
That's where different endpoint paths can be found.

Detailed information can be found in the `ProviderConfig <https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig>`_ specification.

Configuration Options
~~~~~~~~~~~~~~~~~~~~~

You can customize the provider display name:

.. code-block:: python

    OIDC_PROVIDER_NAME = "My Company SSO"

The ``OIDC_PROVIDER_NAME`` controls how the provider appears in the Sentry UI. The name is also used to generate
login, identity-linking, and organization authentication settings screens.

Note: The ``OIDC_ISSUER`` setting is used internally for token validation and is not displayed to users.
Use ``OIDC_PROVIDER_NAME`` to customize the display name instead.
If ``OIDC_PROVIDER_NAME`` is not set, the provider name falls back to the configured or discovered issuer for
backwards compatibility, and then to ``OIDC``.

Custom Icon
~~~~~~~~~~~

To add a custom icon for your OIDC provider, add custom CSS to your self-hosted Sentry deployment.
The icon CSS class is based on the stable provider key, so it stays ``oidc`` even when
``OIDC_PROVIDER_NAME`` is customized.

For a quick overview, the CSS hook is:

.. code-block:: css

    .provider-logo.oidc {
        background-image: url('/static/your-oidc-icon.svg');
    }

See `Custom Provider Icon <docs/custom-provider-icon.md>`_ for self-hosted Sentry image examples.

If your provider doesn't support the ``OIDC_DOMAIN``, then you have to set these
required endpoints by yourself (autorization_endpoint, token_endpoint, userinfo_endpoint, issuer).

.. code-block:: python

    OIDC_AUTHORIZATION_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"  # e.g. for Google

    OIDC_TOKEN_ENDPOINT = "https://www.googleapis.com/oauth2/v4/token"  # e.g. for Google

    OIDC_USERINFO_ENDPOINT = "https://www.googleapis.com/oauth2/v3/userinfo" # e.g. for Google

    OIDC_ISSUER = "Google"

Group-Based Access Synchronization
----------------------------------

Optional feature (disabled by default; default behavior is unchanged) that
synchronizes a user's Sentry **organization role** and **team memberships**
from the groups the IdP reports for the user.

.. warning::

    This is a **full sync**: whenever the feature is enabled, a user ends up
    in *exactly* the teams the mapping assigns to the user's groups and in
    **no other team** — including teams they were added to manually. Users
    whose groups no longer match any mapping entry lose all team memberships.
    Configure the mapping so that the union of its ``teams`` entries covers
    every team you want SSO users to be able to belong to.

Enabling it
~~~~~~~~~~~

.. code-block:: python

    OIDC_GROUP_SYNC_ENABLED = True          # master switch (default: False)
    OIDC_GROUP_MAPPING_FILE = "/etc/sentry/group-mapping.json"
    # alternative / complement: inline mapping (the file wins when both are set)
    # OIDC_GROUP_MAPPING = {"version": 1, ...}

    OIDC_GROUPS_CLAIM = "groups"            # dotted claim path, default: "groups"
    OIDC_GROUPS_CLAIM_SOURCE = "id_token"   # one of: id_token | userinfo | access_token
    OIDC_JWKS_ENDPOINT = None               # optional; falls back to the jwks_uri from discovery

Behavior
~~~~~~~~

- During the **interactive login** the groups claim is resolved. A missing or
  malformed claim, an unverifiable token, or a missing/invalid mapping file
  **rejects the login** with an understandable error screen (details are
  logged). If everything is fine, the sync runs once the user's identity and
  organization membership are established.
- ``denyUnmapped`` (see mapping schema): when it is ``true`` and **none** of
  the user's groups matches an ``orgRoles`` entry, the user has no access at
  all:

  - **Login:** the login is rejected with a clear "no access" error screen.
  - **Refresh:** if the token is valid and carries the claim but no
    ``orgRoles`` group matches, the user's **identity is invalidated** (the
    next SSO check in Sentry marks the identity as not valid, and the user is
    locked out until a mapping matches again). No synchronization runs in
    that case.

- The same sync runs again whenever the identity is periodically **refreshed**.
  With the ``id_token`` source, the **new** id token returned by the token
  refresh is cryptographically verified against the JWKS (as the access
  token is) and its claim is read from that verified token — the old,
  stored token is never trusted blindly. If the refresh response does not
  contain an id token, the sync is skipped with a warning. Aside from the
  explicit ``denyUnmapped`` invalidation above, a failed sync on the refresh
  path is only logged and **never** invalidates the user's identity.
- The mapping file (``OIDC_GROUP_MAPPING_FILE``) is **re-read on every sync**,
  so mapping changes take effect on the next login/refresh without a restart.
- The mapping applies to the organization the user logs into.
- The last remaining owner of an organization is never demoted (logged as a
  warning); team slugs that do not exist yet are skipped with a warning and
  picked up on the next sync (handy when teams are created asynchronously by
  automation).

Mapping Schema
~~~~~~~~~~~~~~

Versioned JSON; ``version`` must be ``1``.

.. code-block:: json

    {
        "version": 1,
        "defaultOrgRole": "member",
        "denyUnmapped": true,
        "orgRoles": [
            {"group": "secops-admins", "role": "admin"},
            {"group": "platform-owners", "role": "owner"}
        ],
        "teams": [
            {"team": "secops", "group": "secops-admins", "role": "admin"},
            {"team": "frontend", "group": "frontend-team", "role": "contributor"}
        ]
    }

- ``defaultOrgRole``: ``member`` | ``admin`` | ``manager`` | ``owner`` — the
  organization role applied when none of the user's groups matches an
  ``orgRoles`` entry (may lower the current role, except for the last owner).
- ``denyUnmapped`` (optional, default ``false``): when ``true``, a user whose
  groups do not match any ``orgRoles`` entry is considered *unauthorized*
  and is denied at login / invalidated on refresh (see above). When a
  ``denyUnmapped: true`` mapping has no ``orgRoles`` entries at all, *everyone*
  is denied.
- ``orgRoles[].role``: same set; the **highest** role of the user's matching
  groups wins.
- ``teams[].team``: existing team **slug**; ``teams[].role``: ``contributor``
  | ``admin``; per team the **highest** role of the matching entries wins.

Access-Token Source (JWKS Verification)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``OIDC_GROUPS_CLAIM_SOURCE = "access_token"`` verifies the access token as a
JWT against the identity provider's JWKS (signature, ``iss``, expiration; the
``aud`` claim is intentionally *not* checked because many IdPs do not set it
on access tokens). The JWKS document is fetched once and cached; it is
re-fetched automatically when the token references an unknown key id (``kid``),
so key rotations are transparent. The JWKS URL is taken from
``OIDC_JWKS_ENDPOINT`` or, if unset, from the ``jwks_uri`` published in the
OIDC discovery document (``OIDC_DOMAIN``).

Keycloak Example
~~~~~~~~~~~~~~~~

Expose the realm roles via a protocol mapper or claim mapping so that they end
up in the access token under ``realm_access.roles``:

.. code-block:: python

    OIDC_GROUP_SYNC_ENABLED = True
    OIDC_GROUPS_CLAIM = "realm_access.roles"   # dotted path into the token
    OIDC_GROUPS_CLAIM_SOURCE = "access_token"
    OIDC_GROUP_MAPPING_FILE = "/etc/sentry/keycloak-group-mapping.json"
    OIDC_JWKS_ENDPOINT = (
        "https://idp.example.com/realms/master/protocol/openid-connect/certs"
    )

.. code-block:: json

    {
        "version": 1,
        "defaultOrgRole": "member",
        "orgRoles": [{"group": "sentry:admins", "role": "admin"}],
        "teams": [
            {"team": "security", "group": "sentry:secops", "role": "admin"},
            {"team": "app-frontend", "group": "sentry:frontend", "role": "contributor"}
        ]
    }

Development
-----------

FAQ
~~~~~

- If you are using macOS brew's openssl and you get a psycopg build error such as:
    ::

      ld: library not found for -lssl

  Please setup the following environment variables:
    .. code-block:: bash

      export LDFLAGS="-L/usr/local/opt/openssl/lib"
      export CPPFLAGS="-I/usr/local/opt/openssl/include"
