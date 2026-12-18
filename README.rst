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

Trusting the IdP's ``email_verified`` Claim (Optional)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

By default Sentry does not trust an OIDC provider's ``email_verified`` claim:
brand-new SSO users receive a confirmation email, and their email address stays
marked as unverified. Enable this feature when your identity provider itself
guarantees that email addresses are verified (most corporate IdPs do, e.g.
Keycloak/Okta/Azure AD with enforced email verification):

.. code-block:: python

    OIDC_TRUST_EMAIL_VERIFIED = True   # default: False (behavior unchanged)

Effect (requires a Sentry version with the trusted-provider mechanism, i.e.
``sentry.auth.email_verification``; on older versions the plugin logs a
warning and behaves as before):

- **New users:** the provider is registered in Sentry's
  ``TRUSTED_EMAIL_VERIFIED_PROVIDERS`` registry at startup. When the IdP
  certifies the address (``email_verified: true``), Sentry skips the
  confirmation email and marks the new user's email as verified directly.
- **Existing users:** on every SSO login the user's ``UserEmail`` entry for
  the claimed address is marked ``is_verified = true`` (case-insensitive
  match). The claim is normalized to a real boolean — IdPs such as Keycloak
  deliver it as the string ``"true"``, which Sentry's strict check would not
  accept unnormalized.
- **Periodic identity refresh:** the mark is repeated, but **only** when the
  claim was recorded from a login (persisted in the identity data). If the
  claim is not available there, nothing is touched.

.. warning::

    This is a **trust boundary**. Only enable the setting when your IdP
    actively verifies email addresses (enforced in its policy). Otherwise an
    attacker who registers an unverified address at the IdP would get that
    address treated as verified in Sentry — which can weaken account-protection
    features that rely on verified emails (e.g. ownership proofs).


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
