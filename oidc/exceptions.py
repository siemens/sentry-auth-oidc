"""Exceptions for the optional group-based access synchronization.

The base module has no Django/Sentry dependencies so it can be imported (and
tested) without a full Sentry installation.
"""


class GroupSyncError(Exception):
    """Base class for all group synchronization errors."""


class GroupSyncConfigurationError(GroupSyncError):
    """The group mapping is missing or invalid, a claim is missing or invalid,
    or a token could not be validated.

    During an interactive login such an error aborts the login. During an
    identity refresh it is only logged and the identity is left untouched.
    """
