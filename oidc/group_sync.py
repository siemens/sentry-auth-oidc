"""Synchronization of organization and team membership from IdP groups.

When ``OIDC_GROUP_SYNC_ENABLED`` is set, the groups of the logged-in user (read
from the identity provider according to ``OIDC_GROUPS_CLAIM`` and
``OIDC_GROUPS_CLAIM_SOURCE``) drive the membership in the organization the
user logs into:

* The user is put into exactly the teams that the group mapping assigns to
  their groups (with the highest matching team role per team) and removed from
  all other teams, including teams that were added manually.
* The user's organization role is set to the highest organization role
  assigned to any of their groups, or the mapping's default role when no
  group matches. The last remaining owner of the organization is never
  demoted.

The group mapping is a versioned JSON document, either mounted as a file
(``OIDC_GROUP_MAPPING_FILE``, re-read on every sync) or supplied inline
(``OIDC_GROUP_MAPPING``); the file takes precedence when both are configured.
Unknown teams (e.g. not yet created by automation) are skipped with a warning.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

from . import constants
from .exceptions import GroupSyncConfigurationError, GroupSyncError
from .jwks import verify_jwt

logger = logging.getLogger("sentry.auth.oidc")

#: Pipeline state key holding the resolved list of group names for the
#: current login attempt. Kept as an alias so tests and other plugins can
#: import it from either module.
GROUPS_STATE_KEY = constants.GROUPS_STATE_KEY

MAPPING_VERSION = 1

#: Team roles ordered from lowest to highest privilege.
TEAM_ROLES = ("contributor", "admin")
#: Organization roles ordered from lowest to highest privilege.
ORG_ROLES = ("member", "admin", "manager", "owner")

_TEAM_ROLE_RANK = {role: rank for rank, role in enumerate(TEAM_ROLES)}
_ORG_ROLE_RANK = {role: rank for rank, role in enumerate(ORG_ROLES)}

_VALID_CLAIM_SOURCES = ("id_token", "userinfo", "access_token")


@dataclass(frozen=True)
class GroupMapping:
    """A validated group mapping document."""

    version: int
    default_org_role: str
    org_roles: tuple[tuple[str, str], ...]  # (group, role)
    teams: tuple[tuple[str, str, str], ...]  # (team_slug, group, role)
    deny_unmapped: bool = False


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise GroupSyncConfigurationError(message)


def parse_group_mapping(document: Any) -> GroupMapping:
    """Validate and normalize a group mapping document.

    Raises :class:`~oidc.exceptions.GroupSyncConfigurationError` for any
    structural problem so callers can fail the login with a precise message.
    """
    _require(isinstance(document, dict), "Group mapping must be a JSON object")

    version = document.get("version")
    _require(version == MAPPING_VERSION, f"Unsupported group mapping version {version!r}")

    default_org_role = document.get("defaultOrgRole")
    _require(
        isinstance(default_org_role, str) and default_org_role in _ORG_ROLE_RANK,
        f"defaultOrgRole {default_org_role!r} is not one of {', '.join(ORG_ROLES)}",
    )

    org_roles: list[tuple[str, str]] = []
    raw_org_roles = document.get("orgRoles")
    if raw_org_roles is not None:
        _require(isinstance(raw_org_roles, list), "orgRoles must be a list")
        for entry in raw_org_roles:
            _require(isinstance(entry, dict), "orgRoles entries must be objects")
            group = entry.get("group")
            role = entry.get("role")
            _require(
                isinstance(group, str) and group,
                f"orgRoles entry without a valid 'group': {entry!r}",
            )
            _require(
                isinstance(role, str) and role in _ORG_ROLE_RANK,
                f"orgRoles entry with invalid role {role!r}: {entry!r}",
            )
            org_roles.append((group, role))

    deny_unmapped = document.get("denyUnmapped", False)
    _require(
        isinstance(deny_unmapped, bool),
        f"denyUnmapped {deny_unmapped!r} must be a boolean",
    )

    teams: list[tuple[str, str, str]] = []
    raw_teams = document.get("teams")
    if raw_teams is not None:
        _require(isinstance(raw_teams, list), "teams must be a list")
        for entry in raw_teams:
            _require(isinstance(entry, dict), "teams entries must be objects")
            team = entry.get("team")
            group = entry.get("group")
            role = entry.get("role")
            _require(
                isinstance(team, str) and team, f"teams entry without a valid 'team': {entry!r}"
            )
            _require(
                isinstance(group, str) and group, f"teams entry without a valid 'group': {entry!r}"
            )
            _require(
                isinstance(role, str) and role in _TEAM_ROLE_RANK,
                f"teams entry with invalid role {role!r}: {entry!r}",
            )
            teams.append((team, group, role))

    return GroupMapping(
        version=MAPPING_VERSION,
        default_org_role=default_org_role,
        org_roles=tuple(org_roles),
        teams=tuple(teams),
        deny_unmapped=bool(deny_unmapped),
    )


def has_matching_org_role(mapping: GroupMapping, groups: list[str]) -> bool:
    """Whether any of the user's groups matches an ``orgRoles`` entry."""
    group_set = set(groups)
    return any(group in group_set for group, _ in mapping.org_roles)


def load_group_mapping(
    mapping_file: str | None = None,
    inline_mapping: Any = None,
) -> GroupMapping:
    """Load the group mapping, re-reading the file from disk on every call.

    The file (``mapping_file``) takes precedence over ``inline_mapping``.
    """
    document: Any = None
    if mapping_file:
        try:
            with open(mapping_file, "rb") as fh:
                document = json.load(fh)
        except FileNotFoundError:
            raise GroupSyncConfigurationError(
                f"group mapping file {mapping_file!r} is missing"
            ) from None
        except (OSError, ValueError) as exc:
            raise GroupSyncConfigurationError(
                f"group mapping file {mapping_file!r} could not be read or parsed"
            ) from exc
    if document is None:
        if inline_mapping is not None:
            document = inline_mapping
        else:
            raise GroupSyncConfigurationError(
                "group synchronization is enabled but no group mapping is configured "
                "(OIDC_GROUP_MAPPING_FILE or OIDC_GROUP_MAPPING is required)"
            )
    return parse_group_mapping(document)


def extract_groups_claim(container: Any, claim_path: str) -> list[str]:
    """Extract the groups claim from ``container`` (a decoded token or user
    info payload) following a dotted path such as ``realm_access.roles``.

    The claim may be a single string or a list of strings. An empty list is a
    valid (group-less) claim; a missing or malformed claim raises
    :class:`~oidc.exceptions.GroupSyncConfigurationError`.
    """
    _require(bool(claim_path), "OIDC_GROUPS_CLAIM must not be empty")

    node: Any = container
    for part in claim_path.split("."):
        if not isinstance(node, dict) or part not in node:
            raise GroupSyncConfigurationError(f"claim {claim_path!r} is missing from the token")
        node = node[part]

    if isinstance(node, str):
        values: list[Any] = [node]
    elif isinstance(node, list):
        values = node
    else:
        raise GroupSyncConfigurationError(f"claim {claim_path!r} has an invalid type")

    groups: list[str] = []
    for value in values:
        if not isinstance(value, str):
            raise GroupSyncConfigurationError(f"claim {claim_path!r} has an invalid entry")
        name = value.strip()
        if name:
            groups.append(name)
    return groups


def get_groups_claim_source() -> str:
    source = constants.GROUPS_CLAIM_SOURCE
    if source not in _VALID_CLAIM_SOURCES:
        raise GroupSyncConfigurationError(
            f"OIDC_GROUPS_CLAIM_SOURCE {source!r} is not one of {_VALID_CLAIM_SOURCES}"
        )
    return source


def resolve_groups_for_login(
    *,
    id_token_payload: Any = None,
    userinfo: Any = None,
    access_token: str | None = None,
) -> list[str]:
    """Resolve the groups claim for an interactive login according to
    ``OIDC_GROUPS_CLAIM_SOURCE``.

    For the ``access_token`` source the token is verified against the JWKS
    (signature, issuer, expiry; the audience is not checked).
    """
    source = get_groups_claim_source()
    claim_path = constants.GROUPS_CLAIM
    if source == "access_token":
        if not access_token:
            raise GroupSyncConfigurationError("no access token available for group synchronization")
        jwks_url = constants.JWKS_ENDPOINT
        if not jwks_url:
            raise GroupSyncConfigurationError(
                "OIDC_JWKS_ENDPOINT (or a discovery document exposing jwks_uri) "
                "is required to verify the access token"
            )
        payload = verify_jwt(
            access_token,
            issuer=constants.ISSUER or "",
            jwks_url=jwks_url,
        )
        if not payload.get("iss") or (constants.ISSUER and payload.get("iss") != constants.ISSUER):
            raise GroupSyncConfigurationError("The access token was issued by an unexpected issuer")
        return extract_groups_claim(payload, claim_path)
    if source == "userinfo":
        if userinfo is None:
            raise GroupSyncConfigurationError(
                "user information could not be retrieved for group synchronization"
            )
        return extract_groups_claim(userinfo, claim_path)
    if id_token_payload is None:
        raise GroupSyncConfigurationError("no id token payload available for group synchronization")
    return extract_groups_claim(id_token_payload, claim_path)


def compute_desired_state(mapping: GroupMapping, groups: list[str]):
    """Compute the desired team assignments and organization role.

    Returns ``(teams, org_role)`` where ``teams`` maps team slug to team role
    (the highest matching role wins) and ``org_role`` is the highest
    organization role matching any group, or the default role.
    """
    group_set = set(groups)

    teams: dict[str, int] = {}
    for team_slug, group, role in mapping.teams:
        if group in group_set:
            rank = _TEAM_ROLE_RANK[role]
            teams[team_slug] = max(rank, teams.get(team_slug, -1))

    org_rank: int | None = None
    for group, role in mapping.org_roles:
        if group in group_set:
            rank = _ORG_ROLE_RANK[role]
            if org_rank is None or rank > org_rank:
                org_rank = rank
    org_role = ORG_ROLES[org_rank] if org_rank is not None else mapping.default_org_role

    return {slug: TEAM_ROLES[rank] for slug, rank in teams.items()}, org_role


def describe_groups(groups: list[str]) -> str:
    return ", ".join(sorted(set(groups))) or "(none)"


def mapped_groups(mapping: GroupMapping, groups: list[str]) -> list[str]:
    """The user's groups the mapping references (orgRoles and teams), for
    logging: operators should not have the full group list of every user
    repeated on every login."""
    referenced = {group for group, _ in mapping.org_roles}
    referenced.update(group for _, group, _ in mapping.teams)
    return sorted(set(groups) & referenced)


def log_sync_result(
    result: GroupSyncResult,
    *,
    mapping: GroupMapping,
    groups: list[str],
    organization_id: int,
    user_id: int,
) -> None:
    """The single INFO line per successful sync (the full user group list is
    only available at DEBUG level in ``apply_group_sync``)."""
    logger.info(
        "group-sync finished for user %s in organization %s: %s",
        user_id,
        organization_id,
        result.as_dict(),
        extra={
            "organization_id": organization_id,
            "user_id": user_id,
            "mappedGroups": mapped_groups(mapping, groups),
        },
    )


class GroupSyncResult:
    """Summary of an applied group sync, for logging purposes."""

    def __init__(self) -> None:
        self.joined_teams: list[str] = []
        self.left_teams: list[str] = []
        self.changed_team_roles: list[tuple[str, str | None, str | None]] = []
        self.org_role_changed_from: str | None = None
        self.org_role_changed_to: str | None = None
        self.owner_kept: bool = False
        self.skipped_missing_teams: list[str] = []

    def as_dict(self) -> dict[str, Any]:
        return {
            "joinedTeams": self.joined_teams,
            "leftTeams": self.left_teams,
            "changedTeamRoles": self.changed_team_roles,
            "orgRoleChangedFrom": self.org_role_changed_from,
            "orgRoleChangedTo": self.org_role_changed_to,
            "ownerKept": self.owner_kept,
            "skippedMissingTeams": self.skipped_missing_teams,
        }


def _record_audit(
    *,
    organization_id: int,
    event_name: str,
    target_object_id: int | None,
    target_user_id: int | None,
    data: dict[str, Any],
) -> None:
    """Record an audit log entry via the hybrid-capable log service.

    Auditing is best effort: the sync itself must not be rolled back because a
    region could not write an audit entry.
    """
    try:
        from django.utils import timezone
        from sentry import audit_log
        from sentry.audit_log.services.log import AuditLogEvent, log_service

        log_service.record_audit_log(
            event=AuditLogEvent(
                organization_id=organization_id,
                date_added=timezone.now(),
                event_id=audit_log.get_event_id(event_name),
                actor_user_id=target_user_id,
                actor_label=data.get("email"),
                target_object_id=target_object_id,
                data=data,
                target_user_id=target_user_id,
            )
        )
    except Exception:  # noqa: BLE001 - auditing is best effort
        logger.exception(
            "group-sync failed to record audit event %s",
            event_name,
        )


def apply_group_sync(
    *,
    organization_id: int,
    user_id: int,
    mapping: GroupMapping,
    groups: list[str],
) -> GroupSyncResult:
    """Apply the group mapping to the member's teams and organization role.

    This is a full sync: the member ends up in exactly the teams (with roles)
    described by the mapping and nowhere else, and has the organization role
    derived from their groups. Raises :class:`~oidc.exceptions.GroupSyncError`
    for problems that prevent the sync; callers decide whether to fail the
    login (interactive flow) or only log the error (refresh flow).
    """
    from sentry.models.organizationmember import OrganizationMember
    from sentry.models.organizationmemberteam import OrganizationMemberTeam
    from sentry.models.team import Team
    from sentry.organizations.services.organization import organization_service

    member = organization_service.check_membership_by_id(
        organization_id=organization_id, user_id=user_id
    )
    if member is None:
        raise GroupSyncError(
            f"user {user_id} has no membership in organization {organization_id}; "
            "the sync will run once membership is established"
        )

    desired_teams_by_slug, desired_org_role = compute_desired_state(mapping, groups)

    result = GroupSyncResult()

    # Resolve the teams that exist in Sentry; unknown slugs (e.g. a race with
    # team provisioning) are skipped with a warning and picked up on the next
    # sync.
    slugs = sorted(set(desired_teams_by_slug))
    teams_by_slug = {
        team.slug: team
        for team in Team.objects.filter(organization_id=organization_id, slug__in=slugs)
    }
    for slug in slugs:
        if slug not in teams_by_slug:
            result.skipped_missing_teams.append(slug)
            logger.warning(
                "group-sync skipping team %r: no such team in organization %s (user %s)",
                slug,
                organization_id,
                user_id,
            )
    final_teams = [
        (teams_by_slug[slug], desired_teams_by_slug[slug])
        for slug in slugs
        if slug in teams_by_slug
    ]

    # Determine the effective organization role, protecting the last owner.
    effective_org_role = desired_org_role
    if (
        desired_org_role != member.role
        and member.role == "owner"
        and _ORG_ROLE_RANK[desired_org_role] < _ORG_ROLE_RANK["owner"]
        and not _has_other_owners(organization_id, member.id, organization_service)
    ):
        logger.warning(
            "group-sync keeping organization role %s for user %s in organization %s: "
            "demoting would remove the last owner",
            member.role,
            user_id,
            organization_id,
        )
        result.owner_kept = True
        effective_org_role = member.role

    # Apply team assignments first, then the organization role, mirroring the
    # behaviour of the organization member edit endpoint. The writes are
    # fenced with unguarded_write: on self-hosted installations the sync runs
    # in a single silo and no outbox replication is involved.
    from django.db import router
    from sentry.silo.safety import unguarded_write

    orm_member = OrganizationMember.objects.get(pk=member.id)

    with unguarded_write(using=router.db_for_write(OrganizationMember)):
        # Note: save_team_assignments() rebuilds the whole assignment set, so
        # a pure team-role change is not reported separately; the resulting
        # state is nevertheless logged below.
        diff = _save_team_assignments(orm_member, final_teams)

    for change in diff.added:
        team_slug = change.team.slug
        result.joined_teams.append(team_slug)
        _record_audit(
            organization_id=organization_id,
            event_name="MEMBER_JOIN_TEAM",
            target_object_id=change.omt_id,
            target_user_id=user_id,
            data={
                "team_slug": team_slug,
                "member_id": orm_member.id,
                "email": orm_member.get_email(),
                "is_active": True,
            },
        )
    for change in diff.removed:
        result.left_teams.append(change.team.slug)
        _record_audit(
            organization_id=organization_id,
            event_name="MEMBER_LEAVE_TEAM",
            target_object_id=change.omt_id,
            target_user_id=user_id,
            data={
                "team_slug": change.team.slug,
                "member_id": orm_member.id,
                "email": orm_member.get_email(),
                "is_active": True,
            },
        )

    if effective_org_role != member.role:
        result.org_role_changed_from = member.role
        result.org_role_changed_to = effective_org_role
        with unguarded_write(using=router.db_for_write(OrganizationMemberTeam)):
            _change_org_role(orm_member, effective_org_role)
        _record_audit(
            organization_id=organization_id,
            event_name="MEMBER_EDIT",
            target_object_id=orm_member.id,
            target_user_id=user_id,
            data=orm_member.get_audit_log_data(),
        )

    # The result line (one INFO per sync) is written by the callers via
    # log_sync_result(); here the full user group list is available on DEBUG.
    logger.debug(
        "group-sync applied for user %s in organization %s (all user groups: %s)",
        user_id,
        organization_id,
        describe_groups(groups),
    )
    return result


def _has_other_owners(organization_id: int, member_id: int, organization_service) -> bool:
    """Whether the organization has an owner other than ``member_id``."""
    owners = _get_organization_owner_members(organization_id, organization_service)
    return any(owner.id != member_id for owner in owners)


def _get_organization_owner_members(organization_id: int, organization_service):
    """Owners of the organization, preferring the org service (hybrid safe)."""
    getter = getattr(organization_service, "get_organization_owner_members", None)
    if getter is not None:
        return getter(organization_id=organization_id)
    # Older Sentry versions: fall back to a direct query (self-hosted only).
    from sentry.models.organizationmember import OrganizationMember

    return list(OrganizationMember.objects.filter(organization_id=organization_id, role="owner"))


def _save_team_assignments(member, teams):
    """Full-sync the member's team assignments (teams: [(Team, role)])."""
    try:
        from sentry.core.endpoints.organization_member_utils import save_team_assignments
    except ImportError:
        # The module moved from sentry.api.endpoints to sentry.core.endpoints
        # in newer Sentry versions.
        from sentry.api.endpoints.organization_member_utils import save_team_assignments

    if teams:
        return save_team_assignments(member, None, teams_with_roles=teams)
    return save_team_assignments(member, [])


def _change_org_role(member, role: str) -> None:
    """Set the member's organization role, dropping team roles that would be
    superseded by the new role's minimum team role (mirrors the organisation
    member edit endpoint)."""
    from django.db import router, transaction
    from sentry import roles
    from sentry.models.organizationmemberteam import OrganizationMemberTeam
    from sentry.roles import team_roles

    new_minimum_team_role = roles.get_minimum_team_role(role)
    lesser_team_roles = [
        team_role.id
        for team_role in team_roles.get_all()
        if team_role.priority <= new_minimum_team_role.priority
    ]

    with transaction.atomic(router.db_for_write(OrganizationMemberTeam)):
        redundant: list[OrganizationMemberTeam] = []
        for omt in OrganizationMemberTeam.objects.filter(
            organizationmember=member, role__in=lesser_team_roles
        ):
            omt.role = None
            redundant.append(omt)
        OrganizationMemberTeam.objects.bulk_update(redundant, fields=["role"])
        member.role = role
        member.save()
