"""DB-backed tests for the full-sync engine (`apply_group_sync`): team
membership add/remove, role escalation/downgrade, last-owner protection and
graceful handling of unknown team slugs."""

from __future__ import annotations

import json
import logging
import os
import tempfile

import pytest
from django.db import router
from sentry.models import OrganizationMember, OrganizationMemberTeam, Team
from sentry.silo.safety import unguarded_write
from sentry.testutils.cases import TestCase
from sentry.testutils.silo import no_silo_test
from sentry.users.models.user import User

from oidc.group_sync import (
    GroupSyncConfigurationError,
    GroupSyncError,
    apply_group_sync,
    load_group_mapping,
    parse_group_mapping,
)

_LOGGER = "sentry.auth.oidc"


class _RecordingHandler(logging.Handler):
    """Collects emitted messages from a logger (pytest's caplog is not
    available inside unittest-style test cases)."""

    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record.getMessage())

    def __contains__(self, needle):
        return any(needle in message for message in self.records)


def _mapping(**overrides):
    base = {
        "version": 1,
        "defaultOrgRole": "member",
        "orgRoles": [],
        "teams": [],
    }
    base.update(overrides)
    return base


@no_silo_test
class GroupSyncApplyTest(TestCase):
    def setUp(self):
        super().setUp()
        with unguarded_write(using=router.db_for_write(OrganizationMember)):
            self._set_up_members()

    def _set_up_members(self):
        # The bare Sentry TestCase provides a default User and Organization.
        # The environment keeps the default org between tests, pre-links its
        # users (the linked member being an owner), so the setup is idempotent
        # and establishes a controlled ownership situation:
        #   self.member  -> "member" (free to be promoted/demoted by tests)
        #   self.backstop -> "owner" (guarantees the "at least one owner"
        #                       save signal never trips)
        self.team_alpha, _ = Team.objects.update_or_create(
            organization=self.organization, slug="alpha", defaults={"name": "Alpha"}
        )
        self.team_beta, _ = Team.objects.update_or_create(
            organization=self.organization, slug="beta", defaults={"name": "Beta"}
        )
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

    def _apply(self, doc, groups):
        return apply_group_sync(
            organization_id=self.organization.id,
            user_id=self.user.id,
            mapping=parse_group_mapping(doc),
            groups=groups,
        )

    def test_replaces_team_memberships_and_records_changes(self):
        result = self._apply(
            _mapping(
                orgRoles=[{"group": "secops", "role": "admin"}],
                teams=[
                    {"team": "alpha", "group": "secops", "role": "admin"},
                    # Desired (the group matches) but not existing yet: must be
                    # skipped gracefully, not fatal.
                    {"team": "gamma", "group": "secops", "role": "contributor"},
                ],
            ),
            ["secops"],
        )

        slugs = sorted(team.slug for team in self.member.teams.all())
        assert slugs == ["alpha"]
        assert result.left_teams == ["beta"]
        assert result.skipped_missing_teams == ["gamma"]

    def test_last_owner_is_never_demoted(self):
        # Promote the member (safe: the backstop is already an owner), then
        # drop the backstop so the member is the *only* owner.
        with unguarded_write(using=router.db_for_write(OrganizationMember)):
            self.member.role = "owner"
            self.member.save()
            OrganizationMember.objects.filter(id=self.backstop.id).update(role="manager")
        logger = logging.getLogger(_LOGGER)
        old_level = logger.level
        logger.setLevel(logging.DEBUG)
        handler = _RecordingHandler()
        logger.addHandler(handler)
        try:
            result = self._apply(_mapping(), [])
        finally:
            logger.removeHandler(handler)
            logger.setLevel(old_level)
        self.member.refresh_from_db()
        assert self.member.role == "owner"
        assert result.owner_kept
        assert "last owner" in handler

    def test_owner_can_be_demoted_when_another_owner_exists(self):
        # The backstop member from setUp is already an owner, so demoting the
        # (promoted) test member to "member" is legitimate.
        with unguarded_write(using=router.db_for_write(OrganizationMember)):
            self.member.role = "owner"
            self.member.save()
        self._apply(_mapping(defaultOrgRole="member"), [])
        self.member.refresh_from_db()
        assert self.member.role == "member"

    def test_missing_team_slug_is_skipped_not_fatal(self):
        logger = logging.getLogger(_LOGGER)
        old_level = logger.level
        logger.setLevel(logging.DEBUG)
        handler = _RecordingHandler()
        logger.addHandler(handler)
        try:
            result = self._apply(
                _mapping(teams=[{"team": "ghost", "group": "g", "role": "admin"}]), ["g"]
            )
        finally:
            logger.removeHandler(handler)
            logger.setLevel(old_level)
        assert result.skipped_missing_teams == ["ghost"]
        assert "skipping team" in handler

    def test_highest_matching_role_wins_per_team(self):
        self._apply(
            _mapping(
                teams=[
                    {"team": "alpha", "group": "low", "role": "contributor"},
                    {"team": "alpha", "group": "high", "role": "admin"},
                ]
            ),
            ["low", "high"],
        )
        omt = OrganizationMemberTeam.objects.get(
            organizationmember=self.member, team=self.team_alpha
        )
        assert omt.role == "admin"

    def test_org_role_follows_highest_matching_group(self):
        self._apply(
            _mapping(orgRoles=[{"group": "a", "role": "admin"}, {"group": "b", "role": "manager"}]),
            ["a", "b", "a"],
        )
        self.member.refresh_from_db()
        assert self.member.role == "manager"

    def test_non_member_raises_group_sync_error(self):
        with unguarded_write(using=router.db_for_write(User)):
            stranger = User.objects.create(email="stranger@example.com")
        with pytest.raises(GroupSyncError):
            apply_group_sync(
                organization_id=self.organization.id,
                user_id=stranger.id,
                mapping=parse_group_mapping(_mapping()),
                groups=[],
            )

    def test_load_group_mapping_prefers_file_over_inline(self):
        fd, path = tempfile.mkstemp(prefix="oidc-map-", suffix=".json")
        with os.fdopen(fd, "w") as fh:
            json.dump(_mapping(defaultOrgRole="admin"), fh)
        self.addCleanup(os.unlink, path)
        parsed = load_group_mapping(
            mapping_file=path,
            inline_mapping=dict(_mapping(defaultOrgRole="owner")),
        )
        assert parsed.default_org_role == "admin"
        with pytest.raises(GroupSyncConfigurationError):
            load_group_mapping(mapping_file=None, inline_mapping=None)
