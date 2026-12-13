"""Explicit default-deny platform-role policy for registered API routes."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase

OWNER_ROLES = frozenset({"superuser"})
PARTNER_ROLES = frozenset({"superuser", "partner"})
USER_ROLES = frozenset({"superuser", "partner", "user"})


@dataclass(frozen=True)
class RoutePolicy:
    methods: frozenset[str]
    path_pattern: str
    classification: str
    allowed_roles: frozenset[str] | None


def _policy(
    methods: str, path_pattern: str, classification: str, allowed_roles: frozenset[str] | None
) -> RoutePolicy:
    return RoutePolicy(frozenset(methods.split()), path_pattern, classification, allowed_roles)


# More specific patterns override broader module families. `None` is public;
# an absent match is denied by middleware and caught by the route coverage test.
ROUTE_POLICY: tuple[RoutePolicy, ...] = (
    _policy("GET", "/api/health", "public", None),
    _policy("GET", "/api/modules", "user-allowed", USER_ROLES),
    _policy("POST", "/api/auth/login", "public", None),
    _policy("POST", "/api/auth/signup", "public", None),
    _policy("POST", "/api/auth/forgot-password", "public", None),
    _policy("POST", "/api/auth/reset-password", "public", None),
    _policy("POST", "/api/auth/first-superuser/setup", "public", None),
    _policy("GET", "/api/auth/first-superuser/setup", "user-allowed", USER_ROLES),
    _policy("POST", "/api/auth/invitations/accept", "public", None),
    # Session status is intentionally queryable without a session so the client
    # can render its signed-out state.
    _policy("GET POST", "/api/auth/session", "public", None),
    _policy("GET", "/api/auth/csrf", "user-allowed", USER_ROLES),
    _policy("GET", "/api/auth/me", "user-allowed", USER_ROLES),
    _policy("POST", "/api/auth/logout", "user-allowed", USER_ROLES),
    _policy("POST", "/api/auth/password/change", "user-allowed", USER_ROLES),
    _policy("GET POST", "/api/auth/totp*", "user-allowed", USER_ROLES),
    _policy("GET", "/api/ready", "owner-only", OWNER_ROLES),
    _policy("GET", "/api/diagnostics*", "owner-only", OWNER_ROLES),
    _policy("*", "/api/fs/*", "owner-only", OWNER_ROLES),
    _policy("*", "/api/auth/users/*", "owner-only", OWNER_ROLES),
    _policy("*", "/api/integrations/*", "owner-only", OWNER_ROLES),
    _policy("GET", "/api/github/status", "owner-only", OWNER_ROLES),
    _policy("GET", "/api/organization-migration-report", "owner-only", OWNER_ROLES),
    _policy("GET", "/api/organization-bootstrap-report", "owner-only", OWNER_ROLES),
    _policy("GET", "/api/auth/users", "owner-only", OWNER_ROLES),
    _policy("GET", "/api/auth/users/usage", "owner-only", OWNER_ROLES),
    _policy("POST", "/api/organizations", "owner-only", OWNER_ROLES),
    _policy("PATCH", "/api/organizations/*", "owner-only", OWNER_ROLES),
    _policy("*", "/api/organizations/*/members*", "owner-only", OWNER_ROLES),
    # The legacy invitations join the invitee to the inviter's workspace. Keep
    # them owner-only until platform invitations create a personal workspace.
    _policy("*", "/api/organizations/*/invitations*", "owner-only", OWNER_ROLES),
    _policy("*", "/api/organizations/*/engagements/*/assignments*", "owner-only", OWNER_ROLES),
    _policy("*", "/api/organizations/*/engagements/*/approvals*", "owner-only", OWNER_ROLES),
    _policy("*", "/api/organizations/*/engagements/*/authorizations*", "owner-only", OWNER_ROLES),
    _policy("*", "/api/organizations/*/engagements/*/scope*", "owner-only", OWNER_ROLES),
    _policy("*", "/api/organizations/*/phase6/*", "owner-only", OWNER_ROLES),
    _policy("POST", "/api/projects/approve-folder", "owner-only", OWNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/projects/*/log-locations*", "owner-only", OWNER_ROLES),
    _policy("GET", "/api/integrations/*", "owner-only", OWNER_ROLES),
    # Organization membership, engagement, and quota APIs remain platform
    # administration surfaces; platform work is isolated by owner_user_id.
    _policy("GET POST PATCH DELETE", "/api/organizations/*", "owner-only", OWNER_ROLES),
    _policy("GET", "/api/organizations", "owner-only", OWNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/organizations/*/*", "owner-only", OWNER_ROLES),
    _policy(
        "GET POST PATCH PUT DELETE",
        "/api/organizations/*/engagements/*/*",
        "owner-only",
        OWNER_ROLES,
    ),
    _policy("GET POST PATCH DELETE", "/api/nmap/*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/nuclei/*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/projects/*/log-*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/projects/*/malware-*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/website-auditor/*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/ssl-analyzer/*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/malware/*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/log/*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/chain/*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/github/*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/alerts/*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/dashboard/*", "partner-allowed", PARTNER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/overview", "user-allowed", USER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/scans*", "user-allowed", USER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/findings*", "user-allowed", USER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/cases*", "user-allowed", USER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/reports*", "user-allowed", USER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/code/*", "user-allowed", USER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/projects", "user-allowed", USER_ROLES),
    _policy("GET POST PATCH PUT DELETE", "/api/projects/*", "user-allowed", USER_ROLES),
    _policy("GET POST PATCH DELETE", "/api/alerts*", "user-allowed", USER_ROLES),
    _policy("GET", "/api/dashboard/scores", "user-allowed", USER_ROLES),
)


def route_policy(method: str, path: str) -> RoutePolicy | None:
    verb = method.upper()
    matches = [
        item
        for item in ROUTE_POLICY
        if (verb in item.methods or "*" in item.methods) and fnmatchcase(path, item.path_pattern)
    ]
    if not matches:
        return None
    return max(matches, key=lambda item: len(item.path_pattern.replace("*", "")))
