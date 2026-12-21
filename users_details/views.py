from rest_framework import generics, permissions, status, filters
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.exceptions import ValidationError as DRFValidationError
from vaptfix.mongo_client import MongoContext
from django.contrib.auth import get_user_model
from bson import ObjectId
from django.shortcuts import get_object_or_404
from .models import UserDetail, CustomTeam
from .serializers import UserDetailSerializer, UserDetailCreateSerializer,UserDetailUpdateSerializer,UserDetailRoleUpdateSerializer
from django.utils import timezone
from sendgrid import SendGridAPIClient
from sendgrid.helpers.mail import (
    Mail, Attachment, FileContent, FileName, FileType, Disposition, ContentId
)
from django.conf import settings
import logging
import base64
import os
import threading
import requests

# The 4 auto-classified teams every vulnerability gets assigned to at card-
# generation time (upload_report/mitigation_tool.py's _resolve_assigned_team)
# — kept here as the canonical "is this one of the fixed 4, or a custom
# team" check for ReportAssetsVulnsAPIView and the role validation views
# below. A CustomTeam's name is never in this set by construction (admin-
# typed, free text — see CustomTeam's own docstring).
_FIXED_TEAM_NAMES = {
    "Patch Management",
    "Configuration Management",
    "Network Security",
    "Architectural Flaws",
}


def _apply_role_assignments_to_cards(db, admin_id, admin_email, team_names, role_assignments):
    """
    Layers the given team name(s) onto whichever vulnerability_cards the
    admin specifically checkbox-selected while adding this user
    (role_assignments: {"assets": [...], "vulnerabilities": [...]}), via
    vulnerability_cards.additional_teams — purely ADDITIVE, never touches
    assigned_team (the AI's own original classification at card-generation
    time is left exactly as it was).

    Real feature request: a checkbox selection here used to be stored on
    the new UserDetail's own role_assignments field and never acted on
    anywhere — picking specific assets/vulnerabilities while adding
    someone to a (fixed or custom) team had no actual effect on which
    data that team owns. Now it does: a vulnerability already classified
    "Patch Management" that gets checkbox-assigned to a custom team here
    shows up under BOTH from then on (additional_teams is a list, never a
    replacement for assigned_team).

    "assets" entries are bare host_name values — every vulnerability on
    that host gets every team in team_names added. "vulnerabilities"
    entries are "{host_name}||{plugin_name}" composite ids (the exact
    shape _get_team_assets_vulns_combined / ReportAssetsVulnsAPIView
    build this picker's options from) — just that one (host, finding)
    pair gets it, independent of whether its host was also selected.

    Best-effort: never raises — a Mongo hiccup here must never fail the
    Add User flow that triggered it.
    """
    if not role_assignments or not team_names:
        return

    # Two different shapes reach here. Slack/Teams (team_tab.submit_add_user)
    # send the FLAT shape this function was originally written for:
    # {"assets": [...], "vulnerabilities": [...]} — one shared picker with
    # no concept of "which team" a selection belongs to, so (unchanged,
    # original behavior) every team in team_names gets the full flat list.
    # The website's own Add User picker sends a DIFFERENT, per-team-nested
    # shape instead: {team_name: {"assets": [...], "vulns": [...]}, ...} —
    # each team's own tab keeps its own separate selection.
    #
    # Real bug report: for the nested shape, this used to flatten every
    # team's selections into ONE combined list and then tag the resulting
    # (host, vuln) pairs with EVERY team in team_names — so granting a
    # member 4 roles at once (e.g. all 4 fixed teams), with DIFFERENT
    # vulnerabilities checkbox-selected under each role's own tab (6 under
    # Configuration Management, 1 under Architectural Flaws, 0 under the
    # other two), tagged ALL 7 vulnerabilities with ALL 4 teams — even the
    # two teams with zero selections of their own. Confirmed live: a
    # single host's vulnerabilities all showed every one of the member's
    # roles as "ASSIGNED TEAM" on the Fix page and in Team Performance.
    # Each team's selections now stay scoped to just that team.
    flat_assets = role_assignments.get("assets")
    flat_vulns = role_assignments.get("vulnerabilities")
    # True only for the specific ambiguous case the native-team guard below
    # exists for: ONE shared flat picker's selections applied to SEVERAL
    # fixed teams in the same submission, where there's no way to tell
    # which team a given pick was "for". A single team (flat, len==1) or
    # the website's own nested per-team shape already carries unambiguous,
    # explicit intent — an admin individually picking a specific
    # vulnerability under one team's own selection, even one that isn't
    # that team's native classification, is a deliberate cross-team
    # assignment and must still be honored, not silently dropped.
    _ambiguous_multi_team_flat = (flat_assets is not None or flat_vulns is not None) and len(team_names) > 1
    per_team_selection = {}
    if flat_assets is not None or flat_vulns is not None:
        for team in team_names:
            per_team_selection[team] = (flat_assets or [], flat_vulns or [])
    else:
        for team in team_names:
            entry = role_assignments.get(team)
            if isinstance(entry, dict):
                per_team_selection[team] = (
                    entry.get("assets") or [],
                    entry.get("vulnerabilities") or entry.get("vulns") or [],
                )

    if not any(a or v for a, v in per_team_selection.values()):
        return

    try:
        coll = db[NESSUS_COLLECTION]
        # Same "real, primary report" resolution as ReportAssetsVulnsAPIView
        # (the same endpoint this picker's own options came from) — total_
        # vulnerabilities first, not recency, so this never targets a
        # different report than the one the checkboxes were actually built
        # from.
        _latest_sort = [("total_vulnerabilities", -1), ("uploaded_at", -1)]
        doc = coll.find_one(
            {"admin_id": admin_id},
            {"report_id": 1, "vulnerabilities_by_host": 1},
            sort=_latest_sort,
        )
        if not doc and admin_email:
            doc = coll.find_one(
                {"admin_email": admin_email},
                {"report_id": 1, "vulnerabilities_by_host": 1},
                sort=_latest_sort,
            )
        if not doc:
            return
        report_id = str(doc.get("report_id") or doc.get("_id", ""))

        host_vulns_lookup = {}
        for host in doc.get("vulnerabilities_by_host") or []:
            host_name = host.get("host_name")
            if not host_name:
                continue
            host_vulns_lookup[host_name] = [
                v.get("plugin_name") for v in (host.get("vulnerabilities") or []) if v.get("plugin_name")
            ]

        cards_coll = db["vulnerability_cards"]

        # Real bug report: a host checkbox-selected (whole "assets" entry,
        # not an individual vuln) under one FIXED team's own tab used to
        # tag EVERY vulnerability on that host with that team — including
        # findings natively classified under a totally different fixed
        # team, which the admin never even saw while picking (the picker's
        # own role-filtered tab only shows that team's own vulns for a
        # host). Confirmed live: selecting a host under Patch Management
        # also tagged its Configuration-Management-owned SSL findings with
        # Patch Management, showing two fixed teams as "ASSIGNED TEAM" on
        # one vuln. A custom team has no native classification of its own,
        # so a whole-host selection there is left exactly as before
        # (every vuln on the host, by design — that's the point of a
        # custom team covering a client's host across categories).
        from upload_report.team_utils import infer_assigned_team

        plugin_team_lookup = {}
        for card in cards_coll.find(
            {"report_id": report_id},
            {"vulnerability_name": 1, "host_name": 1, "assigned_team": 1},
        ):
            pname = (card.get("vulnerability_name") or "").strip()
            host  = (card.get("host_name") or "").strip()
            team  = (card.get("assigned_team") or "").strip()
            if pname and team:
                plugin_team_lookup[(host, pname.lower())] = team

        all_pairs = set()
        total_updates = 0

        for team, (assets, vulns) in per_team_selection.items():
            if not assets and not vulns:
                continue
            pairs = set()
            for host_name in assets:
                for plugin_name in host_vulns_lookup.get(host_name, []):
                    if team in _FIXED_TEAM_NAMES:
                        native_team = plugin_team_lookup.get((host_name, plugin_name.lower()))
                        if not native_team:
                            native_team = infer_assigned_team(plugin_name)
                        if native_team.lower() != team.lower():
                            continue
                    pairs.add((host_name, plugin_name))
            for vid in vulns:
                if not isinstance(vid, str) or "||" not in vid:
                    continue
                host_name, plugin_name = vid.split("||", 1)
                if not host_name or not plugin_name:
                    continue
                # Same native-team guard as the "assets" loop above, but
                # ONLY for the ambiguous multi-team-flat case (see
                # _ambiguous_multi_team_flat above) — never for a single
                # team or the website's nested per-team picker, where an
                # individually-checked vulnerability is explicit, deliberate
                # admin intent and must still go through even cross-team.
                #
                # Real bug report: granting a member several FIXED teams
                # in one Add User submission (Slack/Teams only ever have
                # ONE shared assets/vulnerabilities picker, no per-team
                # tab — see the flat-shape comment above) with "Select All
                # Vulnerabilities" checked tagged EVERY vulnerability in
                # the combined picker with EVERY team being granted, since
                # this loop (unlike the "assets" one) had no native-team
                # check at all. Confirmed live: a member granted all 4
                # fixed teams at once ended up with every one of that
                # report's 65 cards' additional_teams holding all 4 team
                # names, so Patch Management/Configuration Management/
                # Network Security/Architectural Flaws all showed the
                # exact same 15 assets and 93 vulnerabilities instead of
                # each team's own subset.
                if _ambiguous_multi_team_flat and team in _FIXED_TEAM_NAMES:
                    native_team = plugin_team_lookup.get((host_name, plugin_name.lower()))
                    if not native_team:
                        native_team = infer_assigned_team(plugin_name)
                    if native_team.lower() != team.lower():
                        continue
                pairs.add((host_name, plugin_name))
            if not pairs:
                continue
            all_pairs |= pairs
            total_updates += len(pairs)

            for host_name, plugin_name in pairs:
                cards_coll.update_many(
                    {
                        "admin_id": admin_id,
                        "report_id": report_id,
                        "host_name": host_name,
                        "vulnerability_name": plugin_name,
                    },
                    {"$addToSet": {"additional_teams": team}},
                )

            # Real bug report: a support request raised for a vulnerability
            # that's ALSO (via additional_teams, from this exact picker)
            # genuinely assigned to a custom team only ever notified the
            # vulnerability's original 4-fixed-team channel — the custom
            # team's own channel never heard about it. Root cause: a support
            # request's team routing (userregister.views.
            # UserRaiseSupportRequestAPIView) reads additional_teams off the
            # fix_vulnerabilities(_closed) DOCUMENT itself, not off this
            # vulnerability_cards update above — and this function only ever
            # touched the card. adminregister.views.AssignTeamAPIView (the
            # manual "Assign Team" button) already mirrors onto that doc too;
            # doing the same here so a checkbox-driven assignment and a
            # manual one leave the fix_vuln doc in the same state.
            pair_conditions = [{"host_name": h, "plugin_name": p} for h, p in pairs]
            for coll_name in ("fix_vulnerabilities", "fix_vulnerabilities_closed"):
                db[coll_name].update_many(
                    {"report_id": report_id, "$or": pair_conditions},
                    {"$addToSet": {"additional_teams": team}},
                )

        if not all_pairs:
            return

        logger.info(
            f"[UserDetailCreateView] role_assignments applied: {total_updates} finding-team pairing(s) "
            f"across {len(per_team_selection)} team(s) for admin_id={admin_id}"
        )
    except Exception:
        logger.exception("[UserDetailCreateView] _apply_role_assignments_to_cards failed")

REQUEST_TIMEOUT_SECONDS = 15

def _http_get(url, **kwargs):
    timeout = kwargs.pop("timeout", REQUEST_TIMEOUT_SECONDS)
    return requests.get(url, timeout=timeout, **kwargs)

def _http_post(url, **kwargs):
    timeout = kwargs.pop("timeout", REQUEST_TIMEOUT_SECONDS)
    return requests.post(url, timeout=timeout, **kwargs)

def _http_put(url, **kwargs):
    timeout = kwargs.pop("timeout", REQUEST_TIMEOUT_SECONDS)
    return requests.put(url, timeout=timeout, **kwargs)

def _http_delete(url, **kwargs):
    timeout = kwargs.pop("timeout", REQUEST_TIMEOUT_SECONDS)
    return requests.delete(url, timeout=timeout, **kwargs)

def _http_patch(url, **kwargs):
    timeout = kwargs.pop("timeout", REQUEST_TIMEOUT_SECONDS)
    return requests.patch(url, timeout=timeout, **kwargs)

logger = logging.getLogger('users_details')


def _ud_set(user_detail, **fields):
    """
    Directly update UserDetail fields in MongoDB — bypasses djongo's broken update_fields.
    Also updates the in-memory instance so subsequent reads are consistent.
    """
    try:
        mongo_uri = settings.DATABASES['default']['CLIENT']['host']
        import pymongo as _pm
        with _pm.MongoClient(mongo_uri, serverSelectionTimeoutMS=5000) as _c:
            _db = _c[settings.DATABASES['default'].get('NAME', 'vaptfix')]
            _db['users_details_userdetail'].update_one(
                {'_id': ObjectId(str(user_detail._id))},
                {'$set': fields}
            )
        # Reflect on the in-memory instance
        for k, v in fields.items():
            setattr(user_detail, k, v)
    except Exception as _e:
        logger.error(f"[_ud_set] Failed for _id={user_detail._id}: {_e}", exc_info=True)


ROLE_TO_SLACK_CHANNEL = {
    "Patch Management":         "vaptfix-patch-management-team",
    "Configuration Management": "vaptfix-configuration-management-team",
    "Network Security":         "vaptfix-network-security-team",
    "Architectural Flaws":      "vaptfix-architectural-flaws-team",
}
ADMIN_SLACK_CHANNEL = "vaptfix-admin-dashboard"

TEAM_EMAIL_CONTENT = {
    "Configuration Management": {
        "subject": "Welcome to the Configuration Management Team",
        "heading": "Welcome to the Configuration Management Team",
        "body": (
            "<p>Welcome to the Configuration Management team under the Vulnerability Management Program. "
            "Your expertise will be key in maintaining secure system baselines and ensuring compliance "
            "with our configuration standards across all environments.</p>"
            "<p>In this team, you'll review configuration-related vulnerabilities, track deviations from "
            "security baselines, and coordinate remediation with system owners. You'll work closely with "
            "patching and network teams to reduce exposure through hardened configurations and best practices.</p>"
            "<p>Access to configuration baselines, compliance reports, and monitoring tools will be provided "
            "this week. Take a moment to explore the documentation and connect with your team lead for guidance "
            "on current priorities.</p>"
            "<p>Thank you for joining us in driving proactive configuration security and stability.</p>"
        ),
    },
    "Architectural Flaws": {
        "subject": "Welcome to the Architectural Flaws Team",
        "heading": "Welcome to the Architectural Flaws Team",
        "body": (
            "<p>We're pleased to welcome you to the Architectural Flaws team — a vital part of our "
            "Vulnerability Management Program focused on addressing systemic design issues and long-term risk reduction.</p>"
            "<p>Your work will involve analyzing application, system, and network architectures to identify "
            "weaknesses that cannot be mitigated by simple patches or configuration changes. You'll collaborate "
            "with development, infrastructure, and risk teams to propose design improvements, compensating "
            "controls, and roadmap updates.</p>"
            "<p>In the next few days, you'll receive access to architectural diagrams, threat models, and "
            "the vulnerability backlog for your review. Don't hesitate to engage with your peers as we "
            "tackle foundational security enhancements together.</p>"
            "<p>Welcome aboard — your insight will help shape a more resilient architecture for the entire organization.</p>"
        ),
    },
    "Network Security": {
        "subject": "Welcome to the Network Security Team",
        "heading": "Welcome to the Network Security Team",
        "body": (
            "<p>Welcome to the Network Security team of our Vulnerability Management Program! Your contribution "
            "will be central to identifying, prioritizing, and resolving vulnerabilities within our network "
            "infrastructure and perimeter defenses.</p>"
            "<p>You'll focus on reviewing scan results, verifying exposure points, and coordinating remediation "
            "efforts to harden our firewalls, routers, and network-access systems. Continuous coordination with "
            "the patch and configuration teams ensures that vulnerabilities are addressed holistically.</p>"
            "<p>You'll soon receive access to our network vulnerability dashboards, asset inventory, and ticket "
            "tracking platform. Please familiarize yourself with the network remediation process and escalation contacts.</p>"
            "<p>We're thrilled to have your skills onboard in securing our organization's connectivity and defense layers.</p>"
        ),
    },
    "Patch Management": {
        "subject": "Welcome to the Patch Management Team",
        "heading": "Welcome to the Patch Management Team",
        "body": (
            "<p>Welcome to the Patch Management team under the Vulnerability Management Program. Your role will "
            "be critical in ensuring timely remediation of vulnerabilities through effective patching and software "
            "updates across all systems.</p>"
            "<p>In this team, you will focus on identifying missing patches, managing outdated software versions, "
            "and addressing vulnerabilities associated with known CVEs that have vendor-provided fixes. You will "
            "work closely with configuration and network teams to ensure systems are consistently updated and "
            "protected against known threats.</p>"
            "<p>Thank you for contributing to strengthening our security posture through proactive patch management.</p>"
        ),
    },
}


def sync_member_to_slack_channels(bot_token, slack_user_id, member_roles):
    """
    Invite a Slack user to the channels matching their Member_roles.
    Returns (results list, added_channel_ids list).
    """
    if not bot_token or not slack_user_id:
        return [], []

    headers = {"Authorization": f"Bearer {bot_token}", "Content-Type": "application/json"}
    results = []
    added_channel_ids = []

    # Debug: trace Slack IDs and roles used for invites
    logger.info(
        f"[SlackSync] Start: slack_user_id={slack_user_id} roles={member_roles} bot_token_set={bool(bot_token)}"
    )

    # Fetch existing channel list — Slack stores names as lowercase
    resp = _http_get(
        "https://slack.com/api/conversations.list",
        headers=headers,
        # Slack channels can be private; include both types so role->channel mapping works.
        params={"types": "public_channel,private_channel", "limit": 1000}, timeout=15
    )
    payload = resp.json() if resp is not None else {}
    channel_map = {ch["name"].lower(): ch["id"] for ch in payload.get("channels", [])}
    logger.info(f"[SlackSync] conversations.list status={resp.status_code} channels_found={len(channel_map)}")

    for role in member_roles:
        slack_name = ROLE_TO_SLACK_CHANNEL.get(role)
        if not slack_name:
            continue
        channel_id = channel_map.get(slack_name)
        if not channel_id:
            # Channel does not exist — auto-create it as a public channel
            logger.info(f"[SlackSync] Channel '{slack_name}' not found, auto-creating...")
            create_resp = _http_post(
                "https://slack.com/api/conversations.create",
                headers=headers,
                json={"name": slack_name, "is_private": False}, timeout=15
            )
            create_data = create_resp.json()
            if create_data.get("ok"):
                channel_id = create_data["channel"]["id"]
                channel_map[slack_name] = channel_id
                logger.info(f"[SlackSync] Created channel '{slack_name}' id={channel_id}")
            else:
                err = create_data.get("error")
                logger.warning(f"[SlackSync] Could not create channel '{slack_name}': {err}")
                if err == "name_taken":
                    # Channel exists but bot is not in it (so conversations.list didn't return it).
                    # Retry with exclude_archived=false to find the existing channel ID.
                    retry_resp = _http_get(
                        "https://slack.com/api/conversations.list",
                        headers=headers,
                        params={"types": "public_channel,private_channel", "limit": 1000, "exclude_archived": False}, timeout=15
                    )
                    retry_map = {ch["name"].lower(): ch["id"] for ch in retry_resp.json().get("channels", [])}
                    channel_id = retry_map.get(slack_name)
                    if channel_id:
                        channel_map[slack_name] = channel_id
                        logger.info(f"[SlackSync] Resolved existing channel '{slack_name}' id={channel_id} after name_taken retry")
                    else:
                        results.append({"role": role, "status": "channel_not_found", "error": err})
                        continue
                else:
                    results.append({"role": role, "status": "channel_not_found", "error": err})
                    continue
        # Bot must be in the channel before it can invite others
        _http_post(
            "https://slack.com/api/conversations.join",
            headers=headers,
            json={"channel": channel_id}, timeout=15
        )
        logger.info(f"[SlackSync] Inviting slack_user_id={slack_user_id} to channel_id={channel_id} role={role}")
        invite_resp = _http_post(
            "https://slack.com/api/conversations.invite",
            headers=headers,
            json={"channel": channel_id, "users": slack_user_id}, timeout=15
        )
        invite_data = invite_resp.json()
        if invite_data.get("ok") or invite_data.get("error") == "already_in_channel":
            results.append({"role": role, "status": "invited", "channel_id": channel_id})
            added_channel_ids.append(channel_id)
        else:
            logger.warning(
                f"[SlackSync] Invite failed role={role} channel_id={channel_id} error={invite_data.get('error')} "
                f"full={invite_data}"
            )
            results.append({"role": role, "status": "failed", "error": invite_data.get("error")})

    logger.info(f"[SlackSync] Done: added_channel_ids={added_channel_ids} results={results}")
    return results, added_channel_ids


def lookup_slack_user_by_email(bot_token, email):
    """
    Look up a Slack user's ID by their email address.
    Returns slack_user_id string or None if not found.
    """
    if not bot_token or not email:
        return None
    headers = {"Authorization": f"Bearer {bot_token}", "Content-Type": "application/json"}
    logger.info(f"[SlackLookup] lookupByEmail email={email} bot_token_set={bool(bot_token)}")
    resp = _http_get(
        "https://slack.com/api/users.lookupByEmail",
        headers=headers,
        params={"email": email}, timeout=15
    )
    data = resp.json()
    if data.get("ok"):
        slack_user_id = data.get("user", {}).get("id")
        logger.info(f"[SlackLookup] Found slack_user_id={slack_user_id} for email={email}")
        return slack_user_id
    logger.warning(f"[SlackLookup] Not found email={email} slack_error={data.get('error')} full={data}")
    return None


def invite_user_to_slack_workspace(bot_token, email):
    """
    Invite user to Slack workspace by email.
    Returns a normalized result dict.
    """
    if not bot_token or not email:
        return {"status": "failed", "error": "missing_token_or_email", "invited": False}

    headers = {"Authorization": f"Bearer {bot_token}", "Content-Type": "application/json"}
    try:
        resp = _http_post(
            "https://slack.com/api/users.admin.invite",
            headers=headers,
            json={"email": email},
            timeout=10,
        )
        data = resp.json() if resp is not None else {}
        if data.get("ok"):
            return {"status": "invited", "error": None, "invited": True}
        err = data.get("error")
        if err in {"already_invited", "already_in_team"}:
            return {"status": "already_member", "error": err, "invited": False}
        return {"status": "failed", "error": err or "unknown_error", "invited": False}
    except Exception as exc:
        return {"status": "failed", "error": str(exc), "invited": False}


def sync_member_to_teams_channels(access_token, team_id, user_email, member_roles):
    """
    Add a user to the VAPTFIX team. Once added to the team, the user automatically
    gets access to all standard channels (Patch Management, Configuration Management,
    Network Security, Architectural Flaws).

    For private/shared channels, members are added individually.
    Returns: (results, ms_user_id) — ms_user_id is the Azure AD object ID or None
    (None whenever the app-only/RSC path below is used instead of the caller's
    delegated token — see the comment at this function's top for why).

    Real bug report, confirmed live against a real external customer tenant:
    this used to call GET /users/{email} first (to resolve the target
    member's Azure AD object id) using the CALLER's delegated access_token
    — the admin's own login token. That token only ever carries User.Read
    (read-your-own-profile) since the admin-consent-required scopes
    (User.Read.All, TeamMember.ReadWrite.All, etc.) were deliberately
    dropped from the login flow (see the Microsoft OAuth scope list in
    users/views.py — removed specifically because requesting them
    triggered a "Need admin approval" screen for every external-tenant
    admin). For our OWN tenant (vaptfix.ai) this worked anyway, because
    our tenant has broader Azure AD permissions pre-consented outside this
    app's own OAuth flow — but for any real customer tenant that never
    separately granted that, the lookup fails with a 403
    Authorization_RequestDenied, and the member is never actually added to
    their Teams team.

    Fixed by switching to the tenant-scoped RSC app-only token (same
    _get_graph_app_token_for_tenant mechanism users.views.
    ensure_custom_team_teams_channel already uses successfully for channel
    creation — no separate admin consent needed, since installing the
    bot into a team IS what grants it) and dropping the upfront user
    lookup entirely: Microsoft Graph's /teams/{id}/members endpoint
    accepts a user@odata.bind built directly from the UPN/email (users()
    accepts either the AAD object id or the UPN as its key), so there's
    nothing left here that needs directory-wide read access — only the
    team-scoped TeamMember.ReadWrite RSC grant, which (like
    Channel.Create.Group) applies automatically once the app is installed
    into that team, on any tenant.
    """
    if not access_token or not team_id:
        return [], None

    headers = {
        'Authorization': f'Bearer {access_token}',
        'Content-Type': 'application/json'
    }
    user_id = None

    try:
        from teams_bot.conversation_store import get_team_channel_reference
        ref = get_team_channel_reference(team_id)
        tenant_id = ref.get("tenant_id") if ref else None
        if tenant_id:
            from users.views import _get_graph_app_token_for_tenant
            app_token = _get_graph_app_token_for_tenant(tenant_id)
            if app_token:
                headers = {'Authorization': f'Bearer {app_token}', 'Content-Type': 'application/json'}
    except Exception:
        logger.exception("[TeamsSync] Could not resolve app-only RSC token — falling back to the caller's delegated token")

    results = []

    try:
        logger.info(
            f"[TeamsSync] Start: team_id={team_id} user_email={user_email} roles={member_roles} access_token_set={bool(access_token)}"
        )

        # Add user as team member (bound by UPN directly, no separate
        # directory lookup — see this function's own docstring) — this
        # gives access to ALL standard channels automatically.
        team_member_payload = {
            "@odata.type": "#microsoft.graph.aadUserConversationMember",
            "roles": [],
            "user@odata.bind": f"https://graph.microsoft.com/v1.0/users('{user_email}')"
        }
        team_member_resp = _http_post(
            f"https://graph.microsoft.com/v1.0/teams/{team_id}/members",
            headers=headers, json=team_member_payload, timeout=10
        )
        if team_member_resp.status_code in (200, 201):
            results.append({"action": "added_to_team", "status": "success"})
        elif team_member_resp.status_code == 409:
            results.append({"action": "added_to_team", "status": "already_member"})
        else:
            logger.warning(
                f"[TeamsSync] Add to team failed status={team_member_resp.status_code} body={team_member_resp.text}"
            )
            results.append({"action": "added_to_team", "status": "failed", "error": team_member_resp.text})

        # For standard channels, team membership = channel access (no individual add needed)
        # Only add to private/shared channels individually
        channels_resp = _http_get(
            f"https://graph.microsoft.com/v1.0/teams/{team_id}/channels",
            headers=headers, timeout=10
        )
        if channels_resp.status_code == 200:
            channels = channels_resp.json().get('value', [])
            logger.info(f"[TeamsSync] channels fetched count={len(channels)}")
            # Build O(1) lookup map instead of linear search per role
            channel_map_display = {ch['displayName']: ch for ch in channels}
            # Real bug: `role` here is the bare VaptFix team name ("Configuration
            # Management") but the actual Teams channel's displayName is
            # "vaptfix Configuration Management team" (see
            # users.views.TEAMS_CHANNEL_DISPLAY_NAMES) — a direct dict lookup by
            # `role` never matched anything, so every member add reported
            # "channel_not_found" even when the channel existed and the member
            # already had access to it via team membership (standard channels
            # don't need an individual add — see the comment below). Map through
            # the same display-name table the channels were created with before
            # looking up, falling back to the raw role for any custom/renamed
            # channel that table doesn't know about.
            from users.views import TEAMS_CHANNEL_DISPLAY_NAMES

            # Real bug report: a member added via the admin-dashboard bot's
            # own "Add User" button landed in their new channel correctly
            # (the welcome email's Teams deep link works) but saw Teams'
            # own generic empty-channel placeholder — no bot welcome/Home
            # card at all. That first card only ever got sent from the
            # admin's OWN OAuth login (_backfill_sub_channel_bot_presence),
            # never from this "add a member" flow, so a channel with no
            # admin login since it was created stayed empty indefinitely.
            # Resolve the service_url once (same team-wide reference
            # _backfill_sub_channel_bot_presence itself reads) so each
            # matched channel below can be welcomed/reset right now instead
            # of waiting on the admin's next login.
            sub_channel_service_url = None
            try:
                from teams_bot.conversation_store import get_team_channel_reference, save_sub_channel_team
                _ref = get_team_channel_reference(team_id)
                sub_channel_service_url = _ref.get("service_url") if _ref else None
            except Exception:
                logger.warning("[TeamsSync] Could not resolve service_url for sub-channel welcome", exc_info=True)

            for role in member_roles:
                display_name = TEAMS_CHANNEL_DISPLAY_NAMES.get(role, role)
                # Real bug found via live testing: a CustomTeam's actual Teams
                # channel display name is "vaptfix {name} team" (see
                # users.views.ensure_custom_team_teams_channel), the same
                # convention the 4 fixed teams use — but TEAMS_CHANNEL_
                # DISPLAY_NAMES only knows the fixed 4, so a custom team's bare
                # name never matched its real channel here. Confirmed live:
                # the member still landed in the TEAM (added_to_team: success)
                # since standard-channel access comes from team membership
                # regardless, but this lookup silently reported
                # channel_not_found and skipped the sub-channel welcome-card
                # backfill for every custom-team add.
                matching_channel = (
                    channel_map_display.get(display_name)
                    or channel_map_display.get(role)
                    or channel_map_display.get(f"vaptfix {role} team")
                )
                if not matching_channel:
                    results.append({"channel": role, "status": "channel_not_found"})
                    continue

                membership_type = matching_channel.get('membershipType', 'standard')
                logger.info(
                    f"[TeamsSync] role={role} channel_id={matching_channel.get('id')} membershipType={membership_type}"
                )

                if sub_channel_service_url:
                    try:
                        save_sub_channel_team(team_id, matching_channel['id'], role)
                        from users.views import _ensure_one_sub_channel_welcomed
                        _ensure_one_sub_channel_welcomed(team_id, matching_channel['id'], role, sub_channel_service_url)
                    except Exception:
                        logger.exception(f"[TeamsSync] _ensure_one_sub_channel_welcomed failed for role={role}")
                if membership_type == 'standard':
                    # Standard channels: user gets access via team membership
                    results.append({"channel": role, "status": "auto_access_via_team_membership"})
                else:
                    # Private/shared channels: add member individually
                    # (bound by UPN directly, same reasoning as the
                    # team-level add above)
                    add_payload = {
                        "@odata.type": "#microsoft.graph.aadUserConversationMember",
                        "roles": [],
                        "user@odata.bind": f"https://graph.microsoft.com/v1.0/users('{user_email}')"
                    }
                    add_resp = _http_post(
                        f"https://graph.microsoft.com/v1.0/teams/{team_id}/channels/{matching_channel['id']}/members",
                        headers=headers, json=add_payload, timeout=10
                    )
                    if add_resp.status_code in (200, 201):
                        results.append({"channel": role, "status": "added"})
                    elif add_resp.status_code == 409:
                        results.append({"channel": role, "status": "already_member"})
                    else:
                        logger.warning(
                            f"[TeamsSync] Add to channel failed role={role} status={add_resp.status_code} body={add_resp.text}"
                        )
                        results.append({"channel": role, "status": "failed", "error": add_resp.text})

    except Exception as e:
        logger.exception(f"[TeamsSync] Exception during sync: {str(e)}")
        results.append({"error": str(e)})

    return results, user_id
User = get_user_model()
class UserDetailCreateView(generics.CreateAPIView):
    serializer_class = UserDetailCreateSerializer
    permission_classes = [permissions.IsAuthenticated]

    def _load_logo_b64(self):
        """Load logo.png as base64 string for inline email attachment."""
        logo_path = os.path.join(str(settings.BASE_DIR), "users", "static", "users", "logo.png")
        if os.path.exists(logo_path):
            with open(logo_path, "rb") as f:
                return base64.b64encode(f.read()).decode("utf-8")
        return None

    def _logo_html(self, logo_b64):
        if logo_b64:
            return '<img src="cid:vaptfix_logo" alt="VaptFix Pro" style="height:48px;" />'
        return '<span style="color:#ffffff; font-size:20px; font-weight:bold; letter-spacing:1px;">VaptFix Pro</span>'

    def _attach_logo(self, message, logo_b64):
        if logo_b64:
            message.add_attachment(Attachment(
                FileContent(logo_b64),
                FileName("logo.png"),
                FileType("image/png"),
                Disposition("inline"),
                ContentId("vaptfix_logo"),
            ))

    def send_welcome_email(self, email, first_name, last_name, roles, set_password_url=None):
        """Send styled 'Set Your Password' email to newly added team member (screen.png style)."""

        if not email or not isinstance(email, str):
            return False, "Invalid email address"

        if not settings.SENDGRID_API_KEY:
            logger.error("SENDGRID_API_KEY is not configured")
            return False, "SendGrid API key not configured"

        full_name = f"{first_name} {last_name}".strip() or "User"
        roles_list = roles if isinstance(roles, list) else [str(roles)]

        roles_badges_html = "".join(
            f'<span style="display:inline-block; background-color:#e0f7fa; color:#006064;'
            f'border:1px solid #b2ebf2; border-radius:20px; padding:6px 16px;'
            f'font-size:13px; margin:4px 6px 4px 0; font-weight:500;">{r}</span>'
            for r in roles_list
        )

        logo_b64 = self._load_logo_b64()
        logo_html = self._logo_html(logo_b64)
        set_password_link = set_password_url or getattr(settings, "VAPTFIX_LOGIN_URL", "#")

        html_content = f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background-color:#f0f2f5;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background-color:#f0f2f5;padding:40px 0;">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0"
             style="background:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 4px 16px rgba(0,0,0,0.12);">
        <!-- Dark Header -->
        <tr>
          <td style="background-color:#1e1b4b;padding:32px 40px;text-align:center;">
            {logo_html}
          </td>
        </tr>
        <!-- Body -->
        <tr>
          <td style="padding:36px 40px 28px 40px;">
            <p style="color:#999;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin:0 0 4px 0;">SUBJECT</p>
            <h2 style="color:#1a1a2e;margin:0 0 14px 0;font-size:22px;">Welcome to VAPTFIX</h2>
            <hr style="border:none;border-top:1px solid #e8eaed;margin:0 0 22px 0;" />
            <p style="color:#333;font-size:15px;line-height:1.6;margin:0 0 14px 0;">
              Dear {full_name.upper()},
            </p>
            <p style="color:#555;font-size:14px;line-height:1.7;margin:0 0 18px 0;">
              We are pleased to inform you that your account has been successfully created in
              <strong>VAPTFIX</strong>. You have been granted access to the Intelligence portal
              as part of the Rational Curator framework.
            </p>
            <!-- Assigned Roles -->
            <div style="background:#f8fafc;border:1px solid #e8eaed;border-radius:8px;padding:18px 20px;margin:0 0 20px 0;">
              <p style="color:#999;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin:0 0 10px 0;">ASSIGNED ROLES</p>
              <div>{roles_badges_html}</div>
            </div>
            <p style="color:#555;font-size:14px;line-height:1.7;margin:0 0 22px 0;">
              Please set your password using the link below to activate your account and start securing your assets.
            </p>
            <!-- Set Password Button -->
            <div style="text-align:center;margin:0 0 22px 0;">
              <a href="{set_password_link}"
                 style="background-color:#1e1b4b;color:#ffffff;padding:14px 36px;
                        text-decoration:none;border-radius:30px;font-size:15px;
                        font-weight:bold;display:inline-block;letter-spacing:0.3px;">
                Set Your Password &rarr;
              </a>
            </div>
            <!-- Expiry Notice -->
            <div style="background:#eff6ff;border-left:4px solid #3b82f6;border-radius:6px;padding:12px 16px;margin:0 0 8px 0;">
              <p style="color:#1e40af;font-size:13px;margin:0;line-height:1.6;">
                &#8505;&nbsp; This link will expire in 24 hours.
                If you did not request this account, please contact our support team immediately.
              </p>
            </div>
          </td>
        </tr>
        <!-- Footer -->
        <tr>
          <td style="padding:18px 40px;text-align:center;border-top:1px solid #e8eaed;">
            <p style="color:#999;font-size:12px;margin:0 0 6px 0;">
              <a href="#" style="color:#666;text-decoration:none;margin:0 8px;">PRIVACY POLICY</a> |
              <a href="#" style="color:#666;text-decoration:none;margin:0 8px;">TERMS OF SERVICE</a> |
              <a href="#" style="color:#666;text-decoration:none;margin:0 8px;">HELP CENTER</a>
            </p>
            <p style="color:#bbb;font-size:11px;margin:0;">&copy; 2026 VAPTFIX. ALL RIGHTS RESERVED.</p>
            <p style="color:#ddd;font-size:18px;margin:6px 0 0 0;">&#x2022; &nbsp; &#x2022; &nbsp; &#x2022;</p>
          </td>
        </tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""

        try:
            message = Mail(
                from_email=settings.DEFAULT_FROM_EMAIL,
                to_emails=email,
                subject="Welcome to VAPTFIX – Set Your Password",
                html_content=html_content,
            )
            self._attach_logo(message, logo_b64)

            sg = SendGridAPIClient(settings.SENDGRID_API_KEY)
            response = sg.send(message)
            logger.info(f"Set-password email sent to {email}. Status: {response.status_code}")

            if response.status_code in [200, 201, 202]:
                return True, None
            return False, f"SendGrid status: {response.status_code}"

        except Exception as e:
            logger.error(f"Failed to send set-password email to {email}: {str(e)}", exc_info=True)
            return False, str(e)

    def send_team_welcome_emails(self, email, first_name, last_name, roles, admin_email=""):
        """Send team-specific welcome emails — one per assigned team role (mail.png style)."""
        import datetime

        if not email or not settings.SENDGRID_API_KEY:
            return

        # Always look up the actual user's name from DB to ensure correct name is used
        try:
            detail = UserDetail.objects.only('first_name', 'last_name').filter(email=email).first()
            if detail:
                first_name = detail.first_name or first_name
                last_name = detail.last_name or last_name
        except Exception as e:
            logger.warning("Could not load latest name from UserDetail for %s: %s", email, e)

        roles_list = roles if isinstance(roles, list) else [str(roles)]
        full_name = f"{first_name} {last_name}".strip() or "Team Member"
        admin_display = admin_email or "your administrator"
        today_str = datetime.date.today().strftime("%B %d, %Y")
        frontend_url = getattr(settings, 'FRONTEND_URL', 'https://vaptfix.ai')

        logo_b64 = self._load_logo_b64()
        logo_html = self._logo_html(logo_b64)

        from urllib.parse import quote

        # Real request: the email's own button should open the SPECIFIC
        # Microsoft Teams channel this role was added to — not the
        # website — so clicking it drops the member straight into (and
        # highlights, via Teams' own selected-channel state) that channel.
        # Same deep-link mechanism users.views._build_teams_tab_urls
        # already builds for admin login; resolved once per admin here
        # (not per role) since it only depends on the admin's own team.
        admin_ms_team_id = None
        admin_tenant_id = None
        if admin_email:
            try:
                admin_user = User.objects.filter(email=admin_email).first()
                if admin_user and getattr(admin_user, "ms_team_id", None):
                    admin_ms_team_id = admin_user.ms_team_id
                    if getattr(admin_user, "ms_access_token", None):
                        from users.views import _decode_jwt_tid
                        admin_tenant_id = _decode_jwt_tid(admin_user.ms_access_token)
            except Exception:
                logger.warning("[Email] Could not resolve admin's ms_team_id for Teams deep link", exc_info=True)

        for role in roles_list:
            # Real bug report: a role that isn't one of the 4 fixed team
            # names (i.e. an admin's own CustomTeam — "Enterprise
            # Architecture Team", "Help Desk Team", etc; see CustomTeam's
            # own docstring — these are exactly what Teams/Slack admins
            # create for themselves) had no entry in TEAM_EMAIL_CONTENT,
            # so this loop silently `continue`d past it — no email, no
            # log, no error. Every custom team member added from Teams
            # went permanently un-welcomed. A generic subject/heading/
            # body stands in whenever the role isn't one of the 4
            # pre-written ones, instead of skipping it.
            team_info = TEAM_EMAIL_CONTENT.get(role) or {
                "subject": f"Welcome to the {role} Team",
                "heading": f"Welcome to the {role} Team",
                "body": (
                    f"<p>Welcome to the {role} team under the Vulnerability Management Program. "
                    "You've been added as a member of this team and now have access to its "
                    "assets, vulnerabilities, and remediation workflow.</p>"
                    "<p>Access to your team's dashboard, reports, and tools will be available "
                    "shortly. Reach out to your team lead if you have any questions about "
                    "current priorities.</p>"
                ),
            }

            # Fall back to the plain website sign-in link (still carrying
            # &team= for whenever the frontend-side highlight lands too)
            # whenever the Teams channel itself can't be resolved yet —
            # e.g. the admin hasn't connected Teams, or this specific
            # sub-channel hasn't been welcomed/recorded yet.
            dashboard_link = f"{frontend_url.rstrip('/')}/home?signin=user&tab=signIn&team={quote(role)}"
            dashboard_link_label = "Go to Dashboard"
            if admin_ms_team_id:
                try:
                    from teams_bot.conversation_store import get_sub_channel_id
                    from users.views import _build_teams_tab_urls, TEAMS_CHANNEL_DISPLAY_NAMES
                    sub_channel_id = get_sub_channel_id(admin_ms_team_id, role)
                    channel_display_name = TEAMS_CHANNEL_DISPLAY_NAMES.get(role, role)
                    if not sub_channel_id and role not in _FIXED_TEAM_NAMES:
                        # Same gap as above, one level down: get_sub_channel_id
                        # only ever knows the 4 fixed teams' channels
                        # (teams_bot_sub_channels) — a CustomTeam's own
                        # Teams channel lives on the CustomTeam row itself
                        # (ms_teams_channel_id), so it needs its own lookup.
                        custom_team = CustomTeam.objects.filter(
                            admin=admin_user, name=role
                        ).first()
                        if custom_team and custom_team.ms_teams_channel_id:
                            sub_channel_id = custom_team.ms_teams_channel_id
                    if sub_channel_id:
                        urls = _build_teams_tab_urls(
                            admin_ms_team_id, tenant_id=admin_tenant_id,
                            channel_id=sub_channel_id,
                            channel_name=channel_display_name,
                        )
                        if urls.get("channel_web_url"):
                            dashboard_link = urls["channel_web_url"]
                            dashboard_link_label = "Open in Microsoft Teams"
                except Exception:
                    logger.warning(f"[Email] Could not build Teams channel deep link for role={role}", exc_info=True)

            html_content = f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background-color:#f0f2f5;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background-color:#f0f2f5;padding:40px 0;">
    <tr><td align="center">
      <table width="600" cellpadding="0" cellspacing="0"
             style="background:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 4px 16px rgba(0,0,0,0.12);">
        <!-- Header -->
        <tr>
          <td style="background-color:#1e1b4b;padding:28px 40px;text-align:center;">
            {logo_html}
          </td>
        </tr>
        <!-- Body -->
        <tr>
          <td style="padding:36px 40px 20px 40px;">
            <h2 style="color:#1a1a2e;margin:0 0 4px 0;font-size:21px;">{team_info["heading"]}</h2>
            <p style="color:#888;font-size:13px;margin:0 0 22px 0;">Vulnerability Management Program</p>
            <p style="color:#333;font-size:15px;margin:0 0 16px 0;">Hi {first_name.upper()},</p>
            <div style="color:#555;font-size:14px;line-height:1.8;margin:0 0 24px 0;">
              {team_info["body"]}
            </div>
            <!-- Added By -->
            <div style="background:#f8fafc;border:1px solid #e8eaed;border-radius:8px;padding:14px 18px;margin:0 0 24px 0;">
              <p style="color:#999;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin:0 0 4px 0;">ADDED BY</p>
              <p style="color:#333;font-size:14px;margin:0;font-weight:500;">{admin_display}</p>
            </div>
            <!-- Signature -->
            <table width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 20px 0;">
              <tr>
                <td style="vertical-align:middle;">
                  <div style="display:inline-block;width:44px;height:44px;border-radius:50%;
                              background-color:#312e81;text-align:center;line-height:44px;
                              color:#fff;font-size:15px;font-weight:bold;margin-right:12px;vertical-align:middle;">
                    VN
                  </div>
                  <div style="display:inline-block;vertical-align:middle;">
                    <p style="margin:0;font-size:14px;font-weight:bold;color:#1a1a2e;">Vulnerability Management Program Lead</p>
                    <p style="margin:0;font-size:12px;color:#888;">Vulnerability Management Program Lead</p>
                  </div>
                </td>
                <td style="text-align:right;vertical-align:middle;">
                  <p style="margin:0;font-size:12px;color:#999;">&#128197; Today, {today_str}</p>
                </td>
              </tr>
            </table>
            <!-- Buttons -->
            <div style="margin:0 0 28px 0;">
              <a href="{dashboard_link}"
                 style="background-color:#1e1b4b;color:#ffffff;padding:12px 24px;
                        text-decoration:none;border-radius:30px;font-size:14px;
                        font-weight:bold;display:inline-block;">
                {dashboard_link_label} &rarr;
              </a>
            </div>
          </td>
        </tr>
        <!-- Footer -->
        <tr>
          <td style="background:#f4f4f8;padding:16px 40px;text-align:center;border-top:1px solid #e8eaed;">
            <p style="color:#bbb;font-size:11px;margin:0;">&copy; 2026 VAPTFIX. ALL RIGHTS RESERVED.</p>
          </td>
        </tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""

            try:
                message = Mail(
                    from_email=settings.DEFAULT_FROM_EMAIL,
                    to_emails=email,
                    subject=team_info["subject"],
                    html_content=html_content,
                )
                self._attach_logo(message, logo_b64)

                sg = SendGridAPIClient(settings.SENDGRID_API_KEY)
                response = sg.send(message)
                logger.info(f"Team welcome email [{role}] sent to {email}. Status: {response.status_code}")
            except Exception as e:
                logger.error(f"Failed to send team email [{role}] to {email}: {str(e)}", exc_info=True)

    def send_post_password_welcome_email(self, email, first_name, last_name, roles):
        """Send general welcome email after user successfully sets their password."""

        if not email or not settings.SENDGRID_API_KEY:
            return False, "Missing email or SendGrid key"

        full_name = f"{first_name} {last_name}".strip() or "Team Member"
        roles_list = roles if isinstance(roles, list) else [str(roles)]

        if len(roles_list) == 1:
            team_label = roles_list[0]
        elif len(roles_list) == 2:
            team_label = " & ".join(roles_list)
        else:
            team_label = ", ".join(roles_list[:-1]) + ", & " + roles_list[-1]

        roles_badges_html = "".join(
            f'<span style="display:inline-block;background-color:#e0f7fa;color:#006064;'
            f'border:1px solid #b2ebf2;border-radius:20px;padding:5px 14px;'
            f'font-size:13px;margin:4px 6px 4px 0;font-weight:500;">{r}</span>'
            for r in roles_list
        )

        logo_b64 = self._load_logo_b64()
        logo_html = self._logo_html(logo_b64)
        frontend_url = getattr(settings, 'FRONTEND_URL', 'https://vaptfix.ai')

        html_content = f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background-color:#f0f2f5;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background-color:#f0f2f5;padding:40px 0;">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0"
             style="background:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 4px 16px rgba(0,0,0,0.12);">
        <!-- Dark Header -->
        <tr>
          <td style="background-color:#1e1b4b;padding:32px 40px;text-align:center;">
            {logo_html}
          </td>
        </tr>
        <!-- Body -->
        <tr>
          <td style="padding:36px 40px 28px 40px;">
            <h2 style="color:#1a1a2e;margin:0 0 14px 0;font-size:22px;">Welcome to the {team_label} Team</h2>
            <hr style="border:none;border-top:1px solid #e8eaed;margin:0 0 22px 0;" />
            <p style="color:#333;font-size:15px;line-height:1.6;margin:0 0 14px 0;">
              Hi {first_name.upper()},
            </p>
            <p style="color:#555;font-size:14px;line-height:1.7;margin:0 0 14px 0;">
              Welcome to the <strong>{team_label}</strong> team as part of our Vulnerability Management Program!
              We're glad to have you on board. Your role will be key in strengthening our organization's security
              posture by helping identify, assess, and remediate vulnerabilities within your area of focus.
            </p>
            <p style="color:#555;font-size:14px;line-height:1.7;margin:0 0 14px 0;">
              As part of this team, you'll collaborate closely with other domain groups — including Patch Management,
              Configuration Management, Architectural Flaws, and Network Security — to ensure a streamlined and
              coordinated approach to risk reduction.
            </p>
            <p style="color:#555;font-size:14px;line-height:1.7;margin:0 0 20px 0;">
              Over the next few days, you'll receive access to our tools, dashboards, and reporting channels.
              Please take a moment to review our internal procedures and reach out to your team lead if you have any questions.
            </p>
            <!-- Teams -->
            <div style="background:#f8fafc;border:1px solid #e8eaed;border-radius:8px;padding:16px 20px;margin:0 0 24px 0;">
              <p style="color:#999;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin:0 0 10px 0;">YOUR TEAMS</p>
              <div>{roles_badges_html}</div>
            </div>
            <!-- Go to Dashboard -->
            <div style="text-align:center;margin:0 0 8px 0;">
              <a href="{frontend_url.rstrip('/')}/home?signin=user&tab=signIn"
                 style="background-color:#1e1b4b;color:#ffffff;padding:13px 34px;
                        text-decoration:none;border-radius:30px;font-size:15px;
                        font-weight:bold;display:inline-block;">
                Go to Dashboard &rarr;
              </a>
            </div>
          </td>
        </tr>
        <!-- Footer -->
        <tr>
          <td style="padding:18px 40px;text-align:center;border-top:1px solid #e8eaed;">
            <p style="color:#999;font-size:12px;margin:0 0 6px 0;">
              <a href="#" style="color:#666;text-decoration:none;margin:0 8px;">PRIVACY POLICY</a> |
              <a href="#" style="color:#666;text-decoration:none;margin:0 8px;">TERMS OF SERVICE</a> |
              <a href="#" style="color:#666;text-decoration:none;margin:0 8px;">HELP CENTER</a>
            </p>
            <p style="color:#bbb;font-size:11px;margin:0;">&copy; 2026 VAPTFIX. ALL RIGHTS RESERVED.</p>
          </td>
        </tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""

        try:
            message = Mail(
                from_email=settings.DEFAULT_FROM_EMAIL,
                to_emails=email,
                subject=f"Welcome to the {team_label} Team – VAPTFIX",
                html_content=html_content,
            )
            self._attach_logo(message, logo_b64)

            sg = SendGridAPIClient(settings.SENDGRID_API_KEY)
            response = sg.send(message)
            logger.info(f"Post-password welcome email sent to {email}. Status: {response.status_code}")

            if response.status_code in [200, 201, 202]:
                return True, None
            return False, f"SendGrid status: {response.status_code}"

        except Exception as e:
            logger.error(f"Failed to send post-password welcome email to {email}: {str(e)}", exc_info=True)
            return False, str(e)

    def send_platform_access_email(self, email, first_name, last_name, platform_name="VAPTFIX Platform", channel_names=None):
        """Send platform access email for users added from UserDetails/Slack/Teams flows."""
        if not email or not settings.SENDGRID_API_KEY:
            return False, "Missing email or SendGrid key"

        try:
            detail = UserDetail.objects.only('first_name', 'last_name').filter(email=email).first()
            if detail:
                first_name = detail.first_name or first_name
                last_name = detail.last_name or last_name
        except Exception as e:
            logger.warning("Suppressed error: %s", e)

        channels_list = channel_names if isinstance(channel_names, list) else ([channel_names] if channel_names else [])
        channels_html = ""
        if channels_list:
            channels_html = "".join(
                f'<li style="padding:6px 0;color:#333;font-size:14px;">{ch}</li>'
                for ch in channels_list
            )

        logo_b64 = self._load_logo_b64()
        logo_html = self._logo_html(logo_b64)

        html_content = f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background-color:#f0f2f5;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background-color:#f0f2f5;padding:40px 0;">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0"
             style="background:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 4px 16px rgba(0,0,0,0.12);">
        <tr>
          <td style="background-color:#1e1b4b;padding:32px 40px;text-align:center;">
            {logo_html}
          </td>
        </tr>
        <tr>
          <td style="padding:36px 40px 28px 40px;">
            <p style="color:#333;font-size:15px;line-height:1.6;margin:0 0 14px 0;">
              Hi {(first_name or "User").upper()},
            </p>
            <p style="color:#555;font-size:14px;line-height:1.7;margin:0 0 18px 0;">
              You have been granted access to <strong>{platform_name}</strong> in VAPTFIX.
            </p>
            {f'<div style="background:#f8fafc;border:1px solid #e8eaed;border-radius:8px;padding:16px 20px;margin:0 0 24px 0;"><p style="color:#999;font-size:11px;text-transform:uppercase;letter-spacing:1px;margin:0 0 10px 0;">ASSIGNED CHANNELS / AREAS</p><ul style="margin:0;padding:0 0 0 16px;">{channels_html}</ul></div>' if channels_html else ''}
            <p style="color:#555;font-size:14px;line-height:1.7;margin:0;">
              You can now continue your onboarding in the VAPTFIX portal.
            </p>
          </td>
        </tr>
        <tr>
          <td style="padding:18px 40px;text-align:center;border-top:1px solid #e8eaed;">
            <p style="color:#bbb;font-size:11px;margin:0;">&copy; 2026 VAPTFIX. ALL RIGHTS RESERVED.</p>
          </td>
        </tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""

        try:
            message = Mail(
                from_email=settings.DEFAULT_FROM_EMAIL,
                to_emails=email,
                subject=f"Access Granted: {platform_name} – VAPTFIX",
                html_content=html_content,
            )
            self._attach_logo(message, logo_b64)
            sg = SendGridAPIClient(settings.SENDGRID_API_KEY)
            response = sg.send(message)
            logger.info(f"Platform access email sent to {email} for {platform_name}. Status: {response.status_code}")
            if response.status_code in [200, 201, 202]:
                return True, None
            return False, f"SendGrid status: {response.status_code}"
        except Exception as e:
            logger.error(f"Failed to send platform access email to {email}: {str(e)}", exc_info=True)
            return False, str(e)

    def send_slack_platform_email(self, email, first_name, last_name, channel_names):
        """Send email notifying user they've been added to Slack channels."""
        if not channel_names:
            return False, "No channel names provided"
        return self.send_platform_access_email(
            email=email,
            first_name=first_name,
            last_name=last_name,
            platform_name="Slack Workspace",
            channel_names=channel_names,
        )

    def create(self, request, *args, **kwargs):
        try:
            # Check for duplicate: same admin + same email
            admin_id = request.data.get("admin_id")
            email = (request.data.get("email") or "").strip().lower()
            if admin_id and email:
                if UserDetail.objects.filter(admin__id=admin_id, email=email).exists():
                    return Response(
                        {"error": "This email already exists for this admin."},
                        status=status.HTTP_409_CONFLICT
                    )

                # Real request: the same email also can't be added as a
                # team member under a DIFFERENT admin — only reached once
                # the same-admin check above has already ruled out "it's
                # this admin's own existing member", so any match here is
                # necessarily a different admin's.
                if UserDetail.objects.filter(email=email).exists():
                    return Response(
                        {"error": "This email is already registered as a team member under another admin and cannot be added again."},
                        status=status.HTTP_409_CONFLICT
                    )

            # Real request: an email that already belongs to a genuine
            # admin account (is_staff=True — not every User row is one,
            # see the member-login auto-provision at users/views.py's
            # SlackMemberLoginView etc., which creates a User row with
            # is_staff left False) must never also be addable as someone
            # else's team member — a person can't be both at once.
            if email:
                # djongo can't translate a BooleanField (is_staff) combined
                # into a WHERE clause (confirmed real — SQLDecodeError,
                # same djongo limitation billing.models.PromoCode's own
                # docstring already documents for is_active) — filter by
                # email only, check is_staff in Python after.
                _existing_admin = get_user_model().objects.filter(email=email).first()
                if _existing_admin and _existing_admin.is_staff:
                    return Response(
                        {"error": "This email is already registered as an admin account and cannot be added as a team user."},
                        status=status.HTTP_409_CONFLICT
                    )

            # Plan gate — Freemium allows up to max_team_members total.
            if admin_id:
                from billing.enforcement import assert_team_member_within_limit, PlanLimitExceeded
                try:
                    admin_user_for_gate = get_user_model().objects.filter(id=admin_id).first()
                    if admin_user_for_gate:
                        assert_team_member_within_limit(admin_user_for_gate)
                except PlanLimitExceeded as e:
                    return Response({"error": str(e)}, status=status.HTTP_403_FORBIDDEN)

            # Validate and create user detail
            serializer = self.get_serializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            user_detail = serializer.save()

            # IMPORTANT: The UserDetail is created for the admin_id coming from request body.
            # Platform sync tokens must be read from that same admin (user_detail.admin),
            # not from request.user (the authenticated user).
            admin_user = user_detail.admin

            # Auto-set platform from admin's login_provider if not already set
            admin_provider = getattr(admin_user, "login_provider", "") or ""
            if not user_detail.platform and admin_provider in ("slack", "microsoft_teams"):
                _ud_set(user_detail, platform=admin_provider)

            # Extract data to send email
            email = user_detail.email
            first_name = user_detail.first_name or ""
            last_name = user_detail.last_name or ""
            roles = user_detail.Member_role or []

            logger.info(f"Creating user detail for {email} with roles: {roles}")

            # Checkbox-selected assets/vulnerabilities (role_assignments,
            # from the Slack/Teams/website Add User picker — same field,
            # same shape, all 3 platforms) now actually do something: layer
            # `roles` onto those specific vulnerability_cards via
            # additional_teams. Best-effort — never blocks user creation.
            if user_detail.role_assignments:
                try:
                    with MongoContext() as _ra_db:
                        _apply_role_assignments_to_cards(
                            _ra_db, str(admin_user.id), getattr(admin_user, "email", None),
                            roles, user_detail.role_assignments,
                        )
                except Exception:
                    logger.exception("[UserDetailCreateView] role_assignments processing failed")

            # Create Django User for this member and generate set-password link
            from django.utils.http import urlsafe_base64_encode
            from django.utils.encoding import force_bytes
            from django.contrib.auth.tokens import PasswordResetTokenGenerator

            User = get_user_model()
            user, created = User.objects.get_or_create(
                email=email,
                defaults={"is_active": True}
            )
            if created:
                user.set_unusable_password()
                user.save()

            uid = urlsafe_base64_encode(force_bytes(user.pk))
            token = PasswordResetTokenGenerator().make_token(user)
            # Real bug report: hardcoded to vaptfix.ai — a member added
            # from test.vaptfix.ai still got a "Set Your Password" email
            # pointing at the live site. resolve_frontend_url reads the
            # real Origin header when this came from a genuine browser
            # request (the website's own Add User form); falls back to
            # settings.FRONTEND_URL (per-backend-deployment) for the
            # Slack/Teams bot's in-process calls, which have no Origin.
            from users.utils import resolve_frontend_url
            frontend_url = resolve_frontend_url(request)
            set_password_url = f"{frontend_url}/home?signin=user&tab=setPassword&uid={uid}&token={token}"

            # Send emails in background so the API response is not blocked
            admin_email = getattr(admin_user, "email", "")
            _view = self
            _email = email
            _first = first_name
            _last = last_name
            _roles = list(roles) if roles else []
            _set_password_url = set_password_url
            _admin_email = admin_email
            # Real request: a member added by a Teams admin shouldn't get a
            # "set your password" email — same reasoning already applied to
            # the ADMIN's own signup (see users/views.py's disabled
            # send_set_password_email call on the Teams OAuth callback):
            # a Teams-provisioned account signs in through Teams SSO, not a
            # website password, so this link/email is meaningless (and
            # confusing) for them. user_detail.platform was just auto-set
            # above from the admin's own login_provider — reused here
            # rather than plumbing a separate "source" flag through
            # team_tab.py's submit_add_user, since that's exactly what it
            # already answers ("is this admin's account a Teams one").
            _skip_set_password_email = (user_detail.platform == "microsoft_teams")

            def _send_emails():
                if _skip_set_password_email:
                    logger.info(f"[Email] Set-password email skipped for {_email} — added by a Teams admin")
                else:
                    try:
                        # Set-password email is most critical — send first
                        ok, err = _view.send_welcome_email(
                            email=_email,
                            first_name=_first,
                            last_name=_last,
                            roles=_roles,
                            set_password_url=_set_password_url,
                        )
                        if ok:
                            logger.info(f"[Email] Set-password email sent to {_email}")
                        else:
                            logger.error(f"[Email] Set-password email FAILED for {_email}: {err}")
                    except Exception:
                        logger.exception(f"[Email] Set-password email raised exception for {_email}")

                try:
                    _view.send_platform_access_email(
                        email=_email,
                        first_name=_first,
                        last_name=_last,
                        platform_name="VAPTFIX Platform",
                        channel_names=_roles,
                    )
                except Exception:
                    logger.exception(f"[Email] Platform access email raised exception for {_email}")

                try:
                    _view.send_team_welcome_emails(
                        email=_email,
                        first_name=_first,
                        last_name=_last,
                        roles=_roles,
                        admin_email=_admin_email,
                    )
                except Exception:
                    logger.exception(f"[Email] Team welcome emails raised exception for {_email}")

            threading.Thread(target=_send_emails, daemon=True).start()
            email_sent, error = True, None  # optimistic — logged inside send methods

            # Sync to MS Teams / Slack — real Graph/Slack API calls (per-
            # channel member add, workspace lookups, etc. — several round
            # trips) that used to run SYNCHRONOUSLY here, blocking this
            # view's response.
            #
            # Real bug report: MS Teams' Action.Execute invoke blocks the
            # CLIENT waiting on this exact HTTP response within a tight
            # timeout (~5s). When this sync work took longer than that
            # (easily, with 2+ Graph API round trips for multi-team adds),
            # Teams' own client showed "Something went wrong. Please try
            # again." to the admin — even though the user WAS actually
            # created and the sync finished moments later. Same "don't
            # block the response" fix already applied to the welcome
            # emails above (see the _send_emails() comment) — now applied
            # here too. teams_sync/slack_sync in the response are
            # therefore only ever "queued" now, not a live per-channel
            # result — same optimistic convention email_sent already uses.
            ms_access_token = request.data.get("access_token") or getattr(admin_user, "ms_access_token", None)
            team_id = request.data.get("team_id") or getattr(admin_user, "ms_team_id", None)
            slack_bot_token = request.data.get("slack_bot_token") or getattr(admin_user, "slack_bot_token", None)
            teams_sync_queued = bool(ms_access_token and team_id)
            slack_sync_queued = bool(slack_bot_token)

            logger.info(
                f"[UserDetailCreate] Teams sync check: admin_id={getattr(admin_user, 'id', None)} "
                f"ms_access_token_set={bool(ms_access_token)} ms_team_id={getattr(admin_user, 'ms_team_id', None)} "
                f"team_id_used={team_id} roles={roles}"
            )
            logger.info(
                f"[UserDetailCreate] Slack sync check: admin_id={getattr(admin_user, 'id', None)} "
                f"slack_bot_token_set={bool(slack_bot_token)} roles={roles} target_email={email}"
            )

            def _sync_teams_and_slack():
                # Teams sync — runs even with empty roles (still adds user to team + saves ms_teams_member_id)
                if ms_access_token and team_id:
                    try:
                        teams_sync_result, ms_user_id = sync_member_to_teams_channels(
                            access_token=ms_access_token,
                            team_id=team_id,
                            user_email=email,
                            member_roles=roles or [],
                        )
                        # Save team_id, ms_teams_member_id, and platform via direct pymongo
                        teams_fields = {"team_id": team_id}
                        if ms_user_id and not user_detail.ms_teams_member_id:
                            teams_fields["ms_teams_member_id"] = ms_user_id
                        if not user_detail.platform:
                            teams_fields["platform"] = "microsoft_teams"
                        _ud_set(user_detail, **teams_fields)
                        logger.info(f"[UserDetailCreate] MS Teams sync done for {email}: ms_user_id={ms_user_id} result={teams_sync_result}")
                    except Exception:
                        logger.exception(f"[UserDetailCreate] MS Teams sync failed for {email}")
                else:
                    if not ms_access_token:
                        logger.warning(f"[UserDetailCreate] Teams sync skipped: missing ms_access_token for admin_id={admin_user.id}")
                    elif not team_id:
                        logger.warning(f"[UserDetailCreate] Teams sync skipped: missing team_id/ms_team_id for admin_id={admin_user.id}")

                # Real bug report: an RSC-only admin (no delegated
                # ms_access_token on file at all — e.g. installed Teams
                # directly, never did the website/OAuth login) never reaches
                # the Graph-based sync above, so a member added via the
                # Teams bot's own "Add User" command landed in their
                # channel (added to the Teams TEAM separately, by hand)
                # but saw Teams' own empty-channel placeholder forever — no
                # VaptFix welcome/Home card. Posting that card only needs
                # our own Bot Framework credentials (see
                # _ensure_one_sub_channel_welcomed), not Graph/access_token
                # at all, so it can run unconditionally here, independent
                # of whether the team-membership sync above succeeded.
                if team_id and roles:
                    try:
                        from teams_bot.conversation_store import get_team_channel_reference, get_sub_channel_id
                        from users.views import _ensure_one_sub_channel_welcomed
                        ref = get_team_channel_reference(team_id)
                        service_url = ref.get("service_url") if ref else None
                        if service_url:
                            for role in roles:
                                channel_id = get_sub_channel_id(team_id, role)
                                if channel_id:
                                    _ensure_one_sub_channel_welcomed(team_id, channel_id, role, service_url)
                        else:
                            logger.info(f"[UserDetailCreate] sub-channel welcome-ensure skipped: no service_url on file for team_id={team_id}")
                    except Exception:
                        logger.exception(f"[UserDetailCreate] sub-channel welcome-ensure failed for {email}")

                # Slack sync — runs even with empty roles (still saves slack_member_id)
                if not slack_bot_token:
                    # Not applicable, not a failure — this admin has no Slack
                    # connected at all (e.g. Email/Teams-only admin), so
                    # attempting Slack sync was never on the table to begin with.
                    logger.info(f"[UserDetailCreate] Slack sync not applicable (no slack_bot_token) for admin_id={admin_user.id}")
                    return

                try:
                    sync_email = email
                    # Try to get slack_user_id from member's Django User record first, else lookup by email
                    member_user = User.objects.filter(email=sync_email).first()
                    slack_user_id = getattr(member_user, "slack_user_id", None) or lookup_slack_user_by_email(slack_bot_token, sync_email)
                    if not slack_user_id:
                        # User not found in Slack workspace — try to invite them
                        invite_result = invite_user_to_slack_workspace(slack_bot_token, sync_email)
                        logger.warning(f"[UserDetailCreate] Slack lookup failed for {sync_email}, invite_result={invite_result}")
                        return

                    # Always save slack_member_id and platform via direct pymongo
                    slack_fields = {}
                    if not user_detail.slack_member_id:
                        slack_fields["slack_member_id"] = slack_user_id
                    if not user_detail.platform:
                        slack_fields["platform"] = "slack"

                    # If frontend accidentally sent admin email, prefer actual Slack profile email.
                    try:
                        if sync_email.strip().lower() == (getattr(admin_user, "email", "") or "").strip().lower():
                            profile_resp = _http_get(
                                "https://slack.com/api/users.info",
                                params={"user": slack_user_id},
                                headers={"Authorization": f"Bearer {slack_bot_token}"},
                                timeout=10,
                            )
                            profile_data = profile_resp.json() if profile_resp is not None else {}
                            profile_email = (
                                profile_data.get("user", {})
                                .get("profile", {})
                                .get("email")
                            )
                            if profile_email and profile_email.strip().lower() != sync_email.strip().lower():
                                if not UserDetail.objects.filter(admin=admin_user, email=profile_email).exists():
                                    slack_fields["email"] = profile_email.strip().lower()
                                    sync_email = profile_email.strip().lower()
                                    logger.info(f"[UserDetailCreate] Corrected UserDetail email from admin email to member email: {sync_email}")
                    except Exception:
                        logger.warning("[UserDetailCreate] Slack profile email correction failed", exc_info=True)

                    # Save current workspace channel memberships for this Slack member.
                    try:
                        conv_resp = _http_get(
                            "https://slack.com/api/users.conversations",
                            params={"user": slack_user_id, "types": "public_channel,private_channel", "limit": 1000},
                            headers={"Authorization": f"Bearer {slack_bot_token}"},
                            timeout=15,
                        )
                        conv_data = conv_resp.json() if conv_resp is not None else {}
                        if conv_data.get("ok"):
                            existing_channel_ids = list(user_detail.slack_channel_ids or [])
                            discovered_ids = [c.get("id") for c in conv_data.get("channels", []) if c.get("id")]
                            merged_channel_ids = list(set(existing_channel_ids + discovered_ids))
                            if merged_channel_ids:
                                slack_fields["slack_channel_ids"] = merged_channel_ids
                        else:
                            logger.warning(f"[UserDetailCreate] users.conversations failed: {conv_data.get('error')}")
                    except Exception:
                        logger.warning("[UserDetailCreate] Could not fetch Slack channel memberships", exc_info=True)

                    slack_results = []
                    channel_ids = []
                    if roles:
                        # Sync to channels only if roles exist
                        slack_results, channel_ids = sync_member_to_slack_channels(
                            bot_token=slack_bot_token,
                            slack_user_id=slack_user_id,
                            member_roles=roles,
                        )
                        if channel_ids:
                            existing_channel_ids = list(slack_fields.get("slack_channel_ids", user_detail.slack_channel_ids or []))
                            slack_fields["slack_channel_ids"] = list(set(existing_channel_ids + channel_ids))

                    if slack_fields:
                        _ud_set(user_detail, **slack_fields)

                    logger.info(f"[UserDetailCreate] Slack sync done for {sync_email}: slack_user_id={slack_user_id} channels={channel_ids}")

                    # Send Slack platform email for channels user was successfully added to
                    synced_channels = [
                        ROLE_TO_SLACK_CHANNEL.get(r["role"], r["role"])
                        for r in slack_results
                        if r.get("status") == "invited"
                    ]
                    if synced_channels:
                        try:
                            self.send_slack_platform_email(
                                email=sync_email,
                                first_name=first_name,
                                last_name=last_name,
                                channel_names=synced_channels,
                            )
                        except Exception:
                            logger.exception(f"[UserDetailCreate] Slack platform email failed for {sync_email}")
                except Exception:
                    logger.exception(f"[UserDetailCreate] Slack sync failed for {email}")

            threading.Thread(target=_sync_teams_and_slack, daemon=True).start()

            response_data = {
                "message": "User detail created successfully",
                "email_sent": email_sent,
                "data": UserDetailSerializer(user_detail).data
            }

            if not email_sent:
                response_data["email_error"] = error
                logger.warning(f"User created but email failed for {email}: {error}")
            else:
                logger.info(f"User created and email sent successfully for {email}")

            if teams_sync_queued:
                response_data["teams_sync"] = {"status": "queued"}
            if slack_sync_queued:
                response_data["slack_sync"] = {"status": "queued"}

            return Response(response_data, status=status.HTTP_201_CREATED)

        except DRFValidationError as e:
            # Field-validation failures (e.g. numbers in first_name/last_name,
            # domain-mismatch checks) belong in a normal 400 response — the
            # broad `except Exception` below would otherwise turn them into
            # a confusing 500 "Failed to create user detail".
            return Response({"error": "Validation failed", "detail": e.detail}, status=status.HTTP_400_BAD_REQUEST)

        except Exception as e:
            logger.error(f"Error creating user detail: {str(e)}", exc_info=True)
            return Response(
                {"error": "Failed to create user detail", "detail": str(e)},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )
            
            


class UserDetailListView(generics.ListAPIView):
    serializer_class = UserDetailSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        # Restrict to only the logged-in admin's own team members
        qs = UserDetail.objects.filter(admin=self.request.user).select_related("admin").order_by("-created_at")
        # Optional ?user_type=internal|external filter — e.g. the Slack bot's
        # /externalusers command needs only external users, but this endpoint
        # used to ignore the param entirely and return everyone regardless.
        # Case-insensitive since stored values aren't guaranteed consistent case.
        user_type = (self.request.query_params.get("user_type") or "").strip()
        if user_type:
            qs = qs.filter(user_type__iexact=user_type)
        return qs


class UserDetailView(generics.RetrieveAPIView):
    serializer_class = UserDetailSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        detail_id = self.kwargs.get("detail_id")
        obj_id = ObjectId(detail_id)
        return get_object_or_404(UserDetail, _id=obj_id)

class UserDetailUpdateView(generics.UpdateAPIView):
    """
    Update a UserDetail. Uses UserDetailUpdateSerializer for input/validation
    and returns the full serialized UserDetail (UserDetailSerializer) on success.
    Supports PUT (full update) and PATCH (partial update).
    """
    serializer_class = UserDetailUpdateSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        detail_id = self.kwargs.get("detail_id")
        obj_id = ObjectId(detail_id)
        return get_object_or_404(UserDetail, _id=obj_id)

    # override update to return consistent response format
    def update(self, request, *args, **kwargs):
        partial = kwargs.pop("partial", False)  # supports partial updates
        instance = self.get_object()

        # permission: only owner admin or staff can update (adjust if needed)
        if not (request.user == instance.admin or request.user.is_staff):
            return Response(
                {"detail": "You do not have permission to update this member."},
                status=status.HTTP_403_FORBIDDEN
            )

        serializer = self.get_serializer(instance, data=request.data, partial=partial)
        serializer.is_valid(raise_exception=True)
        self.perform_update(serializer)  # calls serializer.update

        # Refresh instance from DB to get latest values
        instance.refresh_from_db()

        return Response({
            "message": "User detail updated successfully",
            "data": UserDetailSerializer(instance).data
        }, status=status.HTTP_200_OK)

    # allow PATCH requests too
    def partial_update(self, request, *args, **kwargs):
        kwargs['partial'] = True
        return self.update(request, *args, **kwargs)





class UserDetailRoleDeleteView(generics.DestroyAPIView):
    """
    Delete a specific role from UserDetail.Member_role list.
    If Member_role becomes empty after deletion, delete the entire UserDetail record.
    """
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        detail_id = self.kwargs.get("detail_id")
        try:
            obj_id = ObjectId(detail_id)
        except Exception:
            return None
        return get_object_or_404(UserDetail, _id=obj_id)

    def destroy(self, request, *args, **kwargs):
        instance = self.get_object()
        if not instance:
            return Response({"detail": "Invalid detail_id"}, status=status.HTTP_400_BAD_REQUEST)

        # Permission check: Only the admin who owns this record or staff can delete
        try:
            is_owner = (request.user.id == instance.admin.id)
        except Exception:
            is_owner = False

        if not (is_owner or request.user.is_staff):
            return Response(
                {"detail": "You do not have permission to delete this member's role."},
                status=status.HTTP_403_FORBIDDEN
            )

        # Read confirmation and role from request body
        confirm = request.data.get("confirm", False)
        provided_role = request.data.get("member_role")

        # Handle both boolean and string "true"/"false"
        if isinstance(confirm, str):
            confirm = confirm.lower() == "true"

        if not confirm:
            return Response(
                {"detail": "Deletion not confirmed. Please set confirm to true."},
                status=status.HTTP_400_BAD_REQUEST
            )

        if not provided_role:
            return Response(
                {"detail": "member_role is required in request body."},
                status=status.HTTP_400_BAD_REQUEST
            )

        # Allowed roles — the 4 fixed teams plus this admin's own custom
        # team(s) (see CustomTeam/_FIXED_TEAM_NAMES docstrings).
        allowed_roles = set(_FIXED_TEAM_NAMES) | set(
            CustomTeam.objects.filter(admin=instance.admin).values_list("name", flat=True)
        )
        if provided_role not in allowed_roles:
            return Response(
                {"detail": f"Invalid member_role. Must be one of: {', '.join(sorted(allowed_roles))}"},
                status=status.HTTP_400_BAD_REQUEST
            )

        # Get current Member_role (ensure list)
        member_roles = instance.Member_role or []
        if not isinstance(member_roles, list):
            member_roles = [member_roles] if member_roles else []

        # Check if role exists
        if provided_role not in member_roles:
            return Response(
                {"detail": f"Role '{provided_role}' not found in member's roles. Current roles: {member_roles}"},
                status=status.HTTP_400_BAD_REQUEST
            )

        # Remove role
        member_roles.remove(provided_role)

        # Build member full name
        member_name = f"{instance.first_name} {instance.last_name}"

        # If no roles left, delete the user detail record
        if len(member_roles) == 0:
            instance.delete()
            return Response(
                {
                    "message": f"Role '{provided_role}' removed successfully from {member_name}. No roles remaining; the member record was deleted.",
                    "action": "record_deleted",
                    "deleted_role": provided_role
                },
                status=status.HTTP_200_OK
            )

        # Otherwise update and return remaining roles
        instance.Member_role = member_roles
        instance.save()
        return Response(
            {
                "message": f"Role '{provided_role}' removed successfully from {member_name}.",
                "action": "role_removed",
                "deleted_role": provided_role,
                "remaining_roles": member_roles
            },
            status=status.HTTP_200_OK
        )
      
class UserDetailCompleteDeleteView(generics.DestroyAPIView):
    """
    Delete the entire UserDetail record (not just a single role).
    
    Requirements:
      - request.user is the admin for that UserDetail (or is_staff)
      - frontend sends {"confirm": true} in the request body
    """
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        detail_id = self.kwargs.get("detail_id")
        try:
            obj_id = ObjectId(detail_id)
        except Exception:
            return None
        return get_object_or_404(UserDetail, _id=obj_id)

    def destroy(self, request, *args, **kwargs):
        instance = self.get_object()

        # Permission check
        if not (request.user.id == instance.admin.id or request.user.is_staff):
            return Response(
                {"detail": "You do not have permission to delete this member."},
                status=status.HTTP_403_FORBIDDEN
            )

        # Read confirmation from request body
        confirm = request.data.get("confirm", False)

        # Handle both boolean and string "true"/"false"
        if isinstance(confirm, str):
            confirm = confirm.lower() == "true"

        if not confirm:
            return Response(
                {"detail": "Deletion not confirmed. Please set confirm to true."},
                status=status.HTTP_400_BAD_REQUEST
            )

        # Delete the entire record
        member_name = f"{instance.first_name} {instance.last_name}"
        member_roles = instance.Member_role
        instance.delete()
        
        return Response(
            {
                "message": f"Member {member_name} deleted successfully.",
                "action": "Record Deleted",
                "deleted_roles": member_roles
            },
            status=status.HTTP_200_OK
        )
       
class UserDetailSearchView(generics.ListAPIView):
    serializer_class = UserDetailSerializer
    permission_classes = [permissions.IsAuthenticated]
    queryset = UserDetail.objects.all().order_by("-created_at")
    filter_backends = [filters.SearchFilter]
    search_fields = ["first_name", "last_name", "email", "Member_role", "user_type"]

    def get_queryset(self):
        # Restrict to only the logged-in admin's own team members
        return UserDetail.objects.filter(admin=self.request.user).select_related("admin").order_by("-created_at")


class UserDetailRoleUpdateView(generics.GenericAPIView):
    """
    PATCH endpoint to add or replace roles.

    - Add (default): {"new_roles": ["Configuration Management", "Patch Management"] }
    - Replace first occurrence: {"operation":"replace","old_role":"Network Security","new_roles":["Patch Management"]}

    If "confirm" explicitly provided and False -> rejected. If omitted or True -> proceeds.
    """
    permission_classes = [permissions.IsAuthenticated]
    serializer_class = UserDetailRoleUpdateSerializer

    # canonical allowed roles (Title Case stored)
    allowed_roles = [
        "Patch Management",
        "Configuration Management",
        "Network Security",
        "Architectural Flaws",
    ]
    _allowed_map = {r.lower(): r for r in allowed_roles}

    def get_object(self):
        detail_id = self.kwargs.get("detail_id")
        try:
            obj_id = ObjectId(detail_id)
        except Exception:
            return None
        return get_object_or_404(UserDetail, _id=obj_id)

    def patch(self, request, *args, **kwargs):
        instance = self.get_object()
        if not instance:
            return Response({"detail": "Invalid detail_id"}, status=status.HTTP_400_BAD_REQUEST)

        # Permission check: Only owner admin or staff
        try:
            is_owner = (request.user.id == instance.admin.id)
        except Exception:
            is_owner = False

        if not (is_owner or request.user.is_staff):
            return Response(
                {"detail": "You do not have permission to update this member's role."},
                status=status.HTTP_403_FORBIDDEN
            )

        # Per-request allowed set: the 4 fixed teams plus THIS member's
        # admin's own custom team(s) — class-level self.allowed_roles/
        # _allowed_map stay as the fixed-4 fallback (still referenced by
        # name in a couple of error messages below), but every actual
        # validation in this method uses these local, admin-aware versions
        # instead (see CustomTeam/_FIXED_TEAM_NAMES docstrings).
        allowed_roles = list(_FIXED_TEAM_NAMES) + list(
            CustomTeam.objects.filter(admin=instance.admin).values_list("name", flat=True)
        )
        allowed_map = {r.lower(): r for r in allowed_roles}

        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        old_role_raw = serializer.validated_data.get("old_role", None)
        new_roles_raw = serializer.validated_data["new_roles"]
        operation = serializer.validated_data.get("operation", "add")
        confirm = serializer.validated_data.get("confirm", None)

        # handle confirm: if explicitly False -> reject
        if confirm is False:
            return Response(
                {"detail": "Update not confirmed. Please set confirm=true or omit confirm."},
                status=status.HTTP_400_BAD_REQUEST
            )

        # Normalize new_roles: map case-insensitively to canonical values
        normalized_new = []
        invalid_new = []
        for r in new_roles_raw:
            key = (r or "").strip().lower()
            canonical = allowed_map.get(key)
            if not canonical:
                invalid_new.append(r)
            else:
                normalized_new.append(canonical)

        if invalid_new:
            return Response(
                {"detail": f"Invalid new_roles: {invalid_new}. Allowed: {', '.join(allowed_roles)}"},
                status=status.HTTP_400_BAD_REQUEST
            )

        # Normalize old_role if provided
        old_role = None
        if old_role_raw:
            key = old_role_raw.strip().lower()
            old_role = allowed_map.get(key)
            if not old_role:
                return Response(
                    {"detail": f"Invalid old_role '{old_role_raw}'. Allowed: {', '.join(allowed_roles)}"},
                    status=status.HTTP_400_BAD_REQUEST
                )

        # If operation == "replace" require old_role
        if operation == "replace" and not old_role:
            return Response(
                {"detail": "old_role is required when operation is 'replace'."},
                status=status.HTTP_400_BAD_REQUEST
            )

        # Ensure Member_role is a list
        roles = instance.Member_role or []
        if not isinstance(roles, list):
            roles = [roles] if roles else []

        roles_lower = [r.lower() for r in roles]

        if operation == "replace":
            # Replace first occurrence of old_role (case-insensitive)
            if old_role.lower() not in roles_lower:
                return Response(
                    {"detail": f"Old role '{old_role}' not found. Current roles: {roles}"},
                    status=status.HTTP_400_BAD_REQUEST
                )

            updated_roles = []
            replaced = False
            seen_lower = set()

            for r in roles:
                if (not replaced) and (r.lower() == old_role.lower()):
                    # insert all normalized_new (avoid duplicates)
                    for nr in normalized_new:
                        if nr.lower() not in seen_lower:
                            updated_roles.append(nr)
                            seen_lower.add(nr.lower())
                    replaced = True
                else:
                    if r.lower() not in seen_lower:
                        updated_roles.append(r)
                        seen_lower.add(r.lower())

            action = "roles_replaced"
            message = f"Role '{old_role}' replaced with {normalized_new}."
        else:
            # operation == "add" (default) — append normalized_new, avoid duplicates
            updated_roles = []
            seen_lower = set()
            for r in roles:
                if r.lower() not in seen_lower:
                    updated_roles.append(r)
                    seen_lower.add(r.lower())
            for nr in normalized_new:
                if nr.lower() not in seen_lower:
                    updated_roles.append(nr)
                    seen_lower.add(nr.lower())

            action = "roles_added"
            message = f"Added roles {normalized_new}."

        # Save and respond
        instance.Member_role = updated_roles
        instance.save()

        # Sync new roles with Teams channels if access_token and team_id provided
        teams_sync_result = []
        ms_access_token = request.data.get("access_token")
        team_id = instance.team_id or request.data.get("team_id")
        if ms_access_token and team_id and normalized_new:
            teams_sync_result, ms_user_id_upd = sync_member_to_teams_channels(
                access_token=ms_access_token,
                team_id=team_id,
                user_email=instance.email,
                member_roles=normalized_new
            )
            # Save ms_teams_member_id if not already set
            if ms_user_id_upd and not instance.ms_teams_member_id:
                upd_fields = {"ms_teams_member_id": ms_user_id_upd}
                if not instance.platform:
                    upd_fields["platform"] = "microsoft_teams"
                _ud_set(instance, **upd_fields)

        # Sync new roles with Slack channels if slack_bot_token and slack_user_id provided
        slack_sync_result = []
        slack_bot_token = request.data.get("slack_bot_token")
        slack_user_id = request.data.get("slack_user_id")
        if slack_bot_token and slack_user_id and normalized_new:
            slack_results, channel_ids = sync_member_to_slack_channels(
                bot_token=slack_bot_token,
                slack_user_id=slack_user_id,
                member_roles=normalized_new,
            )
            slack_sync_result = slack_results
            if channel_ids:
                existing_ids = instance.slack_channel_ids or []
                instance.slack_channel_ids = list(set(existing_ids + channel_ids))
                instance.save()

        member_name = f"{instance.first_name or ''} {instance.last_name or ''}".strip()
        response_data = {
            "message": f"Roles {normalized_new} added successfully to {member_name}.",
            "action": action,
            "updated_roles": updated_roles,
            "member_name": member_name,
        }
        if teams_sync_result:
            response_data["teams_sync"] = teams_sync_result

        if slack_sync_result:
            response_data["slack_sync"] = slack_sync_result

        return Response(response_data, status=status.HTTP_200_OK)
        
        
class MemberProfileView(generics.RetrieveAPIView):
    """
    GET /api/admin/users_details/member-profile/
    Returns the UserDetail profile of the currently logged-in member.
    """
    serializer_class = UserDetailSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        return UserDetail.objects.filter(email__iexact=self.request.user.email).first()

    def retrieve(self, request, *args, **kwargs):
        instance = self.get_object()
        if not instance:
            return Response(
                {"error": "Member profile not found for this account."},
                status=status.HTTP_404_NOT_FOUND
            )
        serializer = self.get_serializer(instance)
        return Response({
            "message": "Profile retrieved successfully",
            "user": serializer.data
        }, status=status.HTTP_200_OK)


class UserDetailByAdminAPIView(generics.ListAPIView):
    """
    List all UserDetails created by a specific admin.
    Only the logged-in admin can view their own team members.
    """
    serializer_class = UserDetailSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        admin_id = self.kwargs.get("admin_id")

        # Restrict: logged-in user can only view their own team members
        if str(self.request.user.id) != str(admin_id):
            return UserDetail.objects.none()

        return UserDetail.objects.filter(admin=self.request.user).select_related("admin").order_by("-created_at")

    def list(self, request, *args, **kwargs):
        admin_id = self.kwargs.get("admin_id")

        # Return 403 if trying to access another admin's data
        if str(request.user.id) != str(admin_id):
            return Response(
                {"detail": "You can only view your own team members."},
                status=status.HTTP_403_FORBIDDEN
            )

        queryset = list(self.get_queryset())

        if not queryset:
            return Response(
                {
                    "count": 0,
                    "results": [],
                    "message": "No users found for this admin"
                },
                status=status.HTTP_200_OK
            )

        serializer = self.get_serializer(queryset, many=True)
        return Response(
            {
                "count": len(queryset),
                "admin_id": admin_id,
                "results": serializer.data
            },
            status=status.HTTP_200_OK
        )


class UserDetailSlackResyncView(generics.GenericAPIView):
    """
    Re-sync Slack channel membership for a team member.
    POST /api/admin/users-details/user-detail/<detail_id>/resync-slack/
    """
    permission_classes = [permissions.IsAuthenticated]

    def post(self, request, detail_id):
        try:
            obj_id = ObjectId(detail_id)
        except Exception:
            return Response({"detail": "Invalid detail_id"}, status=status.HTTP_400_BAD_REQUEST)

        user_detail = get_object_or_404(UserDetail, _id=obj_id, admin=request.user)
        roles = user_detail.Member_role or []
        if not roles:
            return Response(
                {
                    "message": "Slack resync skipped",
                    "slack_sync": {"status": "skipped", "error": "missing_roles"},
                },
                status=status.HTTP_200_OK,
            )

        bot_token = request.data.get("slack_bot_token") or getattr(request.user, "slack_bot_token", None)
        if not bot_token:
            return Response(
                {
                    "message": "Slack resync skipped",
                    "slack_sync": {"status": "skipped", "error": "missing_slack_bot_token"},
                },
                status=status.HTTP_200_OK,
            )

        member_user = get_user_model().objects.filter(email=user_detail.email).first()
        slack_user_id = getattr(member_user, "slack_user_id", None) or lookup_slack_user_by_email(bot_token, user_detail.email)
        if not slack_user_id:
            invite_result = invite_user_to_slack_workspace(bot_token, user_detail.email)
            return Response(
                {
                    "message": "Slack resync pending",
                    "slack_sync": {
                        "status": "pending_workspace_join" if invite_result.get("status") == "invited" else "failed",
                        "workspace": {
                            "invited": invite_result.get("status") == "invited",
                            "already_member": invite_result.get("status") == "already_member",
                            "invite_email": user_detail.email,
                        },
                        "channels": [],
                        "error": invite_result.get("error"),
                    },
                },
                status=status.HTTP_200_OK,
            )

        slack_results, channel_ids = sync_member_to_slack_channels(
            bot_token=bot_token,
            slack_user_id=slack_user_id,
            member_roles=roles,
        )
        if channel_ids:
            _ud_set(user_detail, slack_channel_ids=list(set(channel_ids)))

        return Response(
            {
                "message": "Slack resync completed",
                "data": UserDetailSerializer(user_detail).data,
                "slack_sync": {
                    "status": "success",
                    "workspace": {"invited": False, "already_member": True},
                    "user_lookup": {"email": user_detail.email, "slack_user_id": slack_user_id},
                    "channels": slack_results,
                },
            },
            status=status.HTTP_200_OK,
        )


NESSUS_COLLECTION    = "nessus_reports"
VULN_CARD_COLLECTION = "vulnerability_cards"


class ReportAssetsVulnsAPIView(APIView):
    """
    GET /api/admin/users-details/report-assets-vulns/?role=<role>
    Returns assets from admin's latest nessus report, each with nested vulns.

    If ?role= is provided, only assets/vulns assigned to that team
    (via vulnerability_cards.assigned_team) are returned.
    If no role, all assets and vulns are returned.
    """
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        try:
            admin_id   = str(request.user.id)
            admin_email = request.user.email
            role_filter = (request.query_params.get("role") or "").strip()

            with MongoContext() as db:
                coll = db[NESSUS_COLLECTION]
                # Real bug report: sorted by uploaded_at alone, an admin
                # who ends up owning more than one nessus_reports document
                # (e.g. a claim-link auto-split's small standalone report
                # alongside this admin's own bigger, properly-merged one)
                # had this pick whichever was most RECENT — often the
                # small fragment, not the real, complete picture. Same
                # fix as resolve_report_id_for_upload/admindashboard.
                # views._load_latest_report_for_admin: total_
                # vulnerabilities is a far more reliable "this is the
                # real, primary report" signal than recency.
                _latest_sort = [("total_vulnerabilities", -1), ("uploaded_at", -1)]
                doc = coll.find_one(
                    {"admin_id": admin_id},
                    {"report_id": 1, "vulnerabilities_by_host": 1},
                    sort=_latest_sort,
                )
                if not doc:
                    doc = coll.find_one(
                        {"admin_email": admin_email},
                        {"report_id": 1, "vulnerabilities_by_host": 1},
                        sort=_latest_sort,
                    )
                if not doc:
                    return Response(
                        {
                            "report_id": None, "role": role_filter,
                            "total_assets": 0, "total_vulnerabilities": 0,
                            "all_asset_ids": [], "all_vulnerability_ids": [],
                            "assets": [],
                        },
                        status=status.HTTP_200_OK,
                    )

                report_id = str(doc.get("report_id") or doc.get("_id", ""))

                # If a role is requested, build a set of plugin_names assigned to
                # that team from vulnerability_cards (case-insensitive match).
                role_plugins = None
                # Real bug report: "Vulnerability-Free Assets" was first
                # built as "no vulns matching THIS role" — which wrongly
                # caught assets whose vulns are all owned by a DIFFERENT
                # team (e.g. viewing Configuration Management would flag a
                # host as "vulnerability-free" even though every finding on
                # it is already assigned to Patch Management). Track each
                # plugin's REAL assigned_team (actual card value only, never
                # infer_assigned_team's always-picks-something heuristic —
                # that would make almost nothing ever qualify) so a host is
                # only "vulnerability-free" when it truly has zero findings,
                # or every finding on it is unassigned to any team — never
                # when it simply belongs to someone else's team.
                assigned_team_map = {}
                # Real feature request: an admin's own custom team (see
                # CustomTeam below) has no auto-classification pool of its
                # own — only the 4 fixed teams ever get an assigned_team
                # stamped on a vulnerability_cards document at generation
                # time (upload_report/mitigation_tool.py's _resolve_
                # assigned_team). A custom team's own data instead comes
                # from vulnerability_cards.additional_teams — written
                # additively by AssignTeamAPIView (manual, single-card) and
                # by the Add User checkbox picker (UserDetailCreateView's
                # _apply_role_assignments_to_cards) — see the branch below.
                #
                # Real bug report: before additional_teams existed, a
                # custom team had no real data of its own at all, so
                # role_plugins was deliberately left None here (same as no
                # role_filter), which this whole view treats as "show
                # everything" — correct as a stopgap back then, but once an
                # admin could actually assign specific items to a custom
                # team, "show everything regardless of what was checkbox-
                # selected" became the bug itself (confirmed live: 4 assets
                # specifically selected while adding a user, the team's own
                # Fix tab still showed all 49). Now filters a custom team
                # exactly like a fixed one, just reading additional_teams
                # instead of assigned_team.
                if role_filter and role_filter in _FIXED_TEAM_NAMES:
                    from upload_report.team_utils import infer_assigned_team

                    # Real bug report: role_plugins/assigned_team_map used to
                    # be keyed by plugin_name ALONE — a vulnerability was
                    # "in" a team if ANY card anywhere in the report had that
                    # exact finding name assigned there, regardless of which
                    # specific host that card was actually for. Normally
                    # invisible, since every card for one upload gets
                    # classified in the same AI run and a repeated finding
                    # reuses that SAME classification consistently — but a
                    # report combining cards from independently-classified
                    # uploads (e.g. a manual split/merge) can have the exact
                    # same finding name land in two different teams on two
                    # different hosts. That inconsistency then leaked every
                    # host sharing that finding name into BOTH teams' results
                    # at once — confirmed live: "Add Team Member"'s own
                    # combined picker showed 55 vulnerabilities selected for
                    # 4 fixed teams whose TRUE, non-overlapping total (same
                    # as the Team Performance page, which already keys by
                    # (host_name, vulnerability_name) — see
                    # AdminDistributionByTeamDetailAPIView's vuln_team_map)
                    # was only 46. Keyed by (host_name, plugin_name) now, so
                    # a finding's team membership is always decided per the
                    # SPECIFIC host's own card, never borrowed from a
                    # same-named finding elsewhere in the report.
                    role_plugins = set()
                    covered = set()
                    for card in db[VULN_CARD_COLLECTION].find(
                        {"report_id": report_id},
                        {"vulnerability_name": 1, "plugin_name": 1, "assigned_team": 1, "host_name": 1},
                    ):
                        pname = (
                            card.get("vulnerability_name")
                            or card.get("plugin_name")
                            or ""
                        ).strip()
                        host_key = (card.get("host_name") or "").strip()
                        if not pname:
                            continue
                        key = (host_key, pname.lower())
                        covered.add(key)
                        raw_team = (card.get("assigned_team") or "").strip()
                        if raw_team:
                            assigned_team_map[key] = raw_team
                        if raw_team.lower() == role_filter.lower():
                            role_plugins.add(key)

                    # Real bug report: right after a big upload, this always
                    # returned 0 assets/0 vulns for every team until AI card
                    # generation (_auto_generate_cards_bg) finished — no card
                    # yet meant no plugin_name ever matched role_filter, no
                    # matter what. Infer the team for anything not yet
                    # carded instead of leaving it invisible.
                    for host in (doc.get("vulnerabilities_by_host") or []):
                        host_key = (host.get("host_name") or "").strip()
                        for v in (host.get("vulnerabilities") or []):
                            pname = (
                                v.get("plugin_name")
                                or v.get("pluginname")
                                or v.get("name")
                                or ""
                            ).strip()
                            if not pname:
                                continue
                            key = (host_key, pname.lower())
                            if key in covered:
                                continue
                            covered.add(key)
                            inferred_team = infer_assigned_team(pname)
                            # Real bug report: an uncarded finding's inferred
                            # team was only ever recorded in assigned_team_map
                            # when it happened to match role_filter — every
                            # OTHER role's query never learned this host was
                            # already claimed, so it leaked into THEIR
                            # "vulnerability_free_assets" too. A host with an
                            # uncarded finding ended up double-booked: a real
                            # asset under its one inferred team, AND still
                            # "free" from every other team's view. Confirmed
                            # live: 19 such hosts inflated the Add Team
                            # Member modal's combined total (153 assets + 186
                            # free = 339) past the report's real 320 hosts.
                            # Recording it here for every uncarded pair, not
                            # just role_filter matches, keeps every role's
                            # view of this host consistent.
                            assigned_team_map[key] = inferred_team
                            if inferred_team.lower() == role_filter.lower():
                                role_plugins.add(key)

                # Real bug report (corrected): this endpoint is the Add
                # User / "Configure assets & vulnerabilities" PICKER — its
                # job is to show what an admin CAN check off to assign to
                # a team, not what a team already has. A custom team
                # starts with zero additional_teams entries by design, so
                # filtering this picker down to "already assigned" left a
                # brand-new custom team with nothing to pick from at all
                # ("No assets/vulnerabilities found for the selected
                # team(s) yet"), blocking the very checkbox-assignment flow
                # this picker exists for. role_plugins stays None here
                # (custom team => show everything, as CustomTeamListCreateView's
                # own docstring already says) — the actual "what does this
                # team currently see" filtering (which DOES need to use
                # additional_teams) lives in userasset/views.py instead,
                # for the team member's own Fix/asset views, not this picker.

                assets = []
                vulnerability_free_assets = []
                for host in (doc.get("vulnerabilities_by_host") or []):
                    host_name = (host.get("host_name") or "").strip()
                    if not host_name:
                        continue

                    os_name = (
                        host.get("os")
                        or host.get("operating_system")
                        or host.get("host-rdns")
                        or ""
                    )

                    vulns = []
                    host_has_other_team_vuln = False
                    for v in (host.get("vulnerabilities") or []):
                        plugin_name = (
                            v.get("plugin_name")
                            or v.get("pluginname")
                            or v.get("name")
                            or ""
                        ).strip()
                        if not plugin_name:
                            continue
                        # Real bug report: Info-severity findings were
                        # showing up in the "Add Team Member" > "Configure
                        # assets & vulnerabilities" picker (and inflating
                        # its "N vulns selected" count) — same explicit,
                        # repeated rule as everywhere else: Info must never
                        # be shown, selectable, or counted.
                        severity = (v.get("risk_factor") or v.get("severity") or "").strip().lower()
                        if severity in ("info", "informational", "none", ""):
                            continue
                        # Filter by role if requested — keyed by
                        # (host_name, plugin_name), never plugin_name alone,
                        # so a finding's team membership is always this
                        # specific host's own card, never a same-named
                        # finding's classification elsewhere in the report
                        # (see role_plugins' own build-up comment above).
                        vuln_key = (host_name, plugin_name.lower())
                        if role_plugins is not None and vuln_key not in role_plugins:
                            if assigned_team_map.get(vuln_key):
                                # Actually owned by a DIFFERENT real team —
                                # this host isn't "vulnerability-free", it
                                # just isn't this role's problem.
                                host_has_other_team_vuln = True
                            continue
                        # "id" is a stable value for a "Select All" checkbox
                        # UI to submit back — host_name + plugin_name is
                        # unique per report since Nessus doesn't give every
                        # finding its own row id.
                        vulns.append({
                            "id":          f"{host_name}||{plugin_name}",
                            "plugin_name": plugin_name,
                            "severity":    (v.get("risk_factor") or v.get("severity") or "").title(),
                            "cvss_score":  str(v.get("cvss_v3_base_score") or v.get("cvss") or ""),
                        })

                    # Skip hosts that have no matching vulns when filtering by
                    # role — kept out of the main (team-scoped) "assets" list
                    # as before. Only tracked in vulnerability_free_assets
                    # when the host is genuinely free of any team's claim
                    # (zero findings, or findings nobody has assigned to any
                    # team yet) — a host whose findings all belong to some
                    # OTHER real team is left out of both lists entirely.
                    if role_plugins is not None and not vulns:
                        if not host_has_other_team_vuln:
                            vulnerability_free_assets.append({
                                "host_name": host_name,
                                "os": os_name,
                            })
                        continue

                    assets.append({
                        "host_name":       host_name,
                        "os":              os_name,
                        "vuln_count":      len(vulns),
                        "vulnerabilities": vulns,
                    })

                # Flat id lists + counts — lets a "Select All" checkbox in the
                # UI select everything without the frontend having to walk
                # the nested assets->vulnerabilities structure itself.
                all_asset_ids = [a["host_name"] for a in assets]
                all_vulnerability_ids = [v["id"] for a in assets for v in a["vulnerabilities"]]

                return Response(
                    {
                        "report_id": report_id,
                        "role": role_filter or None,
                        "total_assets": len(all_asset_ids),
                        "total_vulnerabilities": len(all_vulnerability_ids),
                        "all_asset_ids": all_asset_ids,
                        "all_vulnerability_ids": all_vulnerability_ids,
                        "assets": assets,
                        "vulnerability_free_assets_count": len(vulnerability_free_assets),
                        "vulnerability_free_assets": vulnerability_free_assets,
                    },
                    status=status.HTTP_200_OK,
                )

        except Exception as exc:
            import traceback; traceback.print_exc()
            return Response({"detail": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


class CustomTeamListCreateView(generics.ListCreateAPIView):
    """
    GET  /api/admin/users-details/custom-teams/        — list this admin's own custom teams
    POST /api/admin/users-details/custom-teams/  {"name": "DevOps Team"}

    Real feature request: alongside the 4 fixed teams (unchanged), an admin
    can create unlimited custom team(s) of their own, name typed freely —
    see CustomTeam's own docstring for how a custom team differs from a
    fixed one (no auto-classification pool; ReportAssetsVulnsAPIView shows
    everything for it instead).
    """
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        return CustomTeam.objects.filter(admin=self.request.user).order_by("name")

    def list(self, request, *args, **kwargs):
        teams = self.get_queryset()
        return Response(
            [{"id": str(t._id), "name": t.name, "created_at": t.created_at} for t in teams],
            status=status.HTTP_200_OK,
        )

    def create(self, request, *args, **kwargs):
        name = (request.data.get("name") or "").strip()
        if not name:
            return Response({"detail": "name is required."}, status=status.HTTP_400_BAD_REQUEST)
        if name in _FIXED_TEAM_NAMES:
            return Response(
                {"detail": f'"{name}" is already one of the 4 standard teams — choose a different name.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if CustomTeam.objects.filter(admin=request.user, name__iexact=name).exists():
            return Response({"detail": f'You already have a custom team named "{name}".'}, status=status.HTTP_400_BAD_REQUEST)

        team = CustomTeam.objects.create(admin=request.user, name=name)

        # Phase 2b — on-demand Slack channel for this new team (best-effort,
        # backgrounded so a slow/unreachable Slack API never delays this
        # response; see ensure_custom_team_slack_channel's own docstring).
        # An admin with no Slack connected, or any failure here, simply
        # leaves slack_channel_id unset — the team itself still works
        # everywhere else.
        if getattr(request.user, "slack_bot_token", None):
            import threading
            from users.views import ensure_custom_team_slack_channel
            threading.Thread(
                target=ensure_custom_team_slack_channel,
                args=(request.user, team),
                daemon=True,
            ).start()

        # Phase 3 — same, on-demand, for Microsoft Teams (see
        # ensure_custom_team_teams_channel's own docstring).
        if getattr(request.user, "ms_team_id", None):
            import threading
            from users.views import ensure_custom_team_teams_channel
            threading.Thread(
                target=ensure_custom_team_teams_channel,
                args=(request.user, team),
                daemon=True,
            ).start()

        return Response(
            {"id": str(team._id), "name": team.name, "created_at": team.created_at},
            status=status.HTTP_201_CREATED,
        )


class CustomTeamDeleteView(generics.DestroyAPIView):
    """
    DELETE /api/admin/users-details/custom-teams/<team_id>/

    Does NOT touch any UserDetail rows already assigned this team name
    (same as deleting a role elsewhere in this app never retroactively
    un-assigns it) — only removes the team from future "Add User"/role
    pickers. Real decision, not yet asked for: if "also remove this role
    from every member who has it" is wanted later, that's its own
    explicit, separate action (mirrors UserDetailRoleDeleteView's own
    confirm-gated deletion, not a side effect of deleting the team itself).
    """
    permission_classes = [permissions.IsAuthenticated]

    def get_object(self):
        team_id = self.kwargs.get("team_id")
        try:
            obj_id = ObjectId(team_id)
        except Exception:
            return None
        return get_object_or_404(CustomTeam, _id=obj_id)

    def destroy(self, request, *args, **kwargs):
        instance = self.get_object()
        if not instance:
            return Response({"detail": "Invalid team_id"}, status=status.HTTP_400_BAD_REQUEST)
        if instance.admin_id != request.user.id and not request.user.is_staff:
            return Response({"detail": "You do not have permission to delete this team."}, status=status.HTTP_403_FORBIDDEN)
        instance.delete()
        return Response({"detail": "Custom team deleted."}, status=status.HTTP_200_OK)