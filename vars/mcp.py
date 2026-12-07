"""Model Context Protocol (MCP) endpoint, served *inside* the Django app.

An MCP server over the "streamable HTTP" transport is just a JSON-RPC 2.0 endpoint:
a single POST route that answers `initialize`, `tools/list`, and `tools/call`. There
is no separate process or daemon — this view runs in the same gunicorn workers as
the rest of DeftKeys and reuses the same `Authorization: Bearer <KEYMAKER_KEY>` auth.

A Claude Code (or any MCP client) connects with:

    claude mcp add --transport http keymaker \\
      https://keymaker.citemed.com/mcp -H "Authorization: Bearer $KEYMAKER_KEY"

…then discovers the tools below via `tools/list` and invokes them via `tools/call`.
The tools wrap the same logic the REST API uses, so the two never diverge.
"""
import hmac
import json
import logging

from django.conf import settings
from django.http import HttpResponse, JsonResponse
from django.utils import timezone
from django.utils.text import slugify
from django.views.decorators.csrf import csrf_exempt

from .auth import TEAM, resolve_bearer
from .api.views import TargetNotFound, _resolve_target, build_inventory
from . import credentials, ops
from .models import AuditLog, Credential, Environment, Target, Variable

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "deftkeys", "title": "DeftKeys", "version": "2"}
MCP_ACTOR = "mcp"

# Who is calling, for the length of one request. The shared KEYMAKER_KEY is the
# "team" principal: shared environments only. A personal key (kmu_...) is a
# person: shared environments by their role, plus their own personal tokens.
import contextvars  # noqa: E402

_principal = contextvars.ContextVar("keymaker_mcp_principal", default=(TEAM, None))


def _user():
    return _principal.get()[1]


def _actor():
    user = _user()
    via = "deftmcp" if _via_gateway.get() else "mcp"
    return f"{user.username} ({via})" if user else MCP_ACTOR


# --- DeftMCP gateway ---------------------------------------------------------
# The gateway (deft-mcp.citemed.com) calls with its own token from
# KEYMAKER_MCP_TOKENS and names the person it authenticated in the request's
# _meta["deftmcp/principal"]. Rules, per deft-hq/docs/MCP-CONTRACT.md:
#   - the principal is honoured ONLY on a gateway token, never on any other key;
#   - a tool call with no named principal is refused (the gateway token alone is nobody);
#   - the named person must be on ADMIN_EMAILS / MEMBER_EMAILS, re-checked per call,
#     and then has exactly the access their own kmu_ key would have.
# Tools are listed to the gateway without the keymaker_ prefix: it adds `keys__`.
GATEWAY = "gateway"
PRINCIPAL_META = "deftmcp/principal"
TOOL_PREFIX = "keymaker_"
_via_gateway = contextvars.ContextVar("keymaker_via_gateway", default=False)


def gateway_tokens():
    """{secret: label} from KEYMAKER_MCP_TOKENS="label:secret,label2:secret2"."""
    out = {}
    for item in (getattr(settings, "KEYMAKER_MCP_TOKENS", "") or "").split(","):
        label, sep, secret = item.strip().partition(":")
        if sep and secret.strip():
            out[secret.strip()] = label.strip()
    return out


def _is_gateway_token(raw):
    if not raw:
        return False
    return any(hmac.compare_digest(raw.encode(), s.encode()) for s in gateway_tokens())


def _gateway_person(params):
    """The AppUser the gateway names for this call, or raise ValueError."""
    from .auth import appuser_for_email, role_for, sync_role

    meta = params.get("_meta") or {}
    email = (meta.get(PRINCIPAL_META) or "").strip().lower() if isinstance(meta, dict) else ""
    if not email:
        raise ValueError("DeftKeys acts only as a named person, and the gateway named nobody.")
    if role_for(email) is None:
        raise ValueError(f"{email} has no DeftKeys access (not on ADMIN_EMAILS or MEMBER_EMAILS).")
    user = appuser_for_email(email)
    sync_role(user)
    return user


def _may_write_shared():
    user = _user()
    return user is None or user.is_admin


def _envs():
    return Environment.all_objects.visible_to(_user())
logger = logging.getLogger(__name__)


# --- tool definitions -----------------------------------------------------
# Each entry: JSON Schema the client sees in tools/list, plus a handler(args)->dict.
# Handlers raise ValueError for client-facing errors (returned as isError content).
#
# Anything that reads from or writes to a box goes through vars/ops.py — the same
# functions the web UI calls — so an agent and an admin get identical behaviour.

def _tool_inventory(args):
    return build_inventory(include_archived=bool(args.get("include_archived")))


def _tool_list_environments(args):
    if _user() is not None:
        Environment.personal_for(_user())       # always listed, even before first use
    qs = _envs()
    if not args.get("include_archived"):
        qs = qs.filter(archived=False)
    return {"environments": [
        {"slug": e.slug, "name": e.name, "kind": e.kind,
         "revision": e.revision, "archived": e.archived,
         **({"alias": PERSONAL_ALIAS} if e.is_personal else {})}
        for e in qs
    ]}


# `environment: "me"` names the caller's own private environment, so an agent
# storing someone's personal token never has to look up a personal-<id> slug.
PERSONAL_ALIAS = "me"
_PERSONAL_ALIASES = {PERSONAL_ALIAS, "personal", "my-tokens", "my tokens"}


def _get_env(slug, write=False):
    if (slug or "").strip().lower() in _PERSONAL_ALIASES:
        if _user() is None:
            raise ValueError("The shared key has no personal environment. Connect with your own "
                             "kmu_ key (DeftKeys > API Keys) to store your tokens.")
        return Environment.personal_for(_user())
    env = _envs().filter(slug=slug).first()
    if env is None:
        known = ", ".join(_envs().filter(archived=False).values_list("slug", flat=True))
        raise ValueError(f"No environment '{slug}'. Environments: {known}.")
    if write and not env.is_personal and not _may_write_shared():
        raise ValueError(f"{env.slug} is shared and your role can read it but not change it.")
    return env


def _resolve(env, ident):
    try:
        return _resolve_target(env, ident)
    except TargetNotFound as exc:
        known = ", ".join(t.label for t in env.targets.all()) or "none"
        raise ValueError(f"No target '{exc}' in {env.slug}. Targets: {known}.")


def _keys(args):
    keys = args.get("keys")
    if isinstance(keys, str):
        keys = [keys]
    return [k.strip() for k in (keys or []) if k and k.strip()]


def _tool_get_variables(args):
    env = _get_env(args.get("environment"))
    target = _resolve(env, args.get("target"))
    include_managed = bool(args.get("include_managed"))
    only = set(_keys(args))
    resolved = env.resolved_for(target)
    variables = sorted(resolved.values(), key=lambda v: v.key)
    if not include_managed:
        variables = [v for v in variables if not v.is_managed]
    if only:
        variables = [v for v in variables if v.key in only]
    AuditLog.record(
        actor=_actor(), action="api_read", environment=env.slug,
        detail=f"{len(variables)} vars (mcp)" + (f" for {target.label}" if target else ""),
    )
    out = {
        "environment": env.slug,
        "revision": env.revision,
        "target": target.label if target else None,
        "variables": {v.key: v.value for v in variables},
    }
    if only:
        out["not_found"] = sorted(only - {v.key for v in variables})
    return out


def _tool_check_revision(args):
    env = _get_env(args.get("environment"))
    return {"environment": env.slug, "revision": env.revision}


def _tool_find_key(args):
    """Where a key lives across the whole fleet — names and scopes, no values."""
    q = (args.get("key") or "").strip()
    if not q:
        raise ValueError("key is required.")
    qs = Variable.all_objects.visible_to(_user()).filter(archived=False, environment__archived=False,
                                                         key__icontains=q).select_related("environment", "target")
    hits = [{"environment": v.environment.slug, "key": v.key, "scope": v.scope_label,
             "is_secret": v.is_secret, "is_managed": v.is_managed,
             "updated_at": v.updated_at.isoformat()} for v in qs.order_by("key", "environment__slug")]
    return {"query": q, "matches": hits, "count": len(hits)}


def _tool_sync_status(args):
    env = _get_env(args.get("environment"))
    return ops.report(env, _resolve(env, args.get("target")))


def _tool_check_drift(args):
    env = _get_env(args.get("environment"))
    target = _resolve(env, args.get("target"))
    result = ops.check(env, f"drift-{_actor()}", target=target)
    result["status"] = ops.report(env, target)
    return result


def _tool_set_variable(args):
    env = _get_env(args.get("environment"), write=True)
    key = (args.get("key") or "").strip()
    if not key:
        raise ValueError("key is required.")
    if "value" not in args:
        raise ValueError("value is required.")
    if key in settings.KEYMAKER_MANAGED_KEYS:
        raise ValueError(f"{key} is a managed key (owned by Dokku) and cannot be set here.")
    target = _resolve(env, args.get("target"))
    var = env.active_vars().filter(key=key, target=target).first()
    created = var is None
    if created:
        var = Variable(environment=env, key=key, target=target)
    if var.is_managed:
        raise ValueError("Managed variable is read-only.")
    if "is_secret" in args or created:
        var.is_secret = bool(args.get("is_secret", True))
    if "label" in args:
        var.label = (args.get("label") or "")[:80]
    var.set_value(args.get("value", ""))
    var.updated_by = _actor()
    var.save()
    env.bump_revision()
    AuditLog.record(
        actor=_actor(), action="api_create" if created else "api_update",
        environment=env.slug, key=key,
        detail=("(secret)" if var.is_secret else (args.get("value", "")[:120])) + f" [{var.scope_label}] (mcp)",
    )
    out = {"key": key, "target": target.label if target else None,
           "created": created, "revision": env.revision}
    if args.get("push"):
        out["push"] = ops.push(env, _actor(), keys=[key], only_target=target, force=True)
    else:
        out["on_boxes"] = ("Stored in DeftKeys only. The servers do not have it yet — call "
                           "keymaker_push_variables (or pass push: true) to send it.")
    return out


def _tool_archive_variable(args):
    env = _get_env(args.get("environment"), write=True)
    key = (args.get("key") or "").strip()
    target = _resolve(env, args.get("target"))
    var = env.active_vars().filter(key=key, target=target).first()
    if not var:
        raise ValueError(f"No active variable '{key}' at that scope in {env.slug}.")
    if var.is_managed:
        raise ValueError("Managed variable is read-only.")
    reason = args.get("reason") or "archived via MCP"
    var.archive(by=_actor(), reason=reason)
    env.bump_revision()
    AuditLog.record(
        actor=_actor(), action="api_archive", environment=env.slug,
        key=key, detail=f"{reason} [{var.scope_label}] (mcp)",
    )
    return {"key": key, "archived": True, "revision": env.revision,
            "on_boxes": "Archived in DeftKeys only; the key is not removed from any server."}


def _tool_push_variables(args):
    env = _get_env(args.get("environment"), write=True)
    keys, everything = _keys(args), bool(args.get("all"))
    if not keys and not everything:
        raise ValueError("Pass keys, or all: true to send everything the checks flagged.")
    return ops.push(env, _actor(), keys=keys, only_target=_resolve(env, args.get("target")),
                    all_flagged=everything and not keys)


def _tool_adopt_variables(args):
    env = _get_env(args.get("environment"), write=True)
    keys, everything = _keys(args), bool(args.get("all"))
    if not keys and not everything:
        raise ValueError("Pass keys, or all: true to adopt every key reported on a box.")
    return ops.adopt(env, _actor(), keys=keys, view_target=_resolve(env, args.get("target")),
                     all_keys=everything and not keys)


def _tool_ignore_keys(args):
    env = _get_env(args.get("environment"), write=True)
    keys = _keys(args)
    if not keys:
        raise ValueError("keys is required.")
    return ops.ignore(env, _actor(), keys, reason=(args.get("reason") or "").strip(),
                      view_target=_resolve(env, args.get("target")))


def _tool_create_environment(args):
    if not _may_write_shared():
        raise ValueError("Creating a shared environment needs an admin. Your own tokens live in "
                         "your personal environment (see keymaker_list_environments).")
    name = (args.get("name") or "").strip()
    slug = slugify(args.get("slug") or name)
    if not slug:
        raise ValueError("name (or slug) is required.")
    kind = args.get("kind") or Environment.KIND_SHARED
    if slug.startswith(Environment.PERSONAL_SLUG_PREFIX) or kind == Environment.KIND_PERSONAL:
        raise ValueError("Personal environments are created by their owner in the UI (My Tokens).")
    if kind not in dict(Environment.KIND_CHOICES):
        raise ValueError("kind must be 'shared' or 'local'.")
    env, created = Environment.objects.get_or_create(
        slug=slug, defaults={"name": name or slug, "kind": kind,
                             "description": args.get("description", "")})
    if created:
        AuditLog.record(actor=_actor(), action="env_create", environment=slug)
    return {"slug": env.slug, "name": env.name, "created": created,
            "next": "Add its servers with keymaker_save_target."}


def _tool_save_target(args):
    env = _get_env(args.get("environment"), write=True)
    label = (args.get("label") or "").strip()
    if not label:
        raise ValueError("label is required.")
    target = env.targets.filter(label=label).first()
    created = target is None
    if created:
        target = Target(environment=env, label=label)
    for field in ("host", "dokku_app", "domain"):
        if field in args:
            setattr(target, field, (args.get(field) or "").strip())
    if "local_only" in args:
        target.local_only = bool(args.get("local_only"))
    target.save()
    AuditLog.record(actor=_actor(), action="target_add" if created else "target_update",
                    environment=env.slug, detail=f"{label} (mcp)")
    return {"id": target.id, "label": target.label, "host": target.host,
            "dokku_app": target.dokku_app, "domain": target.domain,
            "local_only": target.local_only, "created": created,
            "checkable": ops.checkable(target),
            "next": ("Run keymaker_check_drift to compare it to DeftKeys." if ops.checkable(target)
                     else "Not comparable until it has both a host and a dokku_app.")}


def _get_credential(args):
    ident = args.get("credential")
    if ident in (None, ""):
        raise ValueError("credential (id or exact name) is required.")
    qs = Credential.all_objects.visible_to(_user())
    cred = qs.filter(id=ident).first() if str(ident).isdigit() else qs.filter(name=str(ident).strip()).first()
    if cred is None:
        names = ", ".join(qs.filter(archived=False).values_list("name", flat=True)) or "none"
        raise ValueError(f"No credential '{ident}'. Credentials: {names}.")
    return cred


def _tool_list_credentials(args):
    today = timezone.localdate()
    creds = (credentials.due(today, user=_user()) if args.get("due_only")
             else Credential.all_objects.visible_to(_user()).filter(archived=False))
    return {"credentials": [credentials.describe(c, today) for c in creds],
            "status_meanings": credentials.LABELS,
            # Expiring tokens (recognised by prefix) that no credential tracks yet.
            "untracked_tokens": [{"provider": r["provider"], "variables": r["refs"]}
                                 for r in credentials.untracked(user=_user())]}


def _tool_save_credential(args):
    cred = _get_credential(args) if args.get("credential") not in (None, "") else None
    data = {k: args[k] for k in (*credentials.FIELDS, "issued_on", "expires_on",
                                 "lifetime_days", "warn_days") if k in args}
    try:
        variables = [credentials.resolve_ref(r, user=_user()) for r in (args.get("link") or [])]
        if cred is None and variables:
            data["_detect_from"] = variables[0]   # fills name, kind and rotate link from the token
        if cred is not None:
            _check_credential_write(cred)
        user = _user()
        private = user is not None and (not user.is_admin or bool(args.get("private")) or any(
            v.environment.is_personal for v in variables))
        cred = credentials.save(_actor(), data, cred=cred, private_to=user if private else None)
    except credentials.CredentialError as exc:
        raise ValueError(str(exc))
    linked = credentials.link(cred, _actor(), variables)
    out = credentials.describe(cred)
    out["newly_linked"] = linked
    out["same_value_elsewhere"] = [credentials.var_ref(v) for v in credentials.copies(cred)]
    return out


def _check_credential_write(cred):
    user = _user()
    if cred.private_to_id:
        if user is None or cred.private_to_id != user.id:
            raise ValueError("That credential is private to someone else.")
    elif not _may_write_shared():
        raise ValueError("That credential is shared; changing it needs an admin.")


def _tool_rotate_credential(args):
    cred = _get_credential(args)
    _check_credential_write(cred)
    if cred.archived:
        raise ValueError(f"{cred.name} is archived.")
    try:
        return credentials.rotate(cred, _actor(), value=args.get("value") or None,
                                  expires_on=args.get("expires_on"), push=bool(args.get("push")))
    except credentials.CredentialError as exc:
        raise ValueError(str(exc))


_TARGET_DESC = ("Server to scope to: its label, dokku_app, or id (see keymaker_inventory). "
                "Omit for the environment as a whole / the all-targets base value.")
_ENV = {"type": "string", "description": "Environment slug, e.g. 'staging', or 'me' for your own "
                                         "private environment (your personal tokens)."}
_KEYS = {"type": "array", "items": {"type": "string"}, "description": "Key names."}

# MCP tool annotations: tell the client which tools only read, which change
# DeftKeys's own records, and which reach out to a live server.
_READ = {"readOnlyHint": True, "openWorldHint": False}
_WRITE = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
_BOX_READ = {"readOnlyHint": True, "openWorldHint": True}
_BOX_WRITE = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True}

TOOLS = [
    {
        "name": "keymaker_inventory",
        "description": "Every environment and its servers (targets): hosts, Dokku apps, domains, "
                       "revision, variable counts, and each server's latest drift check. Names "
                       "and counts only, no values. Start here to discover what exists.",
        "inputSchema": {"type": "object",
                        "properties": {"include_archived": {"type": "boolean", "default": False}}},
        "annotations": _READ, "handler": _tool_inventory,
    },
    {
        "name": "keymaker_list_environments",
        "description": "List environments (slug, name, kind, revision). Lighter than the inventory.",
        "inputSchema": {"type": "object",
                        "properties": {"include_archived": {"type": "boolean", "default": False}}},
        "annotations": _READ, "handler": _tool_list_environments,
    },
    {
        "name": "keymaker_find_key",
        "description": "Find which environments and scopes hold a key, by full or partial name "
                       "(case-insensitive). No values. Use this instead of reading every "
                       "environment when you know the key but not where it lives.",
        "inputSchema": {"type": "object",
                        "properties": {"key": {"type": "string", "description": "Key name or fragment, e.g. 'MAILGUN'."}},
                        "required": ["key"]},
        "annotations": _READ, "handler": _tool_find_key,
    },
    {
        "name": "keymaker_get_variables",
        "description": "Read the resolved key/values DeftKeys holds for an environment, optionally "
                       "for one server (its overrides win over the all-targets base). Pass keys to "
                       "read just those. Managed keys (DATABASE_URL, REDIS_URL) are excluded unless "
                       "include_managed is true. This is what DeftKeys holds, which may differ from "
                       "what a server has — see keymaker_sync_status.",
        "inputSchema": {"type": "object", "properties": {
            "environment": _ENV,
            "target": {"type": "string", "description": _TARGET_DESC},
            "keys": dict(_KEYS, description="Only return these keys."),
            "include_managed": {"type": "boolean", "default": False}},
            "required": ["environment"]},
        "annotations": _READ, "handler": _tool_get_variables,
    },
    {
        "name": "keymaker_check_revision",
        "description": "Current revision number of an environment. It bumps on every variable "
                       "change, so it is a cheap did-anything-change check.",
        "inputSchema": {"type": "object", "properties": {"environment": _ENV},
                        "required": ["environment"]},
        "annotations": _READ, "handler": _tool_check_revision,
    },
    {
        "name": "keymaker_sync_status",
        "description": "How an environment compares to its servers, from the latest drift checks: "
                       "which keys differ, which are missing on a server, which exist on a server "
                       "but not in DeftKeys, and which servers have no recent check. Names only. "
                       "Does not contact any server — call keymaker_check_drift for a fresh reading.",
        "inputSchema": {"type": "object", "properties": {
            "environment": _ENV, "target": {"type": "string", "description": _TARGET_DESC}},
            "required": ["environment"]},
        "annotations": _READ, "handler": _tool_sync_status,
    },
    {
        "name": "keymaker_check_drift",
        "description": "Run a drift check now: read each server's live Dokku config over SSH and "
                       "compare it to DeftKeys. Read-only on the server. Returns the fresh sync "
                       "status. Use before pushing or adopting, and after changing a server by hand.",
        "inputSchema": {"type": "object", "properties": {
            "environment": _ENV, "target": {"type": "string", "description": _TARGET_DESC}},
            "required": ["environment"]},
        "annotations": _BOX_READ, "handler": _tool_check_drift,
    },
    {
        "name": "keymaker_set_variable",
        "description": "Create or update a key in DeftKeys (optionally as an override for one "
                       "server). This changes DeftKeys's record only: no server changes until the "
                       "value is pushed. Pass push: true to also send it to the server(s) it "
                       "applies to in the same call. Safe and reversible — the previous value is in "
                       "the audit trail and nothing restarts. Managed keys are rejected.",
        "inputSchema": {"type": "object", "properties": {
            "environment": _ENV,
            "key": {"type": "string"},
            "value": {"type": "string"},
            "is_secret": {"type": "boolean", "default": True,
                          "description": "Masked in the UI and audit log."},
            "target": {"type": "string", "description": _TARGET_DESC},
            "label": {"type": "string", "description": "Optional section label, e.g. 'Mail'."},
            "push": {"type": "boolean", "default": False,
                     "description": "Also write it to the server(s) with dokku config:set --no-restart."}},
            "required": ["environment", "key", "value"]},
        "annotations": _WRITE, "handler": _tool_set_variable,
    },
    {
        "name": "keymaker_archive_variable",
        "description": "Soft-delete a key in DeftKeys: restorable in the UI, never destroyed. Does "
                       "not remove the key from any server.",
        "inputSchema": {"type": "object", "properties": {
            "environment": _ENV, "key": {"type": "string"},
            "target": {"type": "string", "description": _TARGET_DESC},
            "reason": {"type": "string"}},
            "required": ["environment", "key"]},
        "annotations": _WRITE, "handler": _tool_archive_variable,
    },
    {
        "name": "keymaker_push_variables",
        "description": "Send DeftKeys's values to the server(s) that are missing them or hold a "
                       "different value (dokku config:set --no-restart). Only keys the latest check "
                       "flagged are sent, each server gets its own resolved value, and managed keys "
                       "are never touched. Nothing restarts: the app picks the values up on its next "
                       "restart or deploy. Re-checks the server afterwards and reports the result.",
        "inputSchema": {"type": "object", "properties": {
            "environment": _ENV,
            "keys": dict(_KEYS, description="Keys to send. Omit and pass all: true for everything flagged."),
            "all": {"type": "boolean", "default": False},
            "target": {"type": "string", "description": _TARGET_DESC}},
            "required": ["environment"]},
        "annotations": _BOX_WRITE, "handler": _tool_push_variables,
    },
    {
        "name": "keymaker_adopt_variables",
        "description": "Take keys that exist on a server but not in DeftKeys into DeftKeys, reading "
                       "their live values off the server. Read-only on the server. A key that every "
                       "server holds with the same value becomes one shared value; otherwise each "
                       "server gets its own override, so differing values are never merged.",
        "inputSchema": {"type": "object", "properties": {
            "environment": _ENV,
            "keys": dict(_KEYS, description="Keys to adopt. Omit and pass all: true for every reported key."),
            "all": {"type": "boolean", "default": False},
            "target": {"type": "string", "description": _TARGET_DESC}},
            "required": ["environment"]},
        "annotations": _BOX_READ | {"readOnlyHint": False}, "handler": _tool_adopt_variables,
    },
    {
        "name": "keymaker_ignore_keys",
        "description": "Record that DeftKeys should not manage certain keys found on a server "
                       "(e.g. deploy-injected APP_VERSION), so drift checks stop reporting them. "
                       "The keys stay on the server. Reversible in the UI.",
        "inputSchema": {"type": "object", "properties": {
            "environment": _ENV, "keys": _KEYS,
            "reason": {"type": "string"},
            "target": {"type": "string", "description": "Ignore only on this server. Omit for all servers."}},
            "required": ["environment", "keys"]},
        "annotations": _WRITE, "handler": _tool_ignore_keys,
    },
    {
        "name": "keymaker_create_environment",
        "description": "Create an environment (idempotent by slug). Follow with "
                       "keymaker_save_target to register its servers.",
        "inputSchema": {"type": "object", "properties": {
            "name": {"type": "string"},
            "slug": {"type": "string", "description": "Defaults to a slug of the name."},
            "kind": {"type": "string", "enum": ["shared", "local"], "default": "shared"},
            "description": {"type": "string"}},
            "required": ["name"]},
        "annotations": _WRITE, "handler": _tool_create_environment,
    },
    {
        "name": "keymaker_save_target",
        "description": "Register or update a server (target) in an environment, matched by label. "
                       "A target needs both host and dokku_app before DeftKeys can check or push to "
                       "it. This records where the app runs; it does not create the Dokku app.",
        "inputSchema": {"type": "object", "properties": {
            "environment": _ENV,
            "label": {"type": "string", "description": "Name for the server, e.g. 'dev-ethan'."},
            "host": {"type": "string", "description": "IP or hostname of the Dokku host."},
            "dokku_app": {"type": "string"},
            "domain": {"type": "string"},
            "local_only": {"type": "boolean", "description": "True for localhost/docker-compose."}},
            "required": ["environment", "label"]},
        "annotations": _WRITE, "handler": _tool_save_target,
    },
    {
        "name": "keymaker_list_credentials",
        "description": "Tracked credentials (API tokens, access tokens) and when they expire: "
                       "status, days left, the page to rotate each one at, the scopes it needs, "
                       "which variables hold it and where else it lives. No values. Pass "
                       "due_only to see just the expiring and expired ones. Also lists "
                       "untracked_tokens: variables whose value is an expiring token (Atlassian, "
                       "Bitbucket, GitHub, recognised by prefix) that nothing tracks yet; register "
                       "them with keymaker_save_credential link: [...] and the kind and rotate link "
                       "are filled in from the token.",
        "inputSchema": {"type": "object", "properties": {
            "due_only": {"type": "boolean", "default": False}}},
        "annotations": _READ, "handler": _tool_list_credentials,
    },
    {
        "name": "keymaker_save_credential",
        "description": "Start tracking a credential's expiry, or update one (pass credential = its "
                       "id or exact name; only the fields you pass change). link takes variable "
                       "handles like 'staging:ATLASSIAN_API_TOKEN' or 'staging:KEY@dev-ethan'. The "
                       "result lists other variables holding the same value so you can link them too. "
                       "When creating with link, name, provider and rotate_url default to what the "
                       "first linked variable's token identifies, so only expires_on is required.",
        "inputSchema": {"type": "object", "properties": {
            "credential": {"type": "string", "description": "Id or exact name, to update. Omit to create."},
            "name": {"type": "string"},
            "provider": {"type": "string", "enum": list(credentials.PROVIDERS)},
            "owner": {"type": "string", "description": "Whose account issued it."},
            "rotate_url": {"type": "string", "description": "Page where it is regenerated."},
            "scopes": {"type": "string", "description": "Scopes/permissions to tick when re-issuing."},
            "used_in": {"type": "string", "description": "Copies outside DeftKeys (pipelines, laptops)."},
            "notes": {"type": "string"},
            "issued_on": {"type": "string", "description": "YYYY-MM-DD"},
            "expires_on": {"type": "string", "description": "YYYY-MM-DD; empty = does not expire."},
            "lifetime_days": {"type": "integer"},
            "warn_days": {"type": "integer", "default": 14},
            "link": {"type": "array", "items": {"type": "string"}},
            "private": {"type": "boolean", "default": False,
                        "description": "Visible and alerted to you only (by email). Always so for "
                                       "your personal tokens or a non-admin key."}}},
        "annotations": _WRITE, "handler": _tool_save_credential,
    },
    {
        "name": "keymaker_rotate_credential",
        "description": "Record that a credential was re-issued. Sets the new expiry (expires_on, "
                       "or today + its lifetime) and, given value, writes the new token into every "
                       "linked variable. push: true also sends those to their servers with "
                       "--no-restart. Copies outside DeftKeys (used_in) are returned for you to update.",
        "inputSchema": {"type": "object", "properties": {
            "credential": {"type": "string", "description": "Id or exact name."},
            "value": {"type": "string", "description": "The new token. Omit to record the date only."},
            "expires_on": {"type": "string", "description": "YYYY-MM-DD"},
            "push": {"type": "boolean", "default": False}},
            "required": ["credential"]},
        "annotations": _BOX_WRITE, "handler": _tool_rotate_credential,
    },
]

INSTRUCTIONS = (
    "DeftKeys is the source of truth for every environment's env vars and secrets. You are "
    "expected to write here as well as read: when work needs a new or changed env var, set it "
    "with keymaker_set_variable rather than editing .env files or running dokku config:set by "
    "hand. Writes are audited, reversible, and never restart anything.\n"
    "DeftKeys's record and a server's live config are two separate things. Setting a variable "
    "changes the record only; keymaker_push_variables (or push: true on set) writes it to the "
    "server with --no-restart. keymaker_sync_status shows where the two differ, "
    "keymaker_check_drift takes a fresh reading, and keymaker_adopt_variables pulls in keys that "
    "exist only on a server.\n"
    "Typical flows — discover: keymaker_inventory, keymaker_find_key. Read: "
    "keymaker_get_variables. Add a var for a feature: keymaker_set_variable with push: true, "
    "scoped with target for one developer's box. Reconcile a server: keymaker_check_drift, then "
    "adopt / push / ignore, then read the returned status.\n"
    "Tokens that expire are tracked as credentials: keymaker_list_credentials (due_only) shows "
    "what needs rotating and where; after re-issuing one, keymaker_rotate_credential with the new "
    "value updates every variable that holds it. When you store a token with an expiry, register "
    "it with keymaker_save_credential.\n"
    "Connected with a personal key (kmu_...), you act as that person: their private environment "
    "(slug personal-<id>, named 'My Tokens' in keymaker_list_environments) holds their own API "
    "tokens. Store a person's own tokens there, never in a shared environment, and register their "
    "expiry with keymaker_save_credential (it becomes private automatically)."
)

_TOOLS_BY_NAME = {t["name"]: t for t in TOOLS}


def _public_tools():
    """tools/list payload — the schema without the server-side handler."""
    return [{k: v for k, v in t.items() if k != "handler"} for t in TOOLS]


# --- JSON-RPC dispatch -----------------------------------------------------

def _result(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _handle(message):
    """Dispatch a single JSON-RPC request. Returns a response dict, or None for
    notifications (which get no reply)."""
    if not isinstance(message, dict):
        # A malformed item (e.g. a bare number/string in a batch). Per JSON-RPC,
        # reply with an Invalid Request error rather than crashing the request.
        return _error(None, -32600, "Invalid Request")
    method = message.get("method")
    req_id = message.get("id")
    params = message.get("params") or {}

    # Notifications (no id) — acknowledge with no response body.
    if req_id is None:
        return None

    if method == "initialize":
        return _result(req_id, {
            "protocolVersion": params.get("protocolVersion", PROTOCOL_VERSION),
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
            "instructions": INSTRUCTIONS,
        })

    if method == "ping":
        return _result(req_id, {})

    gateway = _principal.get()[0] == GATEWAY

    if method == "tools/list":
        tools = _public_tools()
        if gateway:
            tools = [{**t, "name": t["name"].removeprefix(TOOL_PREFIX)} for t in tools]
        return _result(req_id, {"tools": tools})

    if method == "tools/call":
        name = params.get("name") or ""
        tool = _TOOLS_BY_NAME.get(name) or _TOOLS_BY_NAME.get(TOOL_PREFIX + name)
        if tool is None:
            return _error(req_id, -32602, f"Unknown tool: {name}")
        args = params.get("arguments") or {}
        try:
            if gateway:
                # Act as the named person for this one call; the gateway token alone is nobody.
                person = _gateway_person(params)
                if args.get("push"):
                    raise ValueError("Pushing to a server is not offered through DeftMCP. Record the "
                                     "change here, then push from DeftKeys or a direct connection.")
                restore = _principal.set(("user", person))
                try:
                    data = tool["handler"](args)
                finally:
                    _principal.reset(restore)
            else:
                data = tool["handler"](args)
        except ValueError as exc:
            return _result(req_id, {
                "content": [{"type": "text", "text": str(exc)}],
                "isError": True,
            })
        except Exception as exc:  # noqa: BLE001 — an agent needs a reason, not a bare 500
            logger.exception("MCP tool %s failed", name)
            return _result(req_id, {
                "content": [{"type": "text",
                             "text": f"{name} failed inside DeftKeys: {type(exc).__name__}: {str(exc)[:300]}"}],
                "isError": True,
            })
        return _result(req_id, {
            "content": [{"type": "text", "text": json.dumps(data, default=str)}],
            "structuredContent": data,
        })

    return _error(req_id, -32601, f"Method not found: {method}")


@csrf_exempt
def mcp_endpoint(request):
    """Single streamable-HTTP MCP route, at /mcp and /mcp/. Auth is a bearer: the
    shared key, a personal kmu_ key, or a DeftMCP gateway token. Unauthenticated
    requests of any method get 401 (the gateway's conformance check)."""
    header = request.META.get("HTTP_AUTHORIZATION", "")
    provided = header[7:].strip() if header.startswith("Bearer ") else ""
    via_gateway = _is_gateway_token(provided)
    who = (GATEWAY, None) if via_gateway else resolve_bearer(provided)
    if who is None:
        return JsonResponse(
            _error(None, -32001, "Invalid or missing key"), status=401
        )
    if request.method != "POST":
        # Some clients open a GET stream for server-initiated messages; we don't push any.
        return HttpResponse(status=405)

    try:
        payload = json.loads(request.body or b"{}")
    except json.JSONDecodeError:
        return JsonResponse(_error(None, -32700, "Parse error"), status=400)

    token = _principal.set(who)
    via = _via_gateway.set(via_gateway)
    try:
        return _dispatch(payload)
    finally:
        _via_gateway.reset(via)
        _principal.reset(token)


def _dispatch(payload):
    # A batch is a JSON array of messages; a single call is one object.
    if isinstance(payload, list):
        responses = [r for r in (_handle(m) for m in payload) if r is not None]
        if not responses:
            return HttpResponse(status=202)
        return JsonResponse(responses, safe=False)

    response = _handle(payload)
    if response is None:
        return HttpResponse(status=202)
    return JsonResponse(response)
