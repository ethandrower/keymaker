"""Credentials that expire: track them, warn before they lapse, rotate in one place.

Like vars/ops.py this is the single implementation behind the web UI, the MCP
server and the daily `credential_alerts` job. Nothing here touches a request.

A Credential is the issued token (an Atlassian API token, a Bitbucket repo
access token). Variables holding a copy of it are linked to it, so rotating the
credential can write the new value into every copy at once. Copies Keymaker
doesn't hold (pipeline repo variables, ~/.trinity/config.yaml) are listed in
`used_in` as a checklist for the human doing the rotation.
"""
import datetime as dt
import json
import logging
import urllib.request
from collections import defaultdict

from django.conf import settings
from django.utils import timezone

from . import ops
from .models import AuditLog, Credential, Environment, Variable

logger = logging.getLogger(__name__)

OK, EXPIRING, EXPIRED, NO_EXPIRY, ARCHIVED = "ok", "expiring", "expired", "no_expiry", "archived"
LABELS = {
    OK: "OK", EXPIRING: "Expiring soon", EXPIRED: "Expired",
    NO_EXPIRY: "No expiry", ARCHIVED: "Archived",
}

# Where each kind of token is regenerated, and how long one usually lives.
# `{repo}` / `{project}` are placeholders the form asks you to fill in.
PROVIDERS = {
    "atlassian_api_token": {
        "label": "Atlassian API token (Jira, Confluence, Bitbucket)",
        "rotate_url": "https://id.atlassian.com/manage-profile/security/api-tokens",
        "lifetime_days": 90,
        "scopes_hint": "Classic token: none (acts as the account). Scoped token: e.g. "
                       "read:jira-work, write:jira-work, read:confluence-content.all, "
                       "read:repository:bitbucket, write:pullrequest:bitbucket",
    },
    "bitbucket_repo_token": {
        "label": "Bitbucket repository access token",
        "rotate_url": "https://bitbucket.org/citemed/{repo}/admin/access-tokens",
        "lifetime_days": 90,
        "scopes_hint": "e.g. repository, repository:write, pullrequest, pullrequest:write, "
                       "pipeline, pipeline:write",
    },
    "bitbucket_project_token": {
        "label": "Bitbucket project access token",
        "rotate_url": "https://bitbucket.org/citemed/workspace/projects/{project}/settings/access-tokens",
        "lifetime_days": 90,
        "scopes_hint": "e.g. repository, repository:write, pullrequest, pipeline",
    },
    "bitbucket_workspace_token": {
        "label": "Bitbucket workspace access token",
        "rotate_url": "https://bitbucket.org/citemed/workspace/settings/access-tokens",
        "lifetime_days": 90,
        "scopes_hint": "e.g. repository, pullrequest, pipeline, project, account",
    },
    "bitbucket_app_password": {
        "label": "Bitbucket app password (retired by Atlassian; replace with an API token)",
        "rotate_url": "https://id.atlassian.com/manage-profile/security/api-tokens",
        "lifetime_days": 90,
        "scopes_hint": "Re-issue as a scoped Atlassian API token, e.g. read:repository:bitbucket, "
                       "write:pullrequest:bitbucket",
    },
    "github_pat": {
        "label": "GitHub fine-grained personal access token",
        "rotate_url": "https://github.com/settings/personal-access-tokens",
        "lifetime_days": 90,
        "scopes_hint": "Repository access + permissions, e.g. Contents: read/write, Pull requests: read/write",
    },
    "github_classic_pat": {
        "label": "GitHub classic personal access token",
        "rotate_url": "https://github.com/settings/tokens",
        "lifetime_days": 90,
        "scopes_hint": "e.g. repo, workflow, read:org",
    },
    "other": {"label": "Other", "rotate_url": "", "lifetime_days": None, "scopes_hint": ""},
}

# How a token announces where it came from. Atlassian and GitHub both prefix
# their tokens, so the value alone names the issuer; this is what lets Keymaker
# fill in the rotate page without anyone remembering it. Only issuers whose
# tokens carry an expiry are listed: a Slack or Anthropic key never lapses, and
# flagging it would bury the ones that do.
TOKEN_PREFIXES = [
    ("ATATT", "atlassian_api_token"),       # id.atlassian.com API tokens, classic and scoped
    ("ATCTT", "bitbucket_repo_token"),      # Bitbucket repo/project/workspace access tokens
    ("ATBB", "bitbucket_app_password"),
    ("github_pat_", "github_pat"),
    ("ghp_", "github_classic_pat"),
]
# Key names that point at an Atlassian token when the value has no prefix
# (tokens issued before Atlassian added one). Used to pre-fill a form, never to
# flag a variable as an untracked token on its own.
_ATLASSIAN_KEY_HINTS = ("ATLASSIAN", "JIRA", "CONFLUENCE", "BITBUCKET", "TRINITY")
_TOKEN_KEY_SUFFIXES = ("TOKEN", "API_KEY", "PASSWORD", "APP_PASSWORD", "PAT")


def detect(value, key=""):
    """The PROVIDERS slug a token came from, from its prefix, else its key name.

    Returns "" when nothing identifies it. A Bitbucket access token's prefix
    doesn't say whether it was issued on a repo, project or workspace, so those
    all come back as a repository token; the form lets you change it.
    """
    value = (value or "").strip()
    for prefix, provider in TOKEN_PREFIXES:
        if value.startswith(prefix):
            return provider
    name = (key or "").upper()
    if (any(h in name for h in _ATLASSIAN_KEY_HINTS) and name.endswith(_TOKEN_KEY_SUFFIXES)
            and value and "://" not in value):
        return "bitbucket_repo_token" if "BITBUCKET" in name and "ACCESS" in name else "atlassian_api_token"
    return ""


def token_provider(value):
    value = (value or "").strip()
    return next((p for prefix, p in TOKEN_PREFIXES if value.startswith(prefix)), "")


def suggested_fields(variable):
    """Form defaults for tracking the token a variable holds: name, kind, rotate
    link and lifetime, all inferred from the value and key."""
    provider = detect(variable.value, variable.key)
    preset = PROVIDERS.get(provider, {})
    label = preset.get("label", "").split(" (")[0]
    return {
        "name": f"{label} ({variable.key})" if label else variable.key,
        "provider": provider,
        "rotate_url": "" if "{" in preset.get("rotate_url", "") else preset.get("rotate_url", ""),
        "lifetime_days": preset.get("lifetime_days") or "",
    }


def untracked(user=None):
    """Tokens Keymaker holds that expire but nobody is tracking.

    Recognised by prefix only (see TOKEN_PREFIXES), so this never guesses. The
    same token pasted into several environments is one row, not several. Values
    are compared in memory and never leave this function.
    """
    groups = {}
    qs = (Variable.all_objects.visible_to(user).filter(
              archived=False, is_managed=False, environment__archived=False, credential__isnull=True)
          .select_related("environment", "target").order_by("environment__name", "key"))
    for v in qs:
        value = v.value
        provider = token_provider(value)
        if provider:
            groups.setdefault(value, {"provider": provider, "variables": []})["variables"].append(v)
    rows = []
    for g in groups.values():
        rows.append({
            "provider": g["provider"],
            "provider_label": PROVIDERS[g["provider"]]["label"],
            "variables": g["variables"],
            "refs": [var_ref(v) for v in g["variables"]],
        })
    return sorted(rows, key=lambda r: (r["provider"], r["refs"][0]))


class CredentialError(ValueError):
    """A request that can't be carried out, with a message fit to show as-is."""


def _same_owner(variable, cred):
    """A shared credential holds shared variables; a private one only its
    owner's personal variables. Mixing would show someone's personal key on a
    shared page, or let a rotation write where the rotator can't edit."""
    return variable.environment.owner_id == cred.private_to_id


def _audit_env(cred):
    """Private credentials log under their owner's personal environment, so the
    audit page hides them from everyone else."""
    return f"{Environment.PERSONAL_SLUG_PREFIX}{cred.private_to_id}" if cred.private_to_id else ""


# --- state ---------------------------------------------------------------

def status(cred, today=None):
    if cred.archived:
        return ARCHIVED
    days = cred.days_left(today)
    if days is None:
        return NO_EXPIRY
    if days < 0:
        return EXPIRED
    return EXPIRING if days <= cred.warn_days else OK


def due(today=None, user=None):
    """Active credentials (shared, plus `user`'s private ones) that are
    expiring or expired, soonest first."""
    return [c for c in Credential.all_objects.visible_to(user).filter(archived=False, expires_on__isnull=False)
            if status(c, today) in (EXPIRING, EXPIRED)]


def due_count(user=None):
    today = timezone.localdate()
    return sum(1 for c in Credential.all_objects.visible_to(user).filter(archived=False, expires_on__isnull=False)
               .only("expires_on", "warn_days", "archived") if status(c, today) in (EXPIRING, EXPIRED))


def when_text(cred, today=None):
    """'expires in 6 days' / 'expires today' / 'expired 3 days ago' / 'no expiry'."""
    days = cred.days_left(today)
    if days is None:
        return "no expiry"
    if days == 0:
        return "expires today"
    if days > 0:
        return f"expires in {days} day{'s' if days != 1 else ''}"
    return f"expired {-days} day{'s' if days != -1 else ''} ago"


def linked(cred):
    return list(cred.variables.filter(archived=False)
                .select_related("environment", "target").order_by("environment__name", "key"))


def var_ref(v):
    """The `env:KEY` / `env:KEY@target` handle the MCP tools and link form use."""
    return f"{v.environment.slug}:{v.key}" + (f"@{v.target.label}" if v.target_id else "")


def resolve_ref(ref, user=None):
    """Find the active variable a `env:KEY[@target]` handle names."""
    ref = (ref or "").strip()
    if ":" not in ref:
        raise CredentialError(f"'{ref}' is not env:KEY (or env:KEY@target).")
    slug, rest = ref.split(":", 1)
    key, _, target_label = rest.partition("@")
    if slug.strip().lower() in ("me", "personal", "my-tokens") and getattr(user, "pk", None):
        env = Environment.personal_for(user)
    else:
        env = Environment.all_objects.visible_to(user).filter(slug=slug.strip()).first()
    if env is None:
        raise CredentialError(f"No environment '{slug}'.")
    qs = env.active_vars().filter(key=key.strip())
    qs = qs.filter(target__label=target_label.strip()) if target_label else qs.filter(target__isnull=True)
    var = qs.first()
    if var is None:
        raise CredentialError(f"No active variable {ref}.")
    return var


def copies(cred=None, value=None, owner=None):
    """Active variables holding the same value as the credential's linked copies
    (or as `value`) that aren't linked yet. This is how a token pasted into five
    environments is found from one of them. Values are compared in memory and
    never leave this function."""
    values = {value} if value else {v.value for v in linked(cred)} if cred else set()
    values.discard("")
    if not values:
        return []
    owner_id = cred.private_to_id if cred is not None else getattr(owner, "pk", None)
    qs = (Variable.all_objects.filter(archived=False, is_managed=False, environment__archived=False,
                                      environment__owner_id=owner_id)
          .select_related("environment", "target").order_by("environment__name", "key"))
    if cred is not None:
        qs = qs.exclude(credential=cred)
    return [v for v in qs if v.value in values]


def describe(cred, today=None):
    """Plain-data view for MCP/API. No values."""
    return {
        "id": cred.id, "name": cred.name, "provider": cred.provider, "owner": cred.owner,
        "status": status(cred, today), "when": when_text(cred, today),
        "expires_on": cred.expires_on.isoformat() if cred.expires_on else None,
        "days_left": cred.days_left(today),
        "issued_on": cred.issued_on.isoformat() if cred.issued_on else None,
        "lifetime_days": cred.lifetime_days, "warn_days": cred.warn_days,
        "rotate_url": cred.rotate_url, "scopes": cred.scopes, "used_in": cred.used_in,
        "notes": cred.notes,
        "variables": [var_ref(v) for v in linked(cred)],
    }


# --- write ---------------------------------------------------------------

FIELDS = ("name", "provider", "owner", "rotate_url", "scopes", "used_in", "notes")


def _date(value, field):
    if value in (None, ""):
        return None
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value).strip())
    except ValueError:
        raise CredentialError(f"{field} must be a date like 2026-12-31.")


def _int(value, field):
    if value in (None, ""):
        return None
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise CredentialError(f"{field} must be a whole number of days.")
    if n < 0:
        raise CredentialError(f"{field} can't be negative.")
    return n


def save(actor, data, cred=None, private_to=None):
    """Create or update a credential from a dict of fields (form or MCP args).

    Only keys present in `data` change, so an MCP caller can patch one field.
    """
    created = cred is None
    cred = cred or Credential(private_to=private_to)
    data = dict(data.items()) if hasattr(data, "items") else data
    if created and not data.get("provider") and data.get("_detect_from") is not None:
        # Creating from a variable: name the issuer and its rotate page from the token itself.
        for field, value in suggested_fields(data["_detect_from"]).items():
            if not data.get(field) and value:
                data[field] = value
    for field in FIELDS:
        if field in data:
            setattr(cred, field, (data.get(field) or "").strip())
    if not cred.name:
        raise CredentialError("name is required.")
    if cred.provider and cred.provider not in PROVIDERS:
        raise CredentialError(f"provider must be one of: {', '.join(PROVIDERS)}.")
    if "{" in cred.rotate_url:
        raise CredentialError("Fill in the {placeholder} in the rotate link first.")
    if cred.rotate_url and not cred.rotate_url.startswith(("https://", "http://")):
        raise CredentialError("The rotate link must be a full https:// URL.")
    if "issued_on" in data:
        cred.issued_on = _date(data["issued_on"], "issued_on")
    if "expires_on" in data:
        new = _date(data["expires_on"], "expires_on")
        if new != cred.expires_on:
            cred.alerted_stage = ""   # a new date is a new countdown
        cred.expires_on = new
    if "lifetime_days" in data:
        cred.lifetime_days = _int(data["lifetime_days"], "lifetime_days")
    if data.get("warn_days") not in (None, ""):
        cred.warn_days = _int(data["warn_days"], "warn_days")
    if created and cred.lifetime_days is None and cred.provider:
        cred.lifetime_days = PROVIDERS[cred.provider]["lifetime_days"]
    cred.updated_by = actor
    cred.save()
    AuditLog.record(actor=actor, action="credential_create" if created else "credential_update",
                    environment=_audit_env(cred), key=cred.name[:255],
                    detail=f"expires {cred.expires_on or 'never'}"[:500])
    return cred


def link(cred, actor, variables):
    done = []
    for v in variables:
        if not _same_owner(v, cred):
            continue
        if v.credential_id != cred.id:
            v.credential = cred
            v.save(update_fields=["credential"])
            done.append(var_ref(v))
    if done:
        AuditLog.record(actor=actor, action="credential_link", environment=_audit_env(cred),
                        key=cred.name[:255],
                        detail=", ".join(done)[:500])
    return done


def unlink(cred, actor, variable):
    if variable.credential_id == cred.id:
        variable.credential = None
        variable.save(update_fields=["credential"])
        AuditLog.record(actor=actor, action="credential_unlink", environment=_audit_env(cred),
                        key=cred.name[:255],
                        detail=var_ref(variable))


def archive(cred, actor):
    cred.archived, cred.archived_at, cred.archived_by = True, timezone.now(), actor
    cred.save(update_fields=["archived", "archived_at", "archived_by"])
    AuditLog.record(actor=actor, action="credential_archive", environment=_audit_env(cred),
                    key=cred.name[:255])


def restore(cred, actor):
    cred.archived, cred.archived_at, cred.archived_by = False, None, ""
    cred.save(update_fields=["archived", "archived_at", "archived_by"])
    AuditLog.record(actor=actor, action="credential_restore", environment=_audit_env(cred),
                    key=cred.name[:255])


def rotate(cred, actor, value=None, expires_on=None, push=False, today=None):
    """Record that the token was re-issued, and optionally write the new value.

    The new expiry is `expires_on` if given, else today + lifetime_days. With a
    value, every linked variable gets it (one revision bump per environment);
    with push as well, each is sent to the boxes it applies to with
    --no-restart. Copies listed in `used_in` are the caller's to update.
    """
    today = today or timezone.localdate()
    new_expiry = _date(expires_on, "expires_on")
    if new_expiry is None and cred.lifetime_days:
        new_expiry = today + dt.timedelta(days=cred.lifetime_days)
    if new_expiry is None:
        raise CredentialError("Give the new token's expiry date (or set a lifetime on the credential).")
    if new_expiry < today:
        raise CredentialError("The new expiry date is already in the past.")

    result = {"credential": cred.name, "expires_on": new_expiry.isoformat(),
              "updated": [], "pushed": {}, "push_errors": [],
              "also_update": cred.used_in}
    if value:
        by_env = defaultdict(list)
        for v in linked(cred):
            if v.is_managed:
                continue
            v.set_value(value)
            v.updated_by = actor
            v.save()
            by_env[v.environment_id].append(v)
            result["updated"].append(var_ref(v))
            AuditLog.record(actor=actor, action="update", environment=v.environment.slug, key=v.key,
                            detail=f"(secret) [{v.scope_label}] rotated: {cred.name}"[:500])
        for env_vars in by_env.values():
            env = env_vars[0].environment
            env.bump_revision()
            if push and env.kind == Environment.KIND_SHARED:   # local/personal envs have no servers
                result["pushed"].update(_push(env, actor, env_vars, result["push_errors"]))

    cred.issued_on, cred.expires_on = today, new_expiry
    cred.alerted_stage, cred.alerted_at = "", None
    cred.updated_by = actor
    cred.save()
    AuditLog.record(actor=actor, action="credential_rotate", environment=_audit_env(cred),
                    key=cred.name[:255],
                    detail=f"new expiry {new_expiry}; {len(result['updated'])} variable(s) updated"
                           + (" and pushed" if push and value else ""))
    return result


def _push(env, actor, env_vars, errors):
    """Push rotated keys, scoping overrides to their own box so a base value
    holding a different token is never sent along with them."""
    pushed = {}
    by_target = defaultdict(set)
    for v in env_vars:
        by_target[v.target_id].add(v.key)
    targets = {t.id: t for t in env.targets.all()}
    for target_id, keys in by_target.items():
        try:
            r = ops.push(env, actor, keys=sorted(keys), only_target=targets.get(target_id), force=True)
        except ops.OpError as exc:
            errors.append(f"{env.slug}: {exc}")
            continue
        errors.extend(f"{env.slug}/{e}" for e in r["errors"])
        for box, box_keys in r["pushed"].items():
            pushed[f"{env.slug}/{box}"] = box_keys
    return pushed


# --- alerts --------------------------------------------------------------

# Escalating stages; the daily job posts when a credential moves into a new one.
_STAGES = [("expired", lambda d, w: d < 0), ("1d", lambda d, w: d <= 1),
           ("7d", lambda d, w: d <= 7), ("warn", lambda d, w: d <= w)]
REMIND_EXPIRED_EVERY = dt.timedelta(days=7)


def alert_stage(cred, today=None):
    days = cred.days_left(today)
    if cred.archived or days is None:
        return ""
    return next((name for name, hit in _STAGES if hit(days, cred.warn_days)), "")


def pending_alerts(today=None, now=None):
    """Credentials whose stage changed since the last post, plus expired ones
    not mentioned for a week."""
    now = now or timezone.now()
    out = []
    for c in Credential.all_objects.filter(archived=False, expires_on__isnull=False):
        stage = alert_stage(c, today)
        if not stage:
            continue
        if stage != c.alerted_stage or (
                stage == "expired" and (c.alerted_at is None or now - c.alerted_at >= REMIND_EXPIRED_EVERY)):
            out.append((c, stage))
    return out


def digest_text(items, today=None):
    """Slack mrkdwn: one line per credential, with the rotate link up front."""
    base = (getattr(settings, "KEYMAKER_BASE_URL", "") or "").rstrip("/")
    lines = [":key: *Keymaker: credentials to rotate*"]
    for c, _ in sorted(items, key=lambda i: i[0].expires_on):
        icon = ":red_circle:" if status(c, today) == EXPIRED else ":large_orange_circle:"
        parts = [f"{icon} *{c.name}* {when_text(c, today)} ({c.expires_on:%-d %b %Y})"]
        if c.owner:
            parts.append(f"owner {c.owner}")
        n = c.variables.filter(archived=False).count()
        if n:
            parts.append(f"{n} variable{'s' if n != 1 else ''}")
        links = []
        if c.rotate_url:
            links.append(f"<{c.rotate_url}|Rotate>")
        if base:
            links.append(f"<{base}/credentials/{c.id}/|Keymaker>")
        if links:
            parts.append(" · ".join(links))
        lines.append(" · ".join(parts))
    return "\n".join(lines)


def post_to_slack(text):
    """Webhook if configured, else chat.postMessage with a bot token. Returns
    False (and logs) when Slack isn't configured or the post fails."""
    webhook = getattr(settings, "KEYMAKER_SLACK_WEBHOOK_URL", "")
    token = getattr(settings, "KEYMAKER_SLACK_BOT_TOKEN", "")
    channel = getattr(settings, "KEYMAKER_SLACK_CHANNEL", "")
    if webhook:
        req = urllib.request.Request(webhook, data=json.dumps({"text": text}).encode(),
                                     headers={"Content-Type": "application/json"})
    elif token and channel:
        req = urllib.request.Request(
            "https://slack.com/api/chat.postMessage",
            data=json.dumps({"channel": channel, "text": text, "unfurl_links": False}).encode(),
            headers={"Content-Type": "application/json; charset=utf-8",
                     "Authorization": f"Bearer {token}"})
    else:
        logger.info("Slack not configured; credential alert not posted")
        return False
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode() or "{}"
    except OSError as exc:
        logger.warning("Slack post failed: %s", exc)
        return False
    if not webhook and not json.loads(body).get("ok"):
        logger.warning("Slack post rejected: %s", body[:300])
        return False
    return True


def send_alerts(dry_run=False, today=None, now=None):
    """The daily job: post one digest of everything newly due, then remember
    which stage each credential was announced at. If the post fails nothing is
    marked, so tomorrow's run tries again."""
    all_items = pending_alerts(today, now)
    items = [i for i in all_items if not i[0].private_to_id]
    private = defaultdict(list)
    for c, stage in all_items:
        if c.private_to_id:
            private[c.private_to].append((c, stage))
    stamp = now or timezone.now()

    def mark(batch):
        for c, stage in batch:
            Credential.all_objects.filter(pk=c.pk).update(alerted_stage=stage, alerted_at=stamp)

    emailed = []
    for person, batch in private.items():
        if dry_run or not person.email:
            continue
        if email_owner(person.email, digest_text(batch, today)):
            mark(batch)
            emailed.append(person.email)
    if not items:
        return {"posted": False, "credentials": [], "emailed": emailed}
    text = digest_text(items, today)
    names = [c.name for c, _ in items]
    if dry_run:
        return {"posted": False, "dry_run": True, "credentials": names, "text": text,
                "emailed": emailed}
    posted = post_to_slack(text)
    if posted:
        mark(items)
        AuditLog.record(actor="credential-alerts", action="credential_alert",
                        detail=", ".join(names)[:500])
    return {"posted": posted, "credentials": names, "text": text, "emailed": emailed}


def email_owner(address, slack_text):
    """A personal credential's alert goes to its owner only, never to a channel."""
    import re

    from django.core.mail import send_mail

    # Slack mrkdwn to plain text: <url|label> -> label: url, drop :emoji: and *bold*.
    body = re.sub(r"<([^|>]+)\|([^>]+)>", r"\2: \1", slack_text)
    body = re.sub(r":[a-z_]+:\s*", "", body).replace("*", "")
    try:
        send_mail("Keymaker: your tokens to rotate", body, None, [address])
    except Exception as exc:  # noqa: BLE001 - one bad mailbox must not stop the run
        logger.warning("Expiry email to %s failed: %s", address, exc)
        return False
    return True
