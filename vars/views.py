"""UI views (server-rendered + HTMX). Session-authed via AppUser."""
import functools
from datetime import timedelta
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.http import HttpResponse, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.text import slugify
from django.views.decorators.http import require_POST

from . import auth, credentials, exporters, ops, sync
from .models import ApiKey, AuditLog, Credential, Environment, IgnoredKey, Target, Variable


# --- decorators -----------------------------------------------------------

def _to_sign_in(request):
    """Straight to Microsoft once it is the only way in, so arriving from another
    Deft app needs no click; the sign-in page while there is still a choice."""
    if settings.SSO_ENABLED and not settings.KEYMAKER_ALLOW_CODE_LOGIN and not auth.key_login_allowed():
        url = reverse("openid_connect_login", args=["entra"])
    else:
        url = reverse("login" if auth.key_login_allowed() else "account_login")
    if request.method == "GET" and not request.headers.get("HX-Request") and request.path != "/":
        url += "?" + urlencode({"next": request.get_full_path()})
    return redirect(url)


def login_required(view):
    @functools.wraps(view)
    def wrapper(request, *args, **kwargs):
        user = auth.current_user(request)
        if not user:
            return _to_sign_in(request)
        request.appuser = user
        return view(request, *args, **kwargs)

    return wrapper


def admin_required(view):
    """May change what the view acts on.

    Shared environments and credentials: admins. A person's own environment or
    private credential: that person, whatever their role. Anything this user
    cannot see 404s in the lookup before this matters.
    """
    @functools.wraps(view)
    @login_required
    def wrapper(request, *args, **kwargs):
        user = request.appuser
        if "slug" in kwargs:
            env = _env(request, kwargs["slug"])
            allowed = env.owner_id == user.id if env.is_personal else user.is_admin
        elif "cred_id" in kwargs:
            cred = get_object_or_404(_creds(request), id=kwargs["cred_id"])
            allowed = cred.private_to_id == user.id if cred.private_to_id else user.is_admin
        else:
            allowed = user.is_admin or view.__name__ in _ANY_SIGNED_IN
        if not allowed:
            return HttpResponseForbidden("You can't change this.")
        return view(request, *args, **kwargs)

    return wrapper


# Views behind admin_required that act only on the person's own things.
_ANY_SIGNED_IN = {"credential_new"}


# --- what this person can see ----------------------------------------------
# Shared rows plus their own personal ones; never anyone else's. Everything the
# UI looks up goes through one of these (see the managers in vars/models.py).

def _envs(request):
    return Environment.all_objects.visible_to(request.appuser)


def _env(request, slug):
    return get_object_or_404(_envs(request), slug=slug)


def _vars(request):
    return Variable.all_objects.visible_to(request.appuser)


def _creds(request):
    return Credential.all_objects.visible_to(request.appuser)


def _nav_environments(request):
    """Active environments for the sidebar: the person's own first."""
    envs = list(_envs(request).filter(archived=False))
    return sorted(envs, key=lambda e: (not e.is_personal, e.name.lower()))


# --- auth views -----------------------------------------------------------

def login_view(request):
    """Email sign-in is allauth's (/accounts/login/). This page adds the
    transition key login while it is still allowed."""
    if auth.current_user(request):
        return redirect("home")
    if not auth.key_login_allowed():
        return redirect("account_login")

    if request.method == "POST":
        if auth.check_key(request.POST.get("key", "")):
            user = auth.get_shared_user()
            auth.login_appuser(request, user)
            AuditLog.record(actor=user.username, action="login")
            return redirect("home")
        messages.error(request, "Incorrect key.")
        return redirect("login")

    return render(
        request,
        "vars/login.html",
        {"key_required": bool(settings.KEYMAKER_KEY), "email_signin": bool(auth.admin_emails())},
    )


def logout_view(request):
    from django.contrib.auth import logout as django_logout

    auth.logout_appuser(request)
    django_logout(request)
    return redirect("login")


# --- main UI --------------------------------------------------------------

@login_required
def home(request):
    envs = _nav_environments(request)
    first = envs[0] if envs else None
    if first:
        return redirect("environment_detail", slug=first.slug)
    return render(request, "vars/home.html", {"environments": envs, "user": request.appuser})


def _env_target(env, ident):
    """Resolve a target id/label for UI views; None for all-targets/blank."""
    if not ident:
        return None
    return env.targets.filter(id=ident).first() if str(ident).isdigit() else \
        env.targets.filter(label=ident).first()


@login_required
def environment_detail(request, slug):
    env = _env(request, slug)
    # Optional: scope the variable table to one target's resolved view (?target=<id>).
    view_target = _env_target(env, request.GET.get("target"))
    # Sync status: what each key actually looks like on the boxes it belongs on.
    # With no target selected this rolls up across every checkable target; with
    # one selected it narrows to that box's exact state.
    targets, variables, checks, adoptions = ops.sync_state(env, view_target)
    return render(
        request,
        "vars/environment_detail.html",
        {
            "environments": _nav_environments(request),
            "env": env,
            "variables": variables,
            "targets": targets,
            "view_target": view_target,        # None = show all; else scope table to this target
            "archived": env.variables.filter(archived=True),
            "user": request.appuser,
            "managed_keys": settings.KEYMAKER_MANAGED_KEYS,
            "target_rows": ops.target_rows(env, checks),   # per-box check status
            "pushable_n": sum(len(v.pushable) for v in variables),
            "adoptions": adoptions,            # on the box, not in DeftKeys — triage
            "ignored": sync.ignored_rows(env, view_target=view_target),
            "summary": sync.summarize(variables, adoptions, checks, targets),
            "stale_after_hours": int(sync.STALE_AFTER.total_seconds() // 3600),
        },
    )


# --- sync actions (check / adopt / ignore / push) --------------------------
# Thin wrappers: the work is in vars/ops.py, shared with the MCP server. These
# only translate a result into flash messages and send the user back to the page
# they were on.

def _back_to_env(env, view_target):
    url = f"/environments/{env.slug}/"
    return redirect(f"{url}?target={view_target.id}" if view_target else url)


def _actor(request):
    return getattr(request.appuser, "username", "") or "user"


def _names(items, limit=8):
    items = sorted(items)
    return ", ".join(items[:limit]) + ("…" if len(items) > limit else "")


@login_required
@require_POST
def environment_check(request, slug):
    """Compare this environment's boxes to DeftKeys now (one target, or all)."""
    env = _env(request, slug)
    view_target = _env_target(env, request.POST.get("view_target"))
    target = _env_target(env, request.POST.get("target"))
    try:
        r = ops.check(env, f"drift-ui:{_actor(request)}", target=target)
    except ops.OpError as exc:
        messages.info(request, str(exc))
        return _back_to_env(env, view_target)
    if r["checked"]:
        messages.success(request, f"Checked {_names(r['checked'])}.")
    for e in r["errors"]:
        messages.error(request, f"Couldn't check {e}")
    if r["not_reached"]:
        messages.info(request, f"{r['not_reached']} target(s) not reached in time — check again to finish.")
    return _back_to_env(env, view_target)


@admin_required
@require_POST
def variables_adopt(request, slug):
    env = _env(request, slug)
    view_target = _env_target(env, request.POST.get("view_target"))
    r = ops.adopt(env, _actor(request), keys=request.POST.getlist("key"),
                  view_target=view_target, all_keys=request.POST.get("all") == "1")
    if r["adopted"]:
        per_box = sorted({a["key"] for a in r["adopted"] if a["scope"] != "all targets"})
        messages.success(request, f"Stored {len({a['key'] for a in r['adopted']})} key(s) in DeftKeys: "
                                  + _names({a["key"] for a in r["adopted"]}))
        if per_box and len(env.targets.all()) > 1:
            messages.info(request, f"{len(per_box)} kept as per-box overrides because the boxes "
                                   f"don't share one value: {_names(per_box)}")
    elif not r["errors"]:
        messages.error(request, "Nothing to adopt — those keys are no longer reported on a box.")
    for e in r["errors"]:
        messages.error(request, f"Couldn't read {e}")
    if r["gone_from_box"]:
        messages.warning(request, "No longer set on the box (skipped): " + _names(r["gone_from_box"]))
    for e in r["recheck_errors"]:
        messages.warning(request, f"Re-check failed — {e} (status below may be stale)")
    return _back_to_env(env, view_target)


@admin_required
@require_POST
def variables_ignore(request, slug):
    env = _env(request, slug)
    view_target = _env_target(env, request.POST.get("view_target"))
    r = ops.ignore(env, _actor(request), request.POST.getlist("key"),
                   reason=(request.POST.get("reason") or "").strip(), view_target=view_target)
    if r["ignored"]:
        messages.success(request, f"Ignoring {len(r['ignored'])} key(s) on {r['scope']} — "
                                  "they stay on the box and stop being reported.")
    return _back_to_env(env, view_target)


@admin_required
@require_POST
def variables_unignore(request, slug, ignored_id):
    env = _env(request, slug)
    row = get_object_or_404(IgnoredKey, id=ignored_id, environment=env)
    r = ops.unignore(env, _actor(request), row)
    messages.success(request, f"{r['key']} will be reported again on {r['scope']}.")
    return _back_to_env(env, _env_target(env, request.POST.get("view_target")))


@admin_required
@require_POST
def variables_push(request, slug):
    env = _env(request, slug)
    view_target = _env_target(env, request.POST.get("view_target"))
    r = ops.push(env, _actor(request), keys=request.POST.getlist("key"),
                 view_target=view_target,
                 only_target=_env_target(env, request.POST.get("target")),
                 all_flagged=request.POST.get("all") == "1")
    sent = sum(len(k) for k in r["pushed"].values())
    if sent:
        messages.success(request, f"Sent {sent} value(s) to {_names(r['pushed'])}. "
                                  "Set with --no-restart — the app picks them up on its next restart or deploy.")
    elif not r["errors"]:
        messages.info(request, "Nothing to send — those keys already match the box.")
    for e in r["errors"]:
        messages.error(request, f"Push failed — {e}")
    for e in r["recheck_errors"]:
        messages.warning(request, f"Re-check failed — {e} (status below may be stale)")
    return _back_to_env(env, view_target)


@login_required
def environment_download(request, slug):
    """Download the environment's resolved variables as a .env file (logged)."""
    env = _env(request, slug)
    include_managed = request.GET.get("include_managed") == "1"
    target = _env_target(env, request.GET.get("target"))
    body = exporters.render_dotenv(env, target=target, include_managed=include_managed)
    count = body.count("\n") if body.strip() else 0
    suffix = f"-{target.label}" if target else ""
    AuditLog.record(
        actor=request.appuser.username, action="download", environment=env.slug,
        detail=f"{count} vars{' incl. managed' if include_managed else ''}"
               + (f" for {target.label}" if target else ""),
    )
    resp = HttpResponse(body, content_type="text/plain; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="{env.slug}{suffix}.env"'
    return resp


@login_required
def variable_reveal(request, slug, var_id):
    """Return the decrypted value for a single secret (logged)."""
    env = _env(request, slug)
    var = get_object_or_404(Variable, id=var_id, environment=env)
    AuditLog.record(
        actor=request.appuser.username, action="reveal", environment=env.slug, key=var.key
    )
    return HttpResponse(var.value)


@admin_required
@require_POST
def variable_save(request, slug):
    env = _env(request, slug)
    var_id = request.POST.get("id")
    key = (request.POST.get("key") or "").strip()
    value = request.POST.get("value", "")
    is_secret = request.POST.get("is_secret") == "on"
    if not key:
        return HttpResponse("Key is required", status=400)

    if var_id:
        var = get_object_or_404(Variable, id=var_id, environment=env)
        action = "update"
    else:
        var = Variable(environment=env, key=key)
        action = "create"

    if var.is_managed:
        return HttpResponse("Managed variables are read-only", status=400)

    var.key = key
    var.is_secret = is_secret
    var.target = _env_target(env, request.POST.get("target"))  # blank = all targets
    var.label = (request.POST.get("label") or "").strip()[:80]
    var.set_value(value)
    var.updated_by = request.appuser.username
    var.save()
    env.bump_revision()
    AuditLog.record(
        actor=request.appuser.username,
        action=action,
        environment=env.slug,
        key=key,
        detail=("(secret)" if is_secret else value[:120]) + f" [{var.scope_label}]",
    )
    return _render_var_rows(request, env)


@admin_required
@require_POST
def variable_archive(request, slug, var_id):
    """Soft-delete: archive a variable with a reason (never hard-delete)."""
    env = _env(request, slug)
    var = get_object_or_404(Variable, id=var_id, environment=env, archived=False)
    if var.is_managed:
        return HttpResponse("Managed variables are read-only", status=400)
    reason = (request.POST.get("reason") or "").strip()
    var.archive(by=request.appuser.username, reason=reason)
    env.bump_revision()
    AuditLog.record(
        actor=request.appuser.username, action="archive", environment=env.slug,
        key=var.key, detail=reason or "(no reason given)",
    )
    return redirect("environment_detail", slug=env.slug)


@admin_required
@require_POST
def variable_restore(request, slug, var_id):
    """Un-archive a variable, unless an active one now holds that key."""
    env = _env(request, slug)
    var = get_object_or_404(Variable, id=var_id, environment=env, archived=True)
    if env.active_vars().filter(key=var.key, target=var.target).exists():
        messages.error(
            request,
            f"Can't restore {var.key} [{var.scope_label}]: an active variable already uses that key/scope.",
        )
        return redirect("environment_detail", slug=env.slug)
    var.restore()
    env.bump_revision()
    AuditLog.record(
        actor=request.appuser.username, action="restore", environment=env.slug, key=var.key
    )
    return redirect("environment_detail", slug=env.slug)


def _render_var_rows(request, env):
    """Re-render the table body for an HTMX swap, with sync status intact — the
    rows carry a Status column, so handing them back un-annotated would blank it
    out after every save."""
    view_target = _env_target(env, request.POST.get("view_target"))
    _, variables, _, _ = ops.sync_state(env, view_target)
    return render(
        request,
        "vars/_variable_rows.html",
        {"env": env, "variables": variables, "user": request.appuser,
         "view_target": view_target},
    )


@admin_required
@require_POST
def environment_create(request):
    name = (request.POST.get("name") or "").strip()
    if not name:
        messages.error(request, "Name is required")
        return redirect("home")
    slug = slugify(request.POST.get("slug") or name)
    kind = request.POST.get("kind") or Environment.KIND_SHARED
    if (kind == Environment.KIND_PERSONAL or slug.startswith(Environment.PERSONAL_SLUG_PREFIX)
            or Environment.all_objects.filter(slug=slug, owner__isnull=False).exists()):
        messages.error(request, "That name is reserved for personal environments.")
        return redirect("home")
    env, created = Environment.objects.get_or_create(
        slug=slug,
        defaults={"name": name, "kind": kind, "description": request.POST.get("description", "")},
    )
    if created:
        AuditLog.record(actor=request.appuser.username, action="env_create", environment=slug)
    return redirect("environment_detail", slug=env.slug)


@admin_required
@require_POST
def environment_archive(request, slug):
    """Soft-hide an environment (restorable)."""
    env = _env(request, slug)
    env.archived = True
    env.archived_at = timezone.now()
    env.archived_by = request.appuser.username
    env.save(update_fields=["archived", "archived_at", "archived_by"])
    AuditLog.record(actor=request.appuser.username, action="env_archive", environment=slug)
    messages.success(request, f"Archived environment {env.name} (restorable).")
    first = next(iter(_nav_environments(request)), None)
    return redirect("environment_detail", slug=first.slug) if first else redirect("home")


@admin_required
@require_POST
def environment_restore(request, slug):
    env = _env(request, slug)
    env.archived = False
    env.archived_at = None
    env.archived_by = ""
    env.save(update_fields=["archived", "archived_at", "archived_by"])
    AuditLog.record(actor=request.appuser.username, action="env_restore", environment=slug)
    return redirect("environment_detail", slug=env.slug)


@admin_required
@require_POST
def environment_delete(request, slug):
    """Hard delete — removes the environment and all its targets/variables."""
    env = _env(request, slug)
    name, nv, nt = env.name, env.variables.count(), env.targets.count()
    env.delete()
    AuditLog.record(actor=request.appuser.username, action="env_delete", environment=slug,
                    detail=f"{name} (+{nv} vars, {nt} targets)")
    messages.success(request, f"Permanently deleted {name} ({nv} variables, {nt} targets).")
    first = next(iter(_nav_environments(request)), None)
    return redirect("environment_detail", slug=first.slug) if first else redirect("home")


@admin_required
@require_POST
def target_save(request, slug):
    """Create a target, or update it when an id is supplied."""
    env = _env(request, slug)
    fields = {
        "label": request.POST.get("label", "").strip() or "target",
        "host": request.POST.get("host", "").strip(),
        "dokku_app": request.POST.get("dokku_app", "").strip(),
        "domain": request.POST.get("domain", "").strip(),
        "local_only": request.POST.get("local_only") == "on",
    }
    target_id = request.POST.get("id")
    if target_id:
        target = get_object_or_404(Target, id=target_id, environment=env)
        for k, v in fields.items():
            setattr(target, k, v)
        target.save()
        action = "target_update"
    else:
        target = Target.objects.create(environment=env, **fields)
        action = "target_add"
    AuditLog.record(actor=request.appuser.username, action=action, environment=slug,
                    detail=target.label)
    return redirect("environment_detail", slug=env.slug)


@admin_required
@require_POST
def target_delete(request, slug, target_id):
    """Delete a target. Its target-specific variable overrides go with it
    (CASCADE); all-targets base values are unaffected."""
    env = _env(request, slug)
    target = get_object_or_404(Target, id=target_id, environment=env)
    label = target.label
    n_overrides = target.variables.count()
    target.delete()
    env.bump_revision()
    AuditLog.record(
        actor=request.appuser.username, action="target_delete", environment=slug,
        detail=f"{label} (+{n_overrides} override(s))",
    )
    messages.success(request, f"Deleted target {label} and {n_overrides} override(s).")
    return redirect("environment_detail", slug=env.slug)


# --- compare matrix -------------------------------------------------------

@login_required
def compare(request):
    all_envs = list(_nav_environments(request))
    selected_slugs = request.GET.getlist("env")
    selected = [e for e in all_envs if e.slug in selected_slugs]
    if not selected:
        selected = all_envs[:2]

    # Build matrix: union of keys (rows) x selected envs (columns).
    var_map = {}  # key -> {env_slug: Variable}
    for env in selected:
        for var in env.active_vars():
            var_map.setdefault(var.key, {})[env.slug] = var

    rows = []
    for key in sorted(var_map):
        cells = []
        present_values = []
        for env in selected:
            var = var_map[key].get(env.slug)
            if var is not None:
                present_values.append(var.value if not var.is_secret else f"\x00secret:{var.id}")
            cells.append({"env": env, "var": var})
        # A row "differs" if any selected env is missing the key, or values aren't all equal.
        differs = len(present_values) != len(selected) or len(set(present_values)) > 1
        rows.append({"key": key, "cells": cells, "differs": differs})

    return render(
        request,
        "vars/compare.html",
        {
            "environments": all_envs,
            "selected": selected,
            "selected_slugs": [e.slug for e in selected],
            "rows": rows,
            "user": request.appuser,
        },
    )


# --- cleanup (suspected-unused) -------------------------------------------

@login_required
def cleanup(request):
    """List all suspected-unused variables across environments for review."""
    flagged = (
        Variable.objects.filter(suspected_unused=True, archived=False)
        .select_related("environment")
        .order_by("environment__name", "key")
    )
    return render(
        request,
        "vars/cleanup.html",
        {"environments": _nav_environments(request), "flagged": flagged, "user": request.appuser},
    )


@admin_required
@require_POST
def cleanup_archive(request, var_id):
    """Archive a flagged variable from the cleanup view (soft delete, restorable)."""
    var = get_object_or_404(Variable.objects, id=var_id, archived=False)
    if var.is_managed:
        messages.error(request, f"{var.key} is managed and can't be archived here.")
        return redirect("cleanup")
    env, key = var.environment, var.key
    reason = (request.POST.get("reason") or "").strip() or "pruned via cleanup (unused)"
    var.archive(by=request.appuser.username, reason=reason)
    env.bump_revision()
    AuditLog.record(
        actor=request.appuser.username, action="archive", environment=env.slug,
        key=key, detail=reason,
    )
    messages.success(request, f"Archived {key} from {env.name} (restorable on the env page).")
    return redirect("cleanup")


# --- checks (drift) -------------------------------------------------------

@login_required
def checks(request):
    """The fleet-wide Checks page is gone: a check belongs to the environment it
    checks, so it runs from that environment's page. Old links land on home."""
    return redirect("home")


# --- audit ----------------------------------------------------------------

@login_required
def audit_log(request):
    # Someone else's personal activity (even key names) is theirs alone.
    own = f"{Environment.PERSONAL_SLUG_PREFIX}{request.appuser.pk}"
    logs = (AuditLog.objects.exclude(environment__startswith=Environment.PERSONAL_SLUG_PREFIX)
            | AuditLog.objects.filter(environment=own)).order_by("-created_at")[:300]
    return render(
        request,
        "vars/audit.html",
        {"environments": _nav_environments(request), "logs": logs, "user": request.appuser},
    )


# --- a person's own things --------------------------------------------------

@login_required
def my_tokens(request):
    """Your private environment, created the first time you open it."""
    if request.appuser.username == auth.SHARED_USERNAME:
        messages.info(request, "Sign in with your email to keep personal tokens.")
        return redirect("home")
    env = Environment.personal_for(request.appuser)
    return redirect("environment_detail", slug=env.slug)


@login_required
def api_keys(request):
    """Keys that act as you (for Claude Code's MCP connection, scripts)."""
    user = request.appuser
    if user.username == auth.SHARED_USERNAME:
        messages.info(request, "Sign in with your email to issue a personal key.")
        return redirect("home")
    new_key = None
    if request.method == "POST":
        name = (request.POST.get("name") or "").strip()[:80]
        if not name:
            messages.error(request, "Name the tool that will hold the key.")
        else:
            key = ApiKey(user=user, name=name)
            new_key = key.issue()
            key.save()
            AuditLog.record(actor=user.username, action="api_key_issue",
                            environment=f"{Environment.PERSONAL_SLUG_PREFIX}{user.pk}",
                            detail=f"{name} ({key.key_prefix}…)")
    return render(request, "vars/api_keys.html", {
        "environments": _nav_environments(request), "user": user,
        "keys": user.api_keys.all(), "new_key": new_key,
        "mcp_url": settings.KEYMAKER_BASE_URL.rstrip("/") + "/mcp",
    })


@login_required
@require_POST
def api_key_revoke(request, key_id):
    key = get_object_or_404(ApiKey, id=key_id, user=request.appuser)
    key.active = False
    key.save(update_fields=["active"])
    AuditLog.record(actor=request.appuser.username, action="api_key_revoke",
                    environment=f"{Environment.PERSONAL_SLUG_PREFIX}{request.appuser.pk}",
                    detail=f"{key.name} ({key.key_prefix}…)")
    messages.success(request, f"Revoked {key.name}.")
    return redirect("api_keys")


# --- credentials (expiry tracking) ----------------------------------------
# Thin wrappers over vars/credentials.py, shared with the MCP server and the
# daily credential_alerts job.

def _credential_context(request, cred=None, form=None, prefill_var=None):
    today = timezone.localdate()
    linked = credentials.linked(cred) if cred else ([prefill_var] if prefill_var else [])
    if cred:
        copies = credentials.copies(cred)
    elif prefill_var:
        copies = [v for v in credentials.copies(value=prefill_var.value, owner=prefill_var.environment.owner) if v.id != prefill_var.id]
    else:
        copies = []
    linked_ids = {v.id for v in linked}
    return {
        "environments": _nav_environments(request), "user": request.appuser,
        "cred": cred, "form": form or {}, "today": today,
        "status": credentials.status(cred, today) if cred else None,
        "when": credentials.when_text(cred, today) if cred else "",
        "providers": credentials.PROVIDERS,
        "linked": linked, "copies": copies, "prefill_var": prefill_var,
        "var_refs": [credentials.var_ref(v) for v in
                     _vars(request).filter(archived=False, is_managed=False, environment__archived=False)
                     .select_related("environment", "target").order_by("environment__slug", "key")
                     if v.id not in linked_ids],
        "suggested_expiry": (today + timedelta(days=cred.lifetime_days)).isoformat()
                            if cred and cred.lifetime_days else "",
    }


@login_required
def credential_list(request):
    today = timezone.localdate()
    show_archived = request.GET.get("archived") == "1"
    rows = []
    for c in _creds(request).filter(archived=show_archived).prefetch_related("variables"):
        rows.append({"cred": c, "status": credentials.status(c, today),
                     "when": credentials.when_text(c, today),
                     "provider": credentials.PROVIDERS.get(c.provider, {}).get("label", ""),
                     "n_vars": sum(1 for v in c.variables.all() if not v.archived)})
    return render(request, "vars/credentials.html", {
        "environments": _nav_environments(request), "user": request.appuser, "rows": rows,
        "show_archived": show_archived,
        "untracked": [] if show_archived else credentials.untracked(user=request.appuser),
        "slack_configured": bool(settings.KEYMAKER_SLACK_WEBHOOK_URL
                                 or (settings.KEYMAKER_SLACK_BOT_TOKEN and settings.KEYMAKER_SLACK_CHANNEL)),
    })


@admin_required
def credential_new(request):
    if request.method == "POST":
        try:
            # The first linked variable is the token itself: fills kind and rotate link if unset.
            link_ids = [i for i in request.POST.getlist("link_var") if i.isdigit()]
            first = _vars(request).filter(id__in=link_ids[:1], archived=False).first()
            # Private when it tracks one of your own tokens, when you ask, or
            # when you can't create shared ones.
            private = (not request.appuser.is_admin or request.POST.get("private") == "on"
                       or (first is not None and first.environment.is_personal))
            cred = credentials.save(_actor(request), {**request.POST.dict(), "_detect_from": first},
                                    private_to=request.appuser if private else None)
        except credentials.CredentialError as exc:
            messages.error(request, str(exc))
            return render(request, "vars/credential_detail.html",
                          _credential_context(request, form=request.POST))
        credentials.link(cred, _actor(request), _vars(request).filter(id__in=link_ids, archived=False))
        messages.success(request, f"Tracking {cred.name} ({credentials.when_text(cred)}).")
        return redirect("credential_detail", cred_id=cred.id)

    prefill_var = None
    if (request.GET.get("var") or "").isdigit():
        prefill_var = (_vars(request).filter(id=request.GET["var"], archived=False)
                       .select_related("environment", "target").first())
    form = credentials.suggested_fields(prefill_var) if prefill_var else {}
    return render(request, "vars/credential_detail.html",
                  _credential_context(request, form=form, prefill_var=prefill_var))


@login_required
def credential_detail(request, cred_id):
    cred = get_object_or_404(_creds(request), id=cred_id)
    if request.method == "POST":
        mine = cred.private_to_id == request.appuser.id
        if not (mine or (cred.private_to_id is None and request.appuser.is_admin)):
            return HttpResponseForbidden("You can't change this.")
        try:
            credentials.save(_actor(request), request.POST, cred=cred)
            messages.success(request, f"Saved {cred.name}.")
        except credentials.CredentialError as exc:
            messages.error(request, str(exc))
        return redirect("credential_detail", cred_id=cred.id)
    form = {f: getattr(cred, f) for f in credentials.FIELDS}
    form.update(issued_on=cred.issued_on.isoformat() if cred.issued_on else "",
                expires_on=cred.expires_on.isoformat() if cred.expires_on else "",
                lifetime_days=cred.lifetime_days or "", warn_days=cred.warn_days)
    return render(request, "vars/credential_detail.html", _credential_context(request, cred, form))


@admin_required
@require_POST
def credential_link(request, cred_id):
    cred = get_object_or_404(_creds(request), id=cred_id)
    variables = list(_vars(request).filter(
        id__in=[i for i in request.POST.getlist("link_var") if i.isdigit()], archived=False))
    for ref in filter(None, (r.strip() for r in request.POST.get("ref", "").split(","))):
        try:
            variables.append(credentials.resolve_ref(ref, user=request.appuser))
        except credentials.CredentialError as exc:
            messages.error(request, str(exc))
    done = credentials.link(cred, _actor(request), variables)
    if done:
        messages.success(request, f"Linked {_names(done)}.")
    return redirect("credential_detail", cred_id=cred.id)


@admin_required
@require_POST
def credential_unlink(request, cred_id, var_id):
    cred = get_object_or_404(_creds(request), id=cred_id)
    credentials.unlink(cred, _actor(request), get_object_or_404(_vars(request), id=var_id))
    return redirect("credential_detail", cred_id=cred.id)


@admin_required
@require_POST
def credential_rotate(request, cred_id):
    cred = get_object_or_404(_creds(request), id=cred_id, archived=False)
    try:
        r = credentials.rotate(cred, _actor(request), value=request.POST.get("value") or None,
                               expires_on=request.POST.get("expires_on") or None,
                               push=request.POST.get("push") == "on")
    except credentials.CredentialError as exc:
        messages.error(request, str(exc))
        return redirect("credential_detail", cred_id=cred.id)
    msg = f"Rotated {cred.name}: next expiry {r['expires_on']}."
    if r["updated"]:
        msg += f" New value written to {_names(r['updated'])}."
    messages.success(request, msg)
    for box, keys in r["pushed"].items():
        messages.success(request, f"Sent {_names(keys)} to {box} (--no-restart).")
    for e in r["push_errors"]:
        messages.error(request, f"Couldn't push {e}")
    if r["also_update"]:
        messages.warning(request, f"Also update the copies outside DeftKeys: {r['also_update']}")
    return redirect("credential_detail", cred_id=cred.id)


@admin_required
@require_POST
def credential_archive(request, cred_id):
    cred = get_object_or_404(_creds(request), id=cred_id)
    if cred.archived:
        credentials.restore(cred, _actor(request))
        messages.success(request, f"Restored {cred.name}.")
    else:
        credentials.archive(cred, _actor(request))
        messages.success(request, f"Archived {cred.name}; it no longer alerts.")
    return redirect("credential_detail", cred_id=cred.id)
