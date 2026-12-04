"""Data model for the keymaker service."""
from django.db import models
from django.db.models import Q
from django.utils import timezone

from . import crypto


class AppUser(models.Model):
    """The signed-in UI principal. Today there is one shared account ("team")."""

    username = models.CharField(max_length=150, unique=True)
    display_name = models.CharField(max_length=255, blank=True)
    email = models.EmailField(blank=True)
    is_admin = models.BooleanField(default=False)
    created_at = models.DateTimeField(default=timezone.now)
    last_login_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return self.username


# --- personal vs shared ------------------------------------------------------
# A person's own tokens (their Atlassian API token, their GitHub PAT) live in an
# environment they own. Nobody else sees it: not other people, not admins, not
# the shared KEYMAKER_KEY the sync and drift clients use.
#
# The rule is enforced by the managers, and the safe direction is the default:
# `Model.objects` returns SHARED rows only, so every lookup written before
# personal environments existed (and any written carelessly after) cannot reach
# someone's personal token. Reaching personal rows takes an explicit
# `Model.all_objects.visible_to(user)`. `all_objects` is the default manager only
# so that related managers (env.variables) and FK access work unfiltered once an
# environment has already been authorised.


def _visible_q(user, owner_field):
    shared = Q(**{f"{owner_field}__isnull": True})
    if user is None or getattr(user, "pk", None) is None:
        return shared
    return shared | Q(**{owner_field: user})


class EnvironmentQuerySet(models.QuerySet):
    def visible_to(self, user):
        return self.filter(_visible_q(user, "owner"))

    def personal_of(self, user):
        return self.filter(owner=user)


class SharedEnvironmentManager(models.Manager.from_queryset(EnvironmentQuerySet)):
    def get_queryset(self):
        return super().get_queryset().filter(owner__isnull=True)


class VariableQuerySet(models.QuerySet):
    def visible_to(self, user):
        return self.filter(_visible_q(user, "environment__owner"))


class SharedVariableManager(models.Manager.from_queryset(VariableQuerySet)):
    def get_queryset(self):
        return super().get_queryset().filter(environment__owner__isnull=True)


class CredentialQuerySet(models.QuerySet):
    def visible_to(self, user):
        return self.filter(_visible_q(user, "private_to"))


class SharedCredentialManager(models.Manager.from_queryset(CredentialQuerySet)):
    def get_queryset(self):
        return super().get_queryset().filter(private_to__isnull=True)


class Environment(models.Model):
    """A named set of variables (e.g. staging, production, dev-ethan)."""

    KIND_SHARED = "shared"
    KIND_LOCAL = "local"
    KIND_PERSONAL = "personal"
    KIND_CHOICES = [(KIND_SHARED, "Shared server"), (KIND_LOCAL, "Local devs only"),
                    (KIND_PERSONAL, "Personal")]
    PERSONAL_SLUG_PREFIX = "personal-"

    all_objects = EnvironmentQuerySet.as_manager()
    objects = SharedEnvironmentManager()
    # Set = a person's private environment, visible to them alone.
    owner = models.ForeignKey("AppUser", null=True, blank=True, on_delete=models.CASCADE,
                              related_name="personal_environments")

    slug = models.SlugField(max_length=80, unique=True)
    name = models.CharField(max_length=120)
    description = models.TextField(blank=True)
    kind = models.CharField(max_length=16, choices=KIND_CHOICES, default=KIND_SHARED)
    # Bumped on every variable change — cheap change-detection for the sync client.
    revision = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)
    # Soft hide — archived envs drop out of the sidebar/list but are restorable.
    archived = models.BooleanField(default=False)
    archived_at = models.DateTimeField(null=True, blank=True)
    archived_by = models.CharField(max_length=150, blank=True)

    class Meta:
        ordering = ["name"]
        default_manager_name = "all_objects"

    def __str__(self):
        return self.name

    @property
    def is_personal(self):
        return self.owner_id is not None

    @classmethod
    def personal_for(cls, user):
        """The user's own environment, created on first use."""
        env, _ = cls.all_objects.get_or_create(
            owner=user, archived=False,
            defaults={"slug": f"{cls.PERSONAL_SLUG_PREFIX}{user.pk}", "name": "My Tokens",
                      "kind": cls.KIND_PERSONAL,
                      "description": "Private to you: no one else, and no shared key, can read it."})
        return env

    def bump_revision(self):
        Environment.objects.filter(pk=self.pk).update(
            revision=models.F("revision") + 1, updated_at=timezone.now()
        )
        self.refresh_from_db(fields=["revision"])

    def active_vars(self):
        """All live (non-archived) variables — what the UI variable table shows."""
        return self.variables.filter(archived=False)

    def resolved_for(self, target=None):
        """The effective key→Variable mapping for one target (or all-targets base).

        Base = variables scoped to all targets (target is NULL). If `target` is
        given, its target-specific variables override the base for matching keys.
        """
        resolved = {v.key: v for v in self.active_vars().filter(target__isnull=True)}
        if target is not None:
            for v in self.active_vars().filter(target=target):
                resolved[v.key] = v  # target-specific overrides the base
        return resolved


class Target(models.Model):
    """Where an environment runs — descriptive, and tells the sync client the Dokku app."""

    environment = models.ForeignKey(Environment, related_name="targets", on_delete=models.CASCADE)
    label = models.CharField(max_length=120)
    host = models.CharField(max_length=255, blank=True, help_text="IP or hostname; blank for local-only")
    dokku_app = models.CharField(max_length=120, blank=True, help_text="Dokku app name to sync to")
    domain = models.CharField(max_length=255, blank=True)
    local_only = models.BooleanField(default=False)

    def __str__(self):
        return f"{self.label} ({self.environment.slug})"


class Variable(models.Model):
    """A single key/value within an environment. Value is encrypted at rest."""

    all_objects = VariableQuerySet.as_manager()
    objects = SharedVariableManager()

    environment = models.ForeignKey(Environment, related_name="variables", on_delete=models.CASCADE)
    key = models.CharField(max_length=255)
    value_encrypted = models.BinaryField()
    is_secret = models.BooleanField(default=True, help_text="Masked in UI and audit log")
    is_managed = models.BooleanField(
        default=False, help_text="Managed externally (e.g. by Dokku); read-only, excluded from sync"
    )
    # Scope: which target this value applies to. NULL = all targets (the base value);
    # a target-specific row overrides the base for that one target.
    target = models.ForeignKey(
        Target, null=True, blank=True, on_delete=models.CASCADE, related_name="variables",
        help_text="Blank = applies to all targets; set = overrides the base for that target only",
    )
    # Free-text label for visually sectioning variables within an environment
    # (e.g. "Django app", "Mail", "Scraping"). Blank = unlabeled.
    label = models.CharField(max_length=80, blank=True)
    # The issued token this value is a copy of, when it is one we track for expiry.
    credential = models.ForeignKey(
        "Credential", null=True, blank=True, on_delete=models.SET_NULL, related_name="variables",
    )
    updated_by = models.CharField(max_length=150, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    # --- usage reconciliation (set by the keymaker scan client) ---
    last_seen_at = models.DateTimeField(
        null=True, blank=True, help_text="Last time a scan found this key referenced in code"
    )
    last_audit_at = models.DateTimeField(
        null=True, blank=True, help_text="Last time a scan checked this key"
    )
    suspected_unused = models.BooleanField(default=False)
    audit_note = models.CharField(max_length=400, blank=True)

    # --- soft delete (archive) — we never hard-delete; a human can restore ---
    archived = models.BooleanField(default=False)
    archived_at = models.DateTimeField(null=True, blank=True)
    archived_by = models.CharField(max_length=150, blank=True)
    archived_reason = models.CharField(max_length=400, blank=True)

    class Meta:
        ordering = ["label", "key"]
        default_manager_name = "all_objects"
        # One ACTIVE variable per (key, scope); archived rows may repeat. Two partial
        # constraints because NULL targets are "distinct" in a plain unique index.
        constraints = [
            models.UniqueConstraint(
                fields=["environment", "key"],
                condition=Q(archived=False, target__isnull=True),
                name="uniq_active_env_key_alltargets",
            ),
            models.UniqueConstraint(
                fields=["environment", "target", "key"],
                condition=Q(archived=False, target__isnull=False),
                name="uniq_active_env_target_key",
            ),
        ]

    def __str__(self):
        return f"{self.environment.slug}:{self.key}"

    @property
    def scope_label(self) -> str:
        return self.target.label if self.target_id else "All targets"

    @property
    def value(self) -> str:
        return crypto.decrypt(self.value_encrypted)

    def set_value(self, plaintext: str):
        self.value_encrypted = crypto.encrypt(plaintext)

    def archive(self, *, by, reason=""):
        self.archived = True
        self.archived_at = timezone.now()
        self.archived_by = by
        self.archived_reason = reason
        self.suspected_unused = False  # it's handled now
        self.save(update_fields=["archived", "archived_at", "archived_by",
                                 "archived_reason", "suspected_unused"])

    def restore(self):
        self.archived = False
        self.archived_at = None
        self.archived_by = ""
        self.archived_reason = ""
        self.save(update_fields=["archived", "archived_at", "archived_by", "archived_reason"])


class DriftCheck(models.Model):
    """A drift report from the keymaker-drift client: how a target's live config
    compares to what Keymaker holds. Stores key NAMES only, never values."""

    environment = models.ForeignKey(Environment, related_name="drift_checks", on_delete=models.CASCADE)
    target_label = models.CharField(max_length=120, blank=True)
    checked_at = models.DateTimeField(default=timezone.now)
    on_box_only = models.JSONField(default=list)        # set on the box, absent from Keymaker (new!)
    in_keymaker_only = models.JSONField(default=list)   # in Keymaker, missing on the box
    value_mismatch = models.JSONField(default=list)     # present both sides, different value
    dokku_managed = models.JSONField(default=list)      # Dokku-owned keys seen on the box (DOKKU_*, GIT_REV,
                                                        # DATABASE_URL…): surfaced for visibility, never synced
    in_sync = models.BooleanField(default=True)

    class Meta:
        ordering = ["-checked_at"]
        indexes = [models.Index(fields=["environment", "target_label", "-checked_at"])]

    @property
    def drift_count(self):
        return len(self.on_box_only) + len(self.in_keymaker_only) + len(self.value_mismatch)


class IgnoredKey(models.Model):
    """A key seen on a box that we have decided Keymaker should not own.

    Without this, every drift check re-reports the same deploy-injected keys
    (APP_VERSION, RELEASE_NOTES_LINK…) as "unadopted" forever, and the real
    signal drowns in noise somebody already triaged. Ignoring is a *decision*,
    so it records who made it and why, and it is always reversible.
    """

    environment = models.ForeignKey(Environment, related_name="ignored_keys", on_delete=models.CASCADE)
    key = models.CharField(max_length=255)
    # Blank = ignore this key on every target in the environment.
    target_label = models.CharField(max_length=120, blank=True)
    reason = models.CharField(max_length=400, blank=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["key"]
        constraints = [
            models.UniqueConstraint(
                fields=["environment", "key", "target_label"], name="uniq_ignored_key_scope"
            )
        ]

    def __str__(self):
        return f"{self.environment.slug}:{self.key}"

    @property
    def scope_label(self) -> str:
        return self.target_label or "All targets"


class Credential(models.Model):
    """An issued token or key that expires: the thing you have to go and rotate.

    One Atlassian API token is routinely pasted into several env vars, a
    Bitbucket pipeline and somebody's ~/.trinity/config.yaml. Expiry belongs to
    the token, not to each copy, so it is tracked once here. Copies Keymaker
    holds are linked as Variables; copies it doesn't hold are named in
    `used_in`. Stores no secret value of its own.
    """

    all_objects = CredentialQuerySet.as_manager()
    objects = SharedCredentialManager()

    name = models.CharField(max_length=160)
    # Set = a personal credential: shown to, and alerted to, this person only.
    private_to = models.ForeignKey("AppUser", null=True, blank=True, on_delete=models.CASCADE,
                                   related_name="private_credentials")
    provider = models.CharField(max_length=40, blank=True)   # key into credentials.PROVIDERS
    owner = models.CharField(max_length=150, blank=True, help_text="Whose account issued it")
    rotate_url = models.URLField(max_length=500, blank=True, help_text="Page where it is regenerated")
    scopes = models.TextField(blank=True, help_text="Scopes / permissions to tick when re-issuing")
    used_in = models.TextField(blank=True, help_text="Places outside Keymaker that hold a copy")
    notes = models.TextField(blank=True)
    issued_on = models.DateField(null=True, blank=True)
    expires_on = models.DateField(null=True, blank=True, help_text="Blank = does not expire")
    lifetime_days = models.PositiveIntegerField(
        null=True, blank=True, help_text="Lifetime of a re-issued token; pre-fills the next expiry")
    warn_days = models.PositiveIntegerField(default=14)
    # Which alert stage was last announced, so the daily job posts on change, not every day.
    alerted_stage = models.CharField(max_length=16, blank=True)
    alerted_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.CharField(max_length=150, blank=True)
    archived = models.BooleanField(default=False)
    archived_at = models.DateTimeField(null=True, blank=True)
    archived_by = models.CharField(max_length=150, blank=True)

    class Meta:
        ordering = [models.F("expires_on").asc(nulls_last=True), "name"]
        default_manager_name = "all_objects"

    def __str__(self):
        return self.name

    def days_left(self, today=None):
        if self.expires_on is None:
            return None
        return (self.expires_on - (today or timezone.localdate())).days


class ApiKey(models.Model):
    """A personal key for an agent or CLI (Claude Code's MCP connection) that
    acts as one person: it reads what they can read, including their own
    personal tokens, and nothing more. Only a digest is stored; the key is shown
    once when it is issued."""

    PREFIX = "kmu_"

    user = models.ForeignKey(AppUser, on_delete=models.CASCADE, related_name="api_keys")
    name = models.CharField(max_length=80, help_text="The tool holding it, e.g. claude-code-laptop")
    key_digest = models.CharField(max_length=64, editable=False, unique=True)
    key_prefix = models.CharField(max_length=12, editable=False)
    active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    last_used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.name} ({self.user})"

    @staticmethod
    def digest(key):
        import hashlib
        import hmac as _hmac

        from django.conf import settings
        return _hmac.new(settings.SECRET_KEY.encode(), key.encode(), hashlib.sha256).hexdigest()

    def issue(self):
        """Set a fresh key and return it. The caller shows it once."""
        import secrets

        key = self.PREFIX + secrets.token_urlsafe(32)
        self.key_digest = self.digest(key)
        self.key_prefix = key[:12]
        return key

    @classmethod
    def authenticate(cls, key):
        """The active key's owner, if they may still sign in; else None.

        Looked up by digest (a keyed hash, so the index reveals nothing), and
        the owner's allowlist entry is re-checked on every use: removing
        someone from ADMIN_EMAILS / MEMBER_EMAILS disables their keys too.
        """
        if not key or not key.startswith(cls.PREFIX):
            return None
        match = cls.objects.filter(key_digest=cls.digest(key), active=True).select_related("user").first()
        if match is None:
            return None
        from .auth import role_for
        if role_for(match.user.email) is None:
            return None
        now = timezone.now()
        if match.last_used_at is None or (now - match.last_used_at).total_seconds() > 60:
            cls.objects.filter(pk=match.pk).update(last_used_at=now)
        return match.user


class AuditLog(models.Model):
    """Append-only record of who changed what, when."""

    actor = models.CharField(max_length=200)
    action = models.CharField(max_length=80)
    environment = models.CharField(max_length=80, blank=True)
    key = models.CharField(max_length=255, blank=True)
    detail = models.CharField(max_length=500, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M} {self.actor} {self.action}"

    @classmethod
    def record(cls, *, actor, action, environment="", key="", detail=""):
        return cls.objects.create(
            actor=str(actor), action=action, environment=environment, key=key, detail=detail
        )
