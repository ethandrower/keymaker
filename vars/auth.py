"""Authentication for DeftKeys: people sign in with Microsoft; machines use keys.

**People.** Sign-in is the Deft platform's shared one, Microsoft Entra through
django-allauth, with an emailed one-time code as the fallback until
`KEYMAKER_ALLOW_CODE_LOGIN=0`. No passwords. Who may sign in is configuration,
not data: `ADMIN_EMAILS` (read and change shared environments) and
`MEMBER_EMAILS` (read shared environments). Either way each person gets a
private **My Tokens** environment nobody else can read. An empty allowlist
admits nobody; a misconfiguration should lock the door, not open it. The
allowlist is re-checked on every request, so removing an address ends that
person's sessions and disables their API keys at once.

**Machines.** The shared `KEYMAKER_KEY` still authenticates the sync and drift
clients and the existing agent connections, as a "team" principal that sees
shared environments only, never anyone's personal tokens. A person's own API
key (`kmu_…`, issued on the API Keys page) acts as that person instead.

**Transition.** Until `ADMIN_EMAILS` is set, the old paste-the-key login still
works, so deploying this cannot lock anyone out. Once it is set, key login is
off unless `KEYMAKER_ALLOW_KEY_LOGIN=1`.

The UI keeps its lightweight AppUser session (`request.appuser`); an allauth
sign-in is mapped onto it in `on_login` below.
"""
import hmac

from django.conf import settings
from django.contrib.auth import logout as django_logout
from django.utils import timezone
from rest_framework import authentication, exceptions

SESSION_USER_KEY = "appuser_id"
SHARED_USERNAME = "team"

ADMIN, MEMBER = "admin", "member"


# --- allowlists -----------------------------------------------------------

def _normalised(name):
    return {e.strip().lower() for e in getattr(settings, name, []) if e and e.strip()}


def admin_emails():
    return _normalised("ADMIN_EMAILS")


def member_emails():
    # Named on both lists = admin. Being listed twice never demotes anyone.
    return _normalised("MEMBER_EMAILS") - admin_emails()


def role_for(email):
    """ADMIN, MEMBER, or None (may not sign in)."""
    email = (email or "").strip().lower()
    if not email:
        return None
    if email in admin_emails():
        return ADMIN
    if email in member_emails():
        return MEMBER
    return None


def key_login_allowed():
    """The pre-allauth login (paste KEYMAKER_KEY) is a transition door only."""
    return bool(getattr(settings, "KEYMAKER_ALLOW_KEY_LOGIN", False)) or not admin_emails()


# --- the shared machine key -----------------------------------------------

def check_key(provided: str) -> bool:
    """Constant-time check against KEYMAKER_KEY.

    If no key is configured, access is allowed (passwordless local dev only;
    production must set KEYMAKER_KEY, since the same key guards the API).
    """
    expected = settings.KEYMAKER_KEY
    if not expected:
        return True
    return hmac.compare_digest((provided or "").encode(), expected.encode())


TEAM = "team"


def resolve_bearer(raw):
    """Who a bearer token is: (TEAM, None) for the shared key, (user, AppUser)
    for a personal key, or None."""
    from .models import ApiKey

    raw = (raw or "").strip()
    if raw.startswith(ApiKey.PREFIX):
        user = ApiKey.authenticate(raw)
        if user is not None:
            sync_role(user)
            return ("user", user)
        return None
    if settings.KEYMAKER_KEY and raw and check_key(raw):
        return (TEAM, None)
    if not settings.KEYMAKER_KEY:          # open local dev
        return (TEAM, None)
    return None


# --- AppUser sessions -----------------------------------------------------

def get_shared_user():
    """The shared account the transition key login signs in as."""
    from .models import AppUser

    user, _ = AppUser.objects.get_or_create(
        username=SHARED_USERNAME,
        defaults={"display_name": "CiteMed Engineering", "is_admin": True},
    )
    if not user.is_admin:
        user.is_admin = True
        user.save(update_fields=["is_admin"])
    return user


def appuser_for_email(email):
    from .models import AppUser

    email = email.strip().lower()
    user, _ = AppUser.objects.get_or_create(username=email, defaults={"email": email})
    sync_role(user)
    return user


def sync_role(user):
    """Bring is_admin in line with the allowlist (it can change on a deploy)."""
    want = role_for(user.email) == ADMIN
    if user.email and user.is_admin != want:
        user.is_admin = want
        user.save(update_fields=["is_admin"])


def login_appuser(request, appuser):
    appuser.last_login_at = timezone.now()
    appuser.save(update_fields=["last_login_at"])
    request.session[SESSION_USER_KEY] = appuser.id


def logout_appuser(request):
    request.session.pop(SESSION_USER_KEY, None)


def current_user(request):
    """The signed-in AppUser, or None. Email accounts are re-checked against
    the allowlist on every request; the shared "team" account exists only
    while key login is allowed."""
    from .models import AppUser

    uid = request.session.get(SESSION_USER_KEY)
    if not uid:
        return None
    user = AppUser.objects.filter(id=uid).first()
    if user is None:
        return None
    if user.username == SHARED_USERNAME:
        ok = key_login_allowed()
    else:
        ok = role_for(user.email) is not None
        if ok:
            sync_role(user)
    if not ok:
        # The Django session too, or allauth sees someone signed in and sends them in circles.
        django_logout(request)
        return None
    return user


def on_login(sender, request, user, **kwargs):
    """allauth's user_logged_in: map the Django user onto the UI's AppUser."""
    if role_for(user.email) is None:      # belt and braces: the adapter already refuses
        return
    login_appuser(request, appuser_for_email(user.email))


# --- DRF API auth ---------------------------------------------------------

class ApiIdentity:
    """The authenticated principal for API requests."""

    is_authenticated = True

    def __init__(self, user=None):
        self.user = user

    def __str__(self):
        return self.user.username if self.user else "api"


class KeymakerKeyAuthentication(authentication.BaseAuthentication):
    """`Authorization: Bearer <key>`: the shared key, or an admin's own key.

    The REST API only ever serves shared environments; personal tokens are
    reached through the UI or MCP with a personal key.
    """

    keyword = "Bearer"

    def authenticate(self, request):
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if not header.startswith(self.keyword + " "):
            return None
        who = resolve_bearer(header[len(self.keyword) + 1:])
        if who is None:
            raise exceptions.AuthenticationFailed("Invalid key")
        kind, user = who
        if kind == "user" and not user.is_admin:
            raise exceptions.AuthenticationFailed(
                "The REST API needs an admin's key; use MCP for your personal tokens.")
        return ApiIdentity(user), None

    def authenticate_header(self, request):
        # Makes DRF return 401 (not 403) when credentials are missing.
        return self.keyword
