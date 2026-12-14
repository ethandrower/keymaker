"""Django settings for the keymaker service."""
import os
from pathlib import Path

import dj_database_url

BASE_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name, default=False):
    return os.environ.get(name, "1" if default else "0").lower() in ("1", "true", "yes", "on")


def _env_list(name, default=""):
    raw = os.environ.get(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "dev-insecure-change-me")
DEBUG = _env_bool("DJANGO_DEBUG", default=False)
ALLOWED_HOSTS = _env_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1")

# --- keymaker-specific config ---
# Comma-separated Fernet keys. First is the primary (used for new writes); the rest
# are kept for decryption so keys can be rotated without downtime.
KEYMAKER_MASTER_KEYS = _env_list("KEYMAKER_MASTER_KEY")
# The single key: logs you into the UI AND authenticates API/agent requests
# (Authorization: Bearer <key>). Everyone who has it is an admin. Blank = open
# (passwordless local dev only — production MUST set it). Rotate by changing it.
KEYMAKER_KEY = os.environ.get("KEYMAKER_KEY", "")
# DeftMCP gateway tokens, "label:secret,..." (deft-hq MCP-CONTRACT). A call on one
# of these acts as the person the gateway names in _meta["deftmcp/principal"].
KEYMAKER_MCP_TOKENS = os.environ.get("KEYMAKER_MCP_TOKENS", "")
KEYMAKER_BASE_URL = os.environ.get("KEYMAKER_BASE_URL", "http://localhost:8000").rstrip("/")

# Keys that Dokku manages itself — never synced, flagged read-only in the UI.
KEYMAKER_MANAGED_KEYS = _env_list("KEYMAKER_MANAGED_KEYS", "DATABASE_URL,REDIS_URL")

# Credential expiry alerts (manage.py credential_alerts). An incoming webhook, or
# a bot token + channel. Unset = alerts show in the UI only.
KEYMAKER_SLACK_WEBHOOK_URL = os.environ.get("KEYMAKER_SLACK_WEBHOOK_URL", "")
KEYMAKER_SLACK_BOT_TOKEN = os.environ.get("KEYMAKER_SLACK_BOT_TOKEN", "")
KEYMAKER_SLACK_CHANNEL = os.environ.get("KEYMAKER_SLACK_CHANNEL", "")

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.sites",
    "django.contrib.staticfiles",
    "rest_framework",
    "vars",            # before allauth, so vars/templates/account/ overrides its pages
    "anymail",
    "allauth",
    "allauth.account",
    "allauth.socialaccount",
    "allauth.socialaccount.providers.openid_connect",
]

# --- people: emailed-code sign-in (the DeftTrust pattern; see vars/auth.py) ---
# Configuration, not data: adding an admin is a reviewed deploy, not a row. Empty
# = nobody signs in by email (and the transition key login stays on).
ADMIN_EMAILS = _env_list("ADMIN_EMAILS")
MEMBER_EMAILS = _env_list("MEMBER_EMAILS")
KEYMAKER_ALLOW_KEY_LOGIN = _env_bool("KEYMAKER_ALLOW_KEY_LOGIN", default=False)

SITE_ID = 1
AUTHENTICATION_BACKENDS = [
    "django.contrib.auth.backends.ModelBackend",
    "allauth.account.auth_backends.AuthenticationBackend",
]
ACCOUNT_ADAPTER = "vars.adapters.AccountAdapter"
ACCOUNT_FORMS = {"request_login_code": "vars.adapters.RequestLoginCodeForm"}
ACCOUNT_LOGIN_METHODS = {"email"}
ACCOUNT_SIGNUP_FIELDS = ["email*"]
ACCOUNT_EMAIL_VERIFICATION = "none"
ACCOUNT_LOGIN_BY_CODE_ENABLED = True
# Not True: that would ask for an emailed code after a Microsoft sign-in as well.
ACCOUNT_LOGIN_BY_CODE_REQUIRED = {"password"}
ACCOUNT_LOGIN_BY_CODE_TIMEOUT = 300
ACCOUNT_LOGIN_BY_CODE_MAX_ATTEMPTS = 3
# The code is short, so the number of guesses is what matters.
ACCOUNT_RATE_LIMITS = {"login_by_code": "3/m/key", "request_login_code": "3/m/key"}
ACCOUNT_PREVENT_ENUMERATION = True
ACCOUNT_EMAIL_UNKNOWN_ACCOUNTS = False
ACCOUNT_SESSION_REMEMBER = True
LOGIN_REDIRECT_URL = "/"

# --- Microsoft sign-in (Entra): the Deft platform's shared sign-in, with its 2FA ---
# The registration is shared by every Deft app; who gets in is still the two lists above.
SSO_ENABLED = bool(os.environ.get("MICROSOFT_CLIENT_ID"))
# Emailed codes stay as the fallback during the cutover. Once off, nothing here sends a
# code or a password reset, so the mailbox alone no longer opens DeftKeys.
KEYMAKER_ALLOW_CODE_LOGIN = _env_bool("KEYMAKER_ALLOW_CODE_LOGIN", default=True) or not SSO_ENABLED
SOCIALACCOUNT_ADAPTER = "vars.adapters.MicrosoftAdapter"
SOCIALACCOUNT_LOGIN_ON_GET = True
if SSO_ENABLED:
    _tenant = os.environ.get("MICROSOFT_TENANT_ID", "")
    # "common" or "organizations" would accept accounts from any company's directory.
    if _tenant.count("-") != 4 or not os.environ.get("MICROSOFT_SECRET"):
        raise RuntimeError("Microsoft sign-in needs MICROSOFT_SECRET and our own tenant's id in MICROSOFT_TENANT_ID.")
    SOCIALACCOUNT_PROVIDERS = {"openid_connect": {"APPS": [{
        "provider_id": "entra",
        "name": "Microsoft",
        "client_id": os.environ["MICROSOFT_CLIENT_ID"],
        "secret": os.environ["MICROSOFT_SECRET"],
        "settings": {
            "server_url": f"https://login.microsoftonline.com/{_tenant}/v2.0",
            "fetch_userinfo": False,
            "oauth_pkce_enabled": True,
        },
    }]}}
ACCOUNT_LOGOUT_REDIRECT_URL = "/login"

# Sessions: long and rolling, as on DeftTrust. The mailbox is the credential
# either way; re-asking every fortnight only teaches people to avoid the tool.
SESSION_COOKIE_AGE = int(os.environ.get("SESSION_COOKIE_AGE", 60 * 60 * 24 * 90))
SESSION_SAVE_EVERY_REQUEST = True
SESSION_EXPIRE_AT_BROWSER_CLOSE = False

# Mail: Mailgun over HTTP, the same credentials as the sibling apps. Console
# locally, so the sign-in code is readable in the runserver log.
MAILGUN_ACCESS_KEY = os.environ.get("MAILGUN_ACCESS_KEY", "")
MAILGUN_SERVER_NAME = os.environ.get("MAILGUN_SERVER_NAME", "")
ANYMAIL = {
    "MAILGUN_API_KEY": MAILGUN_ACCESS_KEY,
    "MAILGUN_SENDER_DOMAIN": MAILGUN_SERVER_NAME,
    "SEND_DEFAULTS": {"track_opens": False, "track_clicks": False},
}
EMAIL_BACKEND = ("anymail.backends.mailgun.EmailBackend" if MAILGUN_ACCESS_KEY
                 else os.environ.get("EMAIL_BACKEND", "django.core.mail.backends.console.EmailBackend"))
DEFAULT_FROM_EMAIL = os.environ.get("DEFAULT_FROM_EMAIL", "DeftKeys <noreply@notification.citemed.com>")
SERVER_EMAIL = DEFAULT_FROM_EMAIL

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "allauth.account.middleware.AccountMiddleware",
]

ROOT_URLCONF = "keymaker.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "vars.context_processors.nav",
            ],
        },
    },
]

WSGI_APPLICATION = "keymaker.wsgi.application"

DATABASES = {
    "default": dj_database_url.config(
        default=os.environ.get("DATABASE_URL", "sqlite:///" + str(BASE_DIR / "db.sqlite3")),
        conn_max_age=600,
    )
}

AUTH_PASSWORD_VALIDATORS = []

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_STORAGE = "whitenoise.storage.CompressedManifestStaticFilesStorage"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGIN_URL = "/login"

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "vars.auth.KeymakerKeyAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_RENDERER_CLASSES": [
        "rest_framework.renderers.JSONRenderer",
    ],
    # Don't let DRF hijack the ?format= query param — we use it for dotenv output.
    "URL_FORMAT_OVERRIDE": None,
    "UNAUTHENTICATED_USER": None,
}

# Behind Dokku/nginx TLS in production.
if not DEBUG:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    CSRF_TRUSTED_ORIGINS = [KEYMAKER_BASE_URL]
