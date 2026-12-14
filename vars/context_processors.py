"""Template context shared across pages (the sidebar's archived-env section and
the count of credentials due for rotation in the top nav)."""
from django.conf import settings

from . import credentials
from .auth import current_user
from .models import Environment


def nav(request):
    user = current_user(request)
    if not user:
        return {"sso_enabled": settings.SSO_ENABLED,
                "allow_code_login": settings.KEYMAKER_ALLOW_CODE_LOGIN}
    return {"archived_environments": Environment.objects.filter(archived=True),
            "credentials_due": credentials.due_count(user)}
