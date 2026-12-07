"""Issue a personal API key from the server, for when the UI isn't to hand.

    dokku run keymaker python manage.py issue_api_key edrower@citemed.com claude-code-laptop

The person must be on ADMIN_EMAILS or MEMBER_EMAILS. The key is printed once on
stdout (and nothing else is), so it can be piped straight into a config file;
only its digest is stored. Revoke it on the API Keys page.
"""
from django.core.management.base import BaseCommand, CommandError

from vars import auth
from vars.models import ApiKey, AuditLog, Environment


class Command(BaseCommand):
    help = "Issue a personal kmu_ API key for an allowlisted person; prints it once."

    def add_arguments(self, parser):
        parser.add_argument("email")
        parser.add_argument("name", help="the tool that will hold it, e.g. claude-code-laptop")

    def handle(self, *args, **opts):
        email, name = opts["email"].strip().lower(), opts["name"].strip()[:80]
        if auth.role_for(email) is None:
            raise CommandError(f"{email} is not on ADMIN_EMAILS or MEMBER_EMAILS.")
        if not name:
            raise CommandError("name is required.")
        user = auth.appuser_for_email(email)
        Environment.personal_for(user)
        key = ApiKey(user=user, name=name)
        raw = key.issue()
        key.save()
        AuditLog.record(actor="manage.py", action="api_key_issue",
                        environment=f"{Environment.PERSONAL_SLUG_PREFIX}{user.pk}",
                        detail=f"{name} ({key.key_prefix}…) for {email}")
        self.stdout.write(raw)
