"""allauth wiring for Keymaker's emailed-code sign-in (the DeftTrust pattern).

No signup form, ever. An address on ADMIN_EMAILS or MEMBER_EMAILS gets a Django
account the first time it asks for a code; any other address gets the same
"check your email" page and no email, so the form cannot be used to discover who
has access.
"""
from allauth.account.adapter import DefaultAccountAdapter
from allauth.account.forms import RequestLoginCodeForm as BaseRequestLoginCodeForm
from allauth.account.models import EmailAddress
from allauth.account.utils import filter_users_by_email
from django.contrib.auth.models import User

from .auth import role_for


def provision(email):
    """A passwordless Django account for an allowlisted address."""
    email = email.strip().lower()
    user, _ = User.objects.get_or_create(username=email, defaults={"email": email})
    user.email, user.is_active = email, True
    user.set_unusable_password()
    user.save()
    EmailAddress.objects.update_or_create(user=user, email=email,
                                          defaults={"verified": True, "primary": True})
    return user


class AccountAdapter(DefaultAccountAdapter):
    def is_open_for_signup(self, request):
        return False

    def send_mail(self, template_prefix, email, context):
        """The last gate before mail leaves: never to an address that may not
        sign in (a removed colleague whose account still exists)."""
        if role_for(email) is None:
            return
        super().send_mail(template_prefix, email, context)


class RequestLoginCodeForm(BaseRequestLoginCodeForm):
    def clean_email(self):
        email = self.cleaned_data.get("email")
        if email and role_for(email) and not filter_users_by_email(email):
            provision(email)
        return super().clean_email()
