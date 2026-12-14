"""allauth wiring for DeftKeys: Microsoft sign-in, and the emailed code behind it.

No signup form, ever. An address on ADMIN_EMAILS or MEMBER_EMAILS gets a Django
account the first time it asks for a code; any other address gets the same
"check your email" page and no email, so the form cannot be used to discover who
has access.
"""
from allauth.account.adapter import DefaultAccountAdapter
from allauth.account.forms import RequestLoginCodeForm as BaseRequestLoginCodeForm
from allauth.account.models import EmailAddress
from allauth.account.utils import filter_users_by_email
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from django import forms
from django.conf import settings
from django.contrib.auth.models import User
from django.shortcuts import render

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
        if role_for(email) is None or not settings.KEYMAKER_ALLOW_CODE_LOGIN:
            return
        super().send_mail(template_prefix, email, context)


class RequestLoginCodeForm(BaseRequestLoginCodeForm):
    def clean_email(self):
        if not settings.KEYMAKER_ALLOW_CODE_LOGIN:
            raise forms.ValidationError("Sign in with Microsoft instead.")
        email = self.cleaned_data.get("email")
        if email and role_for(email) and not filter_users_by_email(email):
            provision(email)
        return super().clean_email()


def allowed_email(claims):
    """The allowlisted address a Microsoft identity stands for, or None.

    The sign-in name is set by our own Entra admin, so it decides. The mailbox
    address is only a fallback inside the same domain: a guest's mailbox address
    comes from outside and could claim to be anyone.
    """
    name = (claims.get("preferred_username") or "").strip().lower()
    mail = (claims.get("email") or "").strip().lower()
    if role_for(name):
        return name
    if "@" in name and mail.partition("@")[2] == name.partition("@")[2] and role_for(mail):
        return mail
    return None


class MicrosoftAdapter(DefaultSocialAccountAdapter):
    """Microsoft proves who someone is; the allowlists still decide whether they get in."""

    def is_open_for_signup(self, request, sociallogin):
        return False

    def pre_social_login(self, request, sociallogin):
        if sociallogin.is_existing:
            if role_for(sociallogin.user.email) is None:
                self._refuse(request)
            return
        # Entra never marks an address as verified, so allauth would not match on it.
        email = allowed_email(sociallogin.account.extra_data.get("id_token") or {})
        if email is None:
            self._refuse(request)
        sociallogin.connect(request, provision(email))

    def _refuse(self, request):
        raise ImmediateHttpResponse(render(request, "vars/no_access.html", status=403))
