"""Microsoft sign-in through allauth's real flow, with only Microsoft's answers faked."""
import os
import subprocess
import sys
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from allauth.socialaccount.models import SocialAccount
from allauth.socialaccount.providers.oauth2.client import OAuth2Client
from allauth.socialaccount.providers.openid_connect.views import OpenIDConnectOAuth2Adapter
from django.conf import settings
from django.contrib.auth.models import User
from django.core import mail
from django.test import SimpleTestCase, override_settings

from . import auth
from .test_auth import ADMIN, MEMBER, SHARED_KEY, AuthTestBase

LOGIN = "/accounts/oidc/entra/login/"
CALLBACK = LOGIN + "callback/"
CONFIG = {"authorization_endpoint": "https://ms.example/authorize", "token_endpoint": "https://ms.example/token",
          "issuer": "https://ms.example/v2.0", "jwks_uri": "https://ms.example/keys"}
PROVIDERS = {"openid_connect": {"APPS": [{
    "provider_id": "entra", "name": "Microsoft", "client_id": "c", "secret": "s",
    "settings": {"server_url": "https://ms.example/v2.0", "fetch_userinfo": False, "oauth_pkce_enabled": True}}]}}


@override_settings(SSO_ENABLED=True, SOCIALACCOUNT_PROVIDERS=PROVIDERS, KEYMAKER_ALLOW_CODE_LOGIN=True)
class MicrosoftSignInTests(AuthTestBase):
    def setUp(self):
        super().setUp()
        self.claims = {}
        for patch in (
            mock.patch.object(OpenIDConnectOAuth2Adapter, "openid_config", CONFIG),
            mock.patch.object(OAuth2Client, "get_access_token",
                              lambda *a, **kw: {"access_token": "t", "id_token": "j", "token_type": "Bearer"}),
            mock.patch.object(OpenIDConnectOAuth2Adapter, "_decode_id_token", lambda *a: self.claims),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def _sign_in(self, start=LOGIN, sub="1", **claims):
        self.claims = {"sub": sub, **claims}
        sent = parse_qs(urlsplit(self.client.get(start).url).query)
        self.assertEqual(sent["code_challenge_method"], ["S256"])
        self.assertEqual(sent["redirect_uri"], ["http://testserver" + CALLBACK])
        return self.client.get(CALLBACK, {"code": "x", "state": sent["state"][0]})

    def test_signs_in_with_no_second_code_and_the_allowlist_role(self):
        resp = self._sign_in(preferred_username=ADMIN.upper())
        self.assertRedirects(resp, "/", fetch_redirect_response=False)
        self.assertEqual(mail.outbox, [])
        self.assertEqual(self.client.session[auth.SESSION_USER_KEY], self.admin.id)
        page = self.client.get("/compare/")
        self.assertContains(page, "· admin")
        self.assertContains(page, "data-deft-switcher")

    def test_member_lands_on_their_existing_account_and_tokens(self):
        self._sign_in(preferred_username=MEMBER)
        self.assertContains(self.client.get(f"/environments/{self.mine.slug}/"), "ATLASSIAN_API_TOKEN")
        self.assertNotContains(self.client.get("/compare/"), "· admin")

    def test_second_sign_in_uses_the_saved_link(self):
        for _ in range(2):
            self._sign_in(preferred_username=MEMBER)
            self.client.get("/logout")
            self.assertEqual(self.client.get("/compare/").status_code, 302)
        self.assertEqual((User.objects.count(), SocialAccount.objects.count()), (1, 1))

    def test_others_are_refused_and_no_account_is_made(self):
        for claims in (
            {"preferred_username": "stranger@citemed.com", "email": "stranger@citemed.com"},
            {"preferred_username": "guest@elsewhere.com", "email": ADMIN},   # a guest claiming the admin's mailbox
            {"email": ADMIN}, {"preferred_username": ADMIN.split("@")[0], "email": ADMIN}, {},
        ):
            with self.subTest(claims):
                self.assertContains(self._sign_in(**claims), "not on the DeftKeys access list", status_code=403)
                self.assertNotIn(auth.SESSION_USER_KEY, self.client.session)
        self.assertEqual((User.objects.count(), SocialAccount.objects.count()), (0, 0))

    def test_removed_person_is_signed_out_and_cannot_come_back(self):
        self._sign_in(preferred_username=MEMBER)
        with self.settings(MEMBER_EMAILS=[]):
            self.assertEqual(self.client.get("/compare/").status_code, 302)
            self.assertEqual(self.client.get("/accounts/login/").status_code, 200)   # not sent in circles
            self.assertEqual(self._sign_in(preferred_username=MEMBER).status_code, 403)

    def test_returns_to_the_page_asked_for(self):
        to = self.client.get("/compare/?x=1").url
        self.assertEqual(to, "/accounts/login/?next=%2Fcompare%2F%3Fx%3D1")
        self.assertContains(self.client.get(to), LOGIN + "?next=%2Fcompare%2F%3Fx%3D1")
        self.assertEqual(self._sign_in(LOGIN + "?next=/compare/%3Fx%3D1", preferred_username=MEMBER).url, "/compare/?x=1")

    def test_never_returns_to_another_site(self):
        self.assertEqual(self._sign_in(LOGIN + "?next=https://evil.example/", preferred_username=MEMBER).url, "/")

    def test_cancelled_sign_in_says_so(self):
        sent = parse_qs(urlsplit(self.client.get(LOGIN).url).query)
        resp = self.client.get(CALLBACK, {"error": "server_error", "state": sent["state"][0]})
        self.assertIn(b"Sign-In Did Not Finish", resp.content)

    def test_code_and_key_stay_as_the_fallback(self):
        with self.settings(KEYMAKER_ALLOW_KEY_LOGIN=True):
            page = self.client.get("/login")
            for text in ("Sign In With Microsoft", "Sign In With Email", 'type="password"'):
                self.assertContains(page, text)
        self.client.post("/accounts/login/code/", {"email": MEMBER})
        self.assertEqual(len(mail.outbox), 1)

    @override_settings(KEYMAKER_ALLOW_CODE_LOGIN=False)
    def test_microsoft_only(self):
        self.assertEqual(self.client.get("/compare/").url, LOGIN + "?next=%2Fcompare%2F")
        page = self.client.get("/accounts/login/")
        self.assertContains(page, "Sign In With Microsoft")
        self.assertNotContains(page, "Email Me a Code")
        self._sign_in(preferred_username=MEMBER)
        self.client.get("/logout")
        for path in ("/accounts/login/code/", "/accounts/password/reset/"):
            self.client.post(path, {"email": MEMBER})
        self.assertEqual(mail.outbox, [])
        self.client.post("/login", {"key": SHARED_KEY})
        self.assertNotIn(auth.SESSION_USER_KEY, self.client.session)


class SettingsTests(SimpleTestCase):
    def _start(self, **env):
        return subprocess.run([sys.executable, "-c", "import keymaker.settings"], capture_output=True, text=True,
                              cwd=settings.BASE_DIR, env={**os.environ, "MICROSOFT_CLIENT_ID": "c", "MICROSOFT_SECRET": "s", **env})

    def test_refuses_to_start_for_any_other_tenant(self):
        for tenant in ("", "common", "organizations"):
            self.assertIn("our own tenant", self._start(MICROSOFT_TENANT_ID=tenant).stderr)
        ok = self._start(MICROSOFT_TENANT_ID="11111111-2222-3333-4444-555555555555")
        self.assertEqual(ok.returncode, 0, ok.stderr)
