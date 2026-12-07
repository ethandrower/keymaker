"""People sign in by emailed code; personal tokens are visible to their owner only.

Every boundary a personal token must not cross is tested from the outside, the
way a real caller would try it: another person, an admin, the shared machine
key over REST and over MCP, the audit page, the credential pages and alerts.
"""
import datetime as dt
import json
import re
from unittest import mock

from cryptography.fernet import Fernet
from django.core import mail
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone

from . import auth, credentials, crypto
from .models import ApiKey, AppUser, AuditLog, Credential, Environment, Variable

TEST_KEY = Fernet.generate_key().decode()
SHARED_KEY = "shared-machine-key"
ADMIN, MEMBER, OTHER = "boss@citemed.com", "dev@citemed.com", "other@citemed.com"
ATL = "ATATT3xFfGF0personal"


def _var(env, key, value):
    v = Variable(environment=env, key=key)
    v.set_value(value)
    v.save()
    return v


@override_settings(KEYMAKER_MASTER_KEYS=[TEST_KEY], KEYMAKER_KEY=SHARED_KEY,
                   ADMIN_EMAILS=[ADMIN], MEMBER_EMAILS=[MEMBER, OTHER], KEYMAKER_ALLOW_KEY_LOGIN=False,
                   EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
                   KEYMAKER_SLACK_WEBHOOK_URL="", KEYMAKER_SLACK_BOT_TOKEN="", KEYMAKER_SLACK_CHANNEL="",
                   STATICFILES_STORAGE="django.contrib.staticfiles.storage.StaticFilesStorage")
class AuthTestBase(TestCase):
    def setUp(self):
        crypto._fernet = None
        cache.clear()   # allauth rate limits live in the cache
        self.shared = Environment.objects.create(slug="staging", name="Staging")
        self.shared_var = _var(self.shared, "MAILGUN_KEY", "mg-secret")
        self.admin = auth.appuser_for_email(ADMIN)
        self.member = auth.appuser_for_email(MEMBER)
        self.other = auth.appuser_for_email(OTHER)
        self.mine = Environment.personal_for(self.member)
        self.my_token = _var(self.mine, "ATLASSIAN_API_TOKEN", ATL)

    def _as(self, user):
        session = self.client.session
        session[auth.SESSION_USER_KEY] = user.id
        session.save()

    def _key_for(self, user):
        k = ApiKey(user=user, name="test")
        raw = k.issue()
        k.save()
        return raw

    def _mcp(self, key, name, arguments=None):
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": name, "arguments": arguments or {}}}
        resp = self.client.post("/mcp", data=json.dumps(body), content_type="application/json",
                                HTTP_AUTHORIZATION=f"Bearer {key}")
        return resp


class EmailSignInTests(AuthTestBase):
    def _code_from_mail(self):
        self.assertEqual(len(mail.outbox), 1)
        body = mail.outbox[0].body
        match = re.search(r"^\s*([A-Z0-9]{4}-[A-Z0-9]{4})\s*$", body, re.M)
        self.assertIsNotNone(match, body)
        return match.group(1)

    def test_allowlisted_email_signs_in_with_the_emailed_code(self):
        resp = self.client.post("/accounts/login/code/", {"email": MEMBER})
        self.assertEqual(resp.status_code, 302)
        code = self._code_from_mail()
        resp = self.client.post("/accounts/login/code/confirm/", {"code": code})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.client.session[auth.SESSION_USER_KEY], self.member.id)
        self.assertEqual(self.client.get("/my-tokens").status_code, 302)
        page = self.client.get(f"/environments/{self.mine.slug}/")
        self.assertContains(page, "ATLASSIAN_API_TOKEN")

    def test_unknown_email_gets_no_mail_and_no_account(self):
        self.client.post("/accounts/login/code/", {"email": "stranger@gmail.com"})
        self.assertEqual(mail.outbox, [])
        from django.contrib.auth.models import User
        self.assertFalse(User.objects.filter(email="stranger@gmail.com").exists())

    def test_no_signup(self):
        resp = self.client.get("/accounts/signup/")
        self.assertNotContains(resp, 'name="password1"', status_code=resp.status_code)

    def test_key_login_off_once_admins_are_named(self):
        self.assertRedirects(self.client.get("/login"), "/accounts/login/", fetch_redirect_response=False)
        resp = self.client.post("/login", {"key": SHARED_KEY})
        self.assertNotIn(auth.SESSION_USER_KEY, self.client.session)
        self.assertEqual(resp.status_code, 302)

    def test_key_login_still_works_before_admins_are_named(self):
        with self.settings(ADMIN_EMAILS=[]):
            self.client.post("/login", {"key": SHARED_KEY})
            self.assertEqual(self.client.get("/compare/").status_code, 200)

    def test_removed_from_allowlist_is_signed_out(self):
        self._as(self.member)
        self.assertEqual(self.client.get("/compare/").status_code, 200)
        with self.settings(MEMBER_EMAILS=[OTHER]):
            self.assertEqual(self.client.get("/compare/").status_code, 302)

    def test_role_follows_the_allowlist(self):
        with self.settings(ADMIN_EMAILS=[ADMIN, MEMBER]):
            self._as(self.member)
            self.client.get("/compare/")
        self.member.refresh_from_db()
        self.assertTrue(self.member.is_admin)


class PersonalPrivacyTests(AuthTestBase):
    def test_owner_sees_and_edits_their_own_tokens(self):
        self._as(self.member)
        self.assertContains(self.client.get(f"/environments/{self.mine.slug}/"), "My Tokens")
        resp = self.client.post(f"/environments/{self.mine.slug}/variables/save",
                                {"key": "GH_PAT", "value": "x", "is_secret": "on"})
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(Variable.all_objects.filter(environment=self.mine, key="GH_PAT").exists())

    def test_other_people_and_admins_cannot_see_it(self):
        for user in (self.other, self.admin):
            self._as(user)
            self.assertEqual(self.client.get(f"/environments/{self.mine.slug}/").status_code, 404)
            self.assertEqual(self.client.get(
                f"/environments/{self.mine.slug}/variables/{self.my_token.id}/reveal").status_code, 404)
            self.assertEqual(self.client.get(f"/environments/{self.mine.slug}/download").status_code, 404)
            self.assertEqual(self.client.post(
                f"/environments/{self.mine.slug}/variables/save", {"key": "X", "value": "y"}).status_code, 404)
            for path in ("/compare/", "/cleanup/", "/credentials/", "/audit/"):
                self.assertNotContains(self.client.get(path), "ATLASSIAN_API_TOKEN")
            self.assertNotContains(self.client.get(f"/environments/{self.shared.slug}/"), self.mine.slug)

    def test_members_read_shared_but_cannot_change_it(self):
        self._as(self.member)
        self.assertEqual(self.client.get(f"/environments/{self.shared.slug}/").status_code, 200)
        self.assertEqual(self.client.post(f"/environments/{self.shared.slug}/variables/save",
                                          {"key": "X", "value": "y"}).status_code, 403)

    def test_shared_key_rest_cannot_reach_personal(self):
        h = {"HTTP_AUTHORIZATION": f"Bearer {SHARED_KEY}"}
        self.assertEqual(self.client.get(f"/api/v1/environments/{self.mine.slug}/variables", **h).status_code, 404)
        envs = self.client.get("/api/v1/environments", **h).json()
        self.assertNotIn(self.mine.slug, json.dumps(envs))
        self.assertNotIn(self.mine.slug, json.dumps(self.client.get("/api/v1/inventory", **h).json()))
        resp = self.client.post("/api/v1/environments", {"slug": f"personal-{self.other.pk}"},
                                format="json", **h)
        self.assertEqual(resp.status_code, 400)

    def test_shared_key_mcp_cannot_reach_personal(self):
        r = self._mcp(SHARED_KEY, "keymaker_get_variables", {"environment": self.mine.slug}).json()
        self.assertTrue(r["result"]["isError"])
        hits = self._mcp(SHARED_KEY, "keymaker_find_key", {"key": "ATLASSIAN"}).json()
        self.assertEqual(hits["result"]["structuredContent"]["count"], 0)
        envs = self._mcp(SHARED_KEY, "keymaker_list_environments").json()["result"]["structuredContent"]
        self.assertNotIn(self.mine.slug, json.dumps(envs))
        listed = self._mcp(SHARED_KEY, "keymaker_list_credentials").json()["result"]["structuredContent"]
        self.assertEqual(listed["untracked_tokens"], [])

    def test_audit_hides_other_peoples_personal_activity(self):
        AuditLog.record(actor=MEMBER, action="update", environment=self.mine.slug, key="SECRETLY_NAMED")
        self._as(self.other)
        self.assertNotContains(self.client.get("/audit/"), "SECRETLY_NAMED")
        self._as(self.member)
        self.assertContains(self.client.get("/audit/"), "SECRETLY_NAMED")


class PersonalApiKeyTests(AuthTestBase):
    def test_issue_once_and_revoke(self):
        self._as(self.member)
        page = self.client.post("/account/api-keys", {"name": "claude-code-laptop"})
        raw = re.search(r"(kmu_[\w-]+)", page.content.decode()).group(1)
        key = ApiKey.objects.get(user=self.member)
        self.assertNotIn(raw, key.key_digest)
        self.assertNotContains(self.client.get("/account/api-keys"), raw)
        self.assertEqual(self._mcp(raw, "keymaker_list_environments").status_code, 200)
        self.client.post(f"/account/api-keys/{key.id}/revoke")
        self.assertEqual(self._mcp(raw, "keymaker_list_environments").status_code, 401)

    def test_personal_key_reads_own_tokens_over_mcp(self):
        raw = self._key_for(self.member)
        r = self._mcp(raw, "keymaker_get_variables", {"environment": self.mine.slug}).json()
        self.assertEqual(r["result"]["structuredContent"]["variables"], {"ATLASSIAN_API_TOKEN": ATL})
        r = self._mcp(raw, "keymaker_set_variable",
                      {"environment": self.mine.slug, "key": "GH_PAT", "value": "ghp_x"}).json()
        self.assertFalse(r["result"].get("isError"), r)
        log = AuditLog.objects.filter(key="GH_PAT").first()
        self.assertIn(MEMBER, log.actor)

    def test_someone_elses_key_cannot_read_it(self):
        raw = self._key_for(self.other)
        r = self._mcp(raw, "keymaker_get_variables", {"environment": self.mine.slug}).json()
        self.assertTrue(r["result"]["isError"])

    def test_member_key_cannot_write_shared_but_admin_key_can(self):
        member = self._key_for(self.member)
        r = self._mcp(member, "keymaker_set_variable",
                      {"environment": "staging", "key": "X", "value": "y"}).json()
        self.assertTrue(r["result"]["isError"])
        r = self._mcp(member, "keymaker_get_variables", {"environment": "staging"}).json()
        self.assertIn("MAILGUN_KEY", r["result"]["structuredContent"]["variables"])
        admin = self._key_for(self.admin)
        r = self._mcp(admin, "keymaker_set_variable",
                      {"environment": "staging", "key": "X", "value": "y"}).json()
        self.assertFalse(r["result"].get("isError"), r)

    def test_rest_takes_admin_keys_only(self):
        self.assertEqual(self.client.get("/api/v1/environments", HTTP_AUTHORIZATION=f"Bearer {self._key_for(self.member)}").status_code, 401)
        self.assertEqual(self.client.get("/api/v1/environments", HTTP_AUTHORIZATION=f"Bearer {self._key_for(self.admin)}").status_code, 200)

    def test_key_dies_with_the_allowlist_entry(self):
        raw = self._key_for(self.member)
        with self.settings(MEMBER_EMAILS=[OTHER]):
            self.assertEqual(self._mcp(raw, "keymaker_list_environments").status_code, 401)


class AgentStoresMyTokensTests(AuthTestBase):
    """The whole point: Claude, holding your kmu_ key, stores your tokens."""

    def test_store_a_token_in_me_and_track_its_expiry(self):
        fresh = auth.appuser_for_email(ADMIN)        # never opened My Tokens in the UI
        raw = self._key_for(fresh)
        envs = self._mcp(raw, "keymaker_list_environments").json()["result"]["structuredContent"]
        mine = [e for e in envs["environments"] if e.get("alias") == "me"]
        self.assertEqual(len(mine), 1)
        r = self._mcp(raw, "keymaker_set_variable",
                      {"environment": "me", "key": "ATLASSIAN_API_TOKEN", "value": ATL}).json()
        self.assertFalse(r["result"].get("isError"), r)
        r = self._mcp(raw, "keymaker_save_credential",
                      {"link": ["me:ATLASSIAN_API_TOKEN"], "expires_on": "2027-03-01"}).json()
        data = r["result"]["structuredContent"]
        self.assertEqual(data["provider"], "atlassian_api_token")
        self.assertEqual(Credential.all_objects.get(id=data["id"]).private_to, fresh)
        r = self._mcp(raw, "keymaker_get_variables", {"environment": "me"}).json()
        self.assertEqual(r["result"]["structuredContent"]["variables"], {"ATLASSIAN_API_TOKEN": ATL})
        # ...and it stays invisible to everyone else.
        for key in (SHARED_KEY, self._key_for(self.member)):
            hits = self._mcp(key, "keymaker_find_key", {"key": "ATLASSIAN"}).json()
            refs = [m["environment"] for m in hits["result"]["structuredContent"]["matches"]]
            self.assertNotIn(Environment.personal_for(fresh).slug, refs)

    def test_shared_key_has_no_me(self):
        r = self._mcp(SHARED_KEY, "keymaker_set_variable",
                      {"environment": "me", "key": "X", "value": "y"}).json()
        self.assertTrue(r["result"]["isError"])
        self.assertIn("kmu_", r["result"]["content"][0]["text"])

    def test_issue_api_key_command(self):
        from io import StringIO

        from django.core.management import call_command
        from django.core.management.base import CommandError
        out = StringIO()
        call_command("issue_api_key", MEMBER, "claude-code-laptop", stdout=out)
        raw = out.getvalue().strip()
        self.assertTrue(raw.startswith("kmu_"))
        self.assertEqual(self._mcp(raw, "keymaker_list_environments").status_code, 200)
        with self.assertRaises(CommandError):
            call_command("issue_api_key", "stranger@gmail.com", "x", stdout=StringIO())


GATEWAY_TOKEN = "gw-secret-123"


@override_settings(KEYMAKER_MCP_TOKENS=f"deftmcp:{GATEWAY_TOKEN}")
class DeftMCPGatewayTests(AuthTestBase):
    """DeftKeys as a DeftMCP backend: gateway token + _meta principal = that person."""

    def _gw(self, method, params=None, principal=None, key=GATEWAY_TOKEN, path="/mcp/"):
        params = dict(params or {})
        if principal:
            params["_meta"] = {"deftmcp/principal": principal}
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        return self.client.post(path, data=json.dumps(body), content_type="application/json",
                                HTTP_AUTHORIZATION=f"Bearer {key}").json()

    def _call(self, name, args=None, **kw):
        return self._gw("tools/call", {"name": name, "arguments": args or {}}, **kw)["result"]

    def test_unauthenticated_get_is_401_on_both_urls(self):
        for path in ("/mcp/", "/mcp"):
            self.assertEqual(self.client.get(path).status_code, 401)

    def test_gateway_sees_unprefixed_tools_with_hints(self):
        tools = self._gw("tools/list")["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertIn("set_variable", names)
        self.assertFalse(any(n.startswith("keymaker_") for n in names))
        self.assertTrue(all("readOnlyHint" in t["annotations"] for t in tools))
        # direct clients keep their names
        direct = self.client.post("/mcp", data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
                                  content_type="application/json", HTTP_AUTHORIZATION=f"Bearer {SHARED_KEY}")
        self.assertIn("keymaker_set_variable", {t["name"] for t in direct.json()["result"]["tools"]})

    def test_gateway_stores_my_token_as_me(self):
        r = self._call("set_variable", {"environment": "me", "key": "ATLASSIAN_API_TOKEN", "value": ATL},
                       principal=ADMIN)
        self.assertFalse(r.get("isError"), r)
        r = self._call("save_credential", {"link": ["me:ATLASSIAN_API_TOKEN"], "expires_on": "2027-03-01"},
                       principal=ADMIN)
        cred = Credential.all_objects.get(id=r["structuredContent"]["id"])
        self.assertEqual(cred.private_to, auth.appuser_for_email(ADMIN))
        self.assertTrue(AuditLog.objects.filter(actor__contains="(deftmcp)").exists())
        # another person through the same gateway cannot see it
        r = self._call("get_variables", {"environment": Environment.personal_for(auth.appuser_for_email(ADMIN)).slug},
                       principal=MEMBER)
        self.assertTrue(r["isError"])

    def test_no_principal_is_refused(self):
        r = self._call("list_environments")
        self.assertTrue(r["isError"])
        self.assertIn("named nobody", r["content"][0]["text"])

    def test_unlisted_principal_is_refused(self):
        r = self._call("list_environments", principal="stranger@gmail.com")
        self.assertTrue(r["isError"])

    def test_principal_ignored_on_other_keys(self):
        # A member's own key naming the admin still acts as the member.
        raw = self._key_for(self.member)
        r = self._gw("tools/call", {"name": "keymaker_create_environment",
                                    "arguments": {"slug": "sneaky", "name": "Sneaky"}},
                     principal=ADMIN, key=raw)["result"]
        self.assertTrue(r["isError"])
        self.assertFalse(Environment.all_objects.filter(slug="sneaky").exists())

    def test_push_is_refused_through_the_gateway(self):
        r = self._call("set_variable", {"environment": "me", "key": "X", "value": "y", "push": True},
                       principal=ADMIN)
        self.assertTrue(r["isError"])
        self.assertIn("DeftMCP", r["content"][0]["text"])


class PrivateCredentialTests(AuthTestBase):
    def test_tracking_a_personal_token_makes_a_private_credential(self):
        self._as(self.member)
        self.assertContains(self.client.get("/credentials/"), "Untracked Tokens")
        self.client.post("/credentials/new", {"name": "Mine", "expires_on": "2027-03-01",
                                              "link_var": [self.my_token.id]})
        cred = Credential.all_objects.get(name="Mine")
        self.assertEqual(cred.private_to, self.member)
        self.assertEqual(list(cred.variables.all()), [self.my_token])
        self.client = self.client_class()      # a different person's browser
        self._as(self.other)
        self.assertNotContains(self.client.get("/credentials/"), "Mine")
        self.assertEqual(self.client.get(f"/credentials/{cred.id}/").status_code, 404)
        self._as(self.admin)
        self.assertEqual(self.client.get(f"/credentials/{cred.id}/").status_code, 404)

    def test_personal_tokens_never_link_to_a_shared_credential(self):
        shared = Credential.objects.create(name="Shared one")
        self.assertEqual(credentials.link(shared, "x", [self.my_token, self.shared_var]),
                         ["staging:MAILGUN_KEY"])
        _var(self.shared, "ALSO_ATL", ATL)               # the same token, pasted into shared
        self.assertEqual([credentials.var_ref(v) for v in credentials.copies(shared)], [])
        mine = credentials.save("x", {"name": "Mine"}, private_to=self.member)
        credentials.link(mine, "x", [self.my_token])
        self.assertEqual(credentials.copies(mine), [])   # shared copy not offered to a private one

    def test_private_alerts_go_to_the_owner_by_email_not_slack(self):
        mine = credentials.save("x", {"name": "My Atlassian",
                                      "expires_on": (timezone.localdate() + dt.timedelta(days=3)).isoformat()},
                                private_to=self.member)
        Credential.objects.create(name="Team token", expires_on=timezone.localdate() + dt.timedelta(days=3))
        with mock.patch.object(credentials, "post_to_slack", return_value=True) as slack:
            r = credentials.send_alerts()
        self.assertEqual(r["credentials"], ["Team token"])
        self.assertNotIn("My Atlassian", slack.call_args[0][0])
        self.assertEqual(r["emailed"], [MEMBER])
        self.assertEqual(mail.outbox[0].to, [MEMBER])
        self.assertIn("My Atlassian", mail.outbox[0].body)
        mine.refresh_from_db()
        self.assertEqual(mine.alerted_stage, "7d")

    def test_shared_key_mcp_does_not_see_private_credentials(self):
        credentials.save("x", {"name": "My Atlassian"}, private_to=self.member)
        listed = self._mcp(SHARED_KEY, "keymaker_list_credentials").json()["result"]["structuredContent"]
        self.assertNotIn("My Atlassian", json.dumps(listed))
