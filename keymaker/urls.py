from django.urls import include, path

from vars import views
from vars.api import urls as api_urls
from vars.mcp import mcp_endpoint

urlpatterns = [
    path("", views.home, name="home"),
    path("login", views.login_view, name="login"),
    path("logout", views.logout_view, name="logout"),

    path("environments/<slug:slug>/", views.environment_detail, name="environment_detail"),
    path("environments/<slug:slug>/download", views.environment_download, name="environment_download"),
    path("compare/", views.compare, name="compare"),
    path("cleanup/", views.cleanup, name="cleanup"),
    path("cleanup/<int:var_id>/archive", views.cleanup_archive, name="cleanup_archive"),

    # HTMX variable mutations (session-authed, admin only)
    path("environments/<slug:slug>/variables/save", views.variable_save, name="variable_save"),
    path("environments/<slug:slug>/variables/<int:var_id>/archive", views.variable_archive, name="variable_archive"),
    path("environments/<slug:slug>/variables/<int:var_id>/restore", views.variable_restore, name="variable_restore"),
    path("environments/<slug:slug>/variables/<int:var_id>/reveal", views.variable_reveal, name="variable_reveal"),

    # Sync actions against the boxes (admin): adopt on-box keys, ignore them, push ours out
    path("environments/<slug:slug>/sync/check", views.environment_check, name="environment_check"),
    path("environments/<slug:slug>/sync/adopt", views.variables_adopt, name="variables_adopt"),
    path("environments/<slug:slug>/sync/ignore", views.variables_ignore, name="variables_ignore"),
    path("environments/<slug:slug>/sync/ignore/<int:ignored_id>/undo",
         views.variables_unignore, name="variables_unignore"),
    path("environments/<slug:slug>/sync/push", views.variables_push, name="variables_push"),

    # Environment + target management (admin)
    path("environments/new", views.environment_create, name="environment_create"),
    path("environments/<slug:slug>/archive", views.environment_archive, name="environment_archive"),
    path("environments/<slug:slug>/restore", views.environment_restore, name="environment_restore"),
    path("environments/<slug:slug>/delete", views.environment_delete, name="environment_delete"),
    path("environments/<slug:slug>/targets/save", views.target_save, name="target_save"),
    path("environments/<slug:slug>/targets/<int:target_id>/delete", views.target_delete, name="target_delete"),

    # Credentials that expire (tokens tracked for rotation)
    path("credentials/", views.credential_list, name="credential_list"),
    path("credentials/new", views.credential_new, name="credential_new"),
    path("credentials/<int:cred_id>/", views.credential_detail, name="credential_detail"),
    path("credentials/<int:cred_id>/link", views.credential_link, name="credential_link"),
    path("credentials/<int:cred_id>/unlink/<int:var_id>", views.credential_unlink, name="credential_unlink"),
    path("credentials/<int:cred_id>/rotate", views.credential_rotate, name="credential_rotate"),
    path("credentials/<int:cred_id>/archive", views.credential_archive, name="credential_archive"),

    # Audit
    path("checks/", views.checks, name="checks"),
    path("audit/", views.audit_log, name="audit_log"),

    # People: emailed-code sign-in (allauth) and their own API keys
    path("accounts/", include("allauth.urls")),
    path("account/api-keys", views.api_keys, name="api_keys"),
    path("account/api-keys/<int:key_id>/revoke", views.api_key_revoke, name="api_key_revoke"),
    path("my-tokens", views.my_tokens, name="my_tokens"),

    # Agent/client API
    path("api/v1/", include(api_urls)),

    # MCP server (streamable HTTP transport) — same bearer key as the REST API
    path("mcp", mcp_endpoint, name="mcp"),
    path("mcp/", mcp_endpoint, name="mcp_slash"),     # DeftMCP contract URL
]
