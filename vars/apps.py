from django.apps import AppConfig


class VarsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "vars"

    def ready(self):
        # An allauth sign-in becomes a Keymaker UI session (vars/auth.py).
        from allauth.account.signals import user_logged_in

        from .auth import on_login

        user_logged_in.connect(on_login, dispatch_uid="keymaker-on-login")
