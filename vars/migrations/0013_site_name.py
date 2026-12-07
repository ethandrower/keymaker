"""Name the Django Site, which allauth puts in the sign-in email ("Hello from
example.com!" otherwise). The domain follows KEYMAKER_BASE_URL."""
from urllib.parse import urlparse

from django.conf import settings
from django.db import migrations


def name_site(apps, schema_editor):
    Site = apps.get_model("sites", "Site")
    domain = urlparse(getattr(settings, "KEYMAKER_BASE_URL", "")).netloc or "keymaker.citemed.com"
    Site.objects.update_or_create(id=getattr(settings, "SITE_ID", 1),
                                  defaults={"domain": domain, "name": "Keymaker"})


class Migration(migrations.Migration):
    dependencies = [
        ("vars", "0012_personal_tokens_and_user_keys"),
        ("sites", "0002_alter_domain_unique"),
    ]

    operations = [migrations.RunPython(name_site, migrations.RunPython.noop)]
