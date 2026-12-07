"""Rebrand: the sign-in emails take their sender name from the Site record."""
from django.db import migrations


def rename(apps, schema_editor):
    apps.get_model("sites", "Site").objects.filter(name="Keymaker").update(name="DeftKeys")


def unrename(apps, schema_editor):
    apps.get_model("sites", "Site").objects.filter(name="DeftKeys").update(name="Keymaker")


class Migration(migrations.Migration):
    dependencies = [("vars", "0013_site_name"), ("sites", "0002_alter_domain_unique")]
    operations = [migrations.RunPython(rename, unrename)]
