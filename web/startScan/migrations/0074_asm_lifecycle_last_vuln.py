# ASM fork migration: link each lifecycle row to its latest raw Vulnerability.
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('startScan', '0073_asm_vuln_lifecycle'),
    ]

    operations = [
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='last_vuln',
            field=models.ForeignKey(
                blank=True, null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='+', to='startScan.vulnerability'),
        ),
    ]
