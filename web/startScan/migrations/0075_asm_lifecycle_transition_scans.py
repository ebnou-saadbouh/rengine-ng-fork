# ASM fork migration: stable per-scan transition markers on the lifecycle.
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('startScan', '0074_asm_lifecycle_last_vuln'),
    ]

    operations = [
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='reappeared_at_scan',
            field=models.ForeignKey(
                blank=True, null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='+', to='startScan.scanhistory'),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='fixed_at_scan',
            field=models.ForeignKey(
                blank=True, null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='+', to='startScan.scanhistory'),
        ),
    ]
