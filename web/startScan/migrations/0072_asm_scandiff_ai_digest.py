# ASM fork migration: store the AI digest on ScanDiff.
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('startScan', '0071_asm_ai_provider'),
    ]

    operations = [
        migrations.AddField(
            model_name='scandiff',
            name='ai_digest',
            field=models.TextField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='scandiff',
            name='ai_digest_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
