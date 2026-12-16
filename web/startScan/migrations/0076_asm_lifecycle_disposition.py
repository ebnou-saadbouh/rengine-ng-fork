# ASM fork migration: human risk disposition on the lifecycle register.
import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ('startScan', '0075_asm_lifecycle_transition_scans'),
    ]

    operations = [
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='disposition',
            field=models.CharField(
                choices=[('remediate', 'À corriger'), ('false_positive', 'Faux positif'),
                         ('risk_accepted', 'Risque accepté'), ('wont_fix', 'Ne pas corriger')],
                default='remediate', max_length=20),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='disposition_reason',
            field=models.TextField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='disposition_by',
            field=models.ForeignKey(
                blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL,
                related_name='+', to=settings.AUTH_USER_MODEL),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='disposition_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='review_date',
            field=models.DateField(blank=True, null=True),
        ),
    ]
