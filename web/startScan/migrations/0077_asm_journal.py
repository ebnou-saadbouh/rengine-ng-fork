"""ASM fork: journal of the register, port in the identity, recheck results."""

from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion
import django.utils.timezone


class Migration(migrations.Migration):

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ('startScan', '0076_asm_lifecycle_disposition'),
    ]

    operations = [
        migrations.AddField(
            model_name='vulnerability',
            name='input_url',
            field=models.CharField(blank=True, max_length=10000, null=True),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='check_requested_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='fix_verified',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='last_check_result',
            field=models.CharField(blank=True, choices=[('present', 'Toujours présente'), ('absent', 'Plus présente'), ('unreachable', 'Service injoignable'), ('inconclusive', 'Impossible à vérifier')], default='', max_length=20),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='last_checked_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='port',
            field=models.IntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='recheck_data',
            field=models.JSONField(blank=True, default=dict),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='review_note',
            field=models.CharField(blank=True, default='', max_length=500),
        ),
        migrations.AddField(
            model_name='vulnerabilitylifecycle',
            name='unreachable_since',
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AlterField(
            model_name='vulnerabilitylifecycle',
            name='disposition',
            field=models.CharField(choices=[('remediate', 'À traiter'), ('risk_accepted', 'Risque accepté'), ('false_positive', 'Faux positif'), ('not_ours', 'Pas à nous'), ('wont_fix', 'Ne pas corriger')], default='remediate', max_length=20),
        ),
        migrations.AlterField(
            model_name='vulnerabilitylifecycle',
            name='status',
            field=models.CharField(choices=[('new', 'Nouvelle'), ('open', 'Ouverte'), ('fixed', 'Corrigée'), ('not_exposed', 'Plus exposée'), ('reappeared', 'Réapparue')], default='new', max_length=20),
        ),
        migrations.CreateModel(
            name='VulnerabilityEvent',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('kind', models.CharField(choices=[('imported', "Reprise de l'ancien registre"), ('seen', 'Vue par un scan'), ('not_seen', 'Non vue par un scan'), ('check', 'Revérification'), ('decision', 'Décision'), ('expired', 'Décision expirée')], max_length=20)),
                ('result', models.CharField(blank=True, choices=[('present', 'Toujours présente'), ('absent', 'Plus présente'), ('unreachable', 'Service injoignable'), ('inconclusive', 'Impossible à vérifier')], default='', max_length=20)),
                ('occurred_at', models.DateTimeField()),
                ('recorded_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('author_name', models.CharField(blank=True, default='', max_length=150)),
                ('details', models.JSONField(blank=True, default=dict)),
                ('author', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to=settings.AUTH_USER_MODEL)),
                ('lifecycle', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='events', to='startScan.vulnerabilitylifecycle')),
                ('scan', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='startScan.scanhistory')),
            ],
            options={
                'ordering': ['occurred_at', 'id'],
            },
        ),
        migrations.AddConstraint(
            model_name='vulnerabilityevent',
            constraint=models.UniqueConstraint(condition=models.Q(('kind__in', ['seen', 'not_seen'])), fields=('lifecycle', 'scan', 'kind'), name='asm_event_once_per_scan'),
        ),
    ]
