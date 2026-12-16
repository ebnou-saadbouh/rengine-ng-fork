# ASM fork migration: VulnerabilityLifecycle register (the "cahier").
import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('targetApp', '0041_organization_project'),
        ('startScan', '0072_asm_scandiff_ai_digest'),
    ]

    operations = [
        migrations.CreateModel(
            name='VulnerabilityLifecycle',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('vuln_key', models.CharField(max_length=600)),
                ('template_id', models.CharField(blank=True, max_length=300, null=True)),
                ('subdomain_name', models.CharField(blank=True, max_length=300, null=True)),
                ('name', models.CharField(blank=True, max_length=2500, null=True)),
                ('severity', models.IntegerField(blank=True, null=True)),
                ('priority_tier', models.IntegerField(blank=True, null=True)),
                ('status', models.CharField(choices=[('new', 'Nouvelle'), ('open', 'Ouverte'), ('fixed', 'Corrigée'), ('reappeared', 'Réapparue')], default='new', max_length=20)),
                ('first_seen_date', models.DateTimeField(default=django.utils.timezone.now)),
                ('last_seen_date', models.DateTimeField(blank=True, null=True)),
                ('times_seen', models.IntegerField(default=0)),
                ('consecutive_missing', models.IntegerField(default=0)),
                ('engines_seen', models.JSONField(blank=True, default=list)),
                ('updated_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('domain', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='vuln_lifecycles', to='targetApp.domain')),
                ('first_seen_scan', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='startScan.scanhistory')),
                ('last_seen_scan', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='startScan.scanhistory')),
            ],
            options={
                'ordering': ['-updated_at'],
                'unique_together': {('domain', 'vuln_key')},
            },
        ),
    ]
