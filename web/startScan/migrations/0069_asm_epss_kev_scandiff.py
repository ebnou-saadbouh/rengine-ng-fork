# ASM fork migration: EPSS/KEV enrichment fields on Vulnerability,
# plus ScanDiff and KevCatalog models.
import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('targetApp', '0041_organization_project'),
        ('startScan', '0068_auto_20250824_2131'),
    ]

    operations = [
        # --- Vulnerability enrichment / triage fields ---
        migrations.AddField(
            model_name='vulnerability',
            name='epss_score',
            field=models.FloatField(blank=True, default=None, null=True),
        ),
        migrations.AddField(
            model_name='vulnerability',
            name='epss_percentile',
            field=models.FloatField(blank=True, default=None, null=True),
        ),
        migrations.AddField(
            model_name='vulnerability',
            name='is_kev',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='vulnerability',
            name='kev_date_added',
            field=models.DateField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='vulnerability',
            name='exposure',
            field=models.CharField(blank=True, max_length=20, null=True),
        ),
        migrations.AddField(
            model_name='vulnerability',
            name='priority_tier',
            field=models.IntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='vulnerability',
            name='priority_reason',
            field=models.CharField(blank=True, max_length=500, null=True),
        ),
        migrations.AddField(
            model_name='vulnerability',
            name='enrichment_date',
            field=models.DateTimeField(blank=True, null=True),
        ),
        # --- KevCatalog ---
        migrations.CreateModel(
            name='KevCatalog',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('cve_id', models.CharField(db_index=True, max_length=50, unique=True)),
                ('vulnerability_name', models.CharField(blank=True, max_length=1000, null=True)),
                ('vendor_project', models.CharField(blank=True, max_length=500, null=True)),
                ('product', models.CharField(blank=True, max_length=500, null=True)),
                ('date_added', models.DateField(blank=True, null=True)),
                ('due_date', models.DateField(blank=True, null=True)),
                ('known_ransomware_use', models.CharField(blank=True, max_length=50, null=True)),
                ('notes', models.TextField(blank=True, null=True)),
                ('fetched_at', models.DateTimeField(default=django.utils.timezone.now)),
            ],
            options={
                'verbose_name_plural': 'KEV catalog entries',
            },
        ),
        # --- ScanDiff ---
        migrations.CreateModel(
            name='ScanDiff',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('vulns_added', models.IntegerField(default=0)),
                ('vulns_removed', models.IntegerField(default=0)),
                ('vulns_unchanged', models.IntegerField(default=0)),
                ('max_new_priority_tier', models.IntegerField(blank=True, null=True)),
                ('ports_opened', models.IntegerField(default=0)),
                ('ports_closed', models.IntegerField(default=0)),
                ('subdomains_added', models.IntegerField(default=0)),
                ('subdomains_removed', models.IntegerField(default=0)),
                ('vulns_added_detail', models.JSONField(blank=True, default=list)),
                ('vulns_removed_detail', models.JSONField(blank=True, default=list)),
                ('ports_detail', models.JSONField(blank=True, default=dict)),
                ('subdomains_detail', models.JSONField(blank=True, default=dict)),
                ('notified', models.BooleanField(default=False)),
                ('domain', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='scan_diffs', to='targetApp.domain')),
                ('current_scan', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='diff_as_current', to='startScan.scanhistory')),
                ('previous_scan', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='diff_as_previous', to='startScan.scanhistory')),
            ],
            options={
                'ordering': ['-created_at'],
            },
        ),
    ]
