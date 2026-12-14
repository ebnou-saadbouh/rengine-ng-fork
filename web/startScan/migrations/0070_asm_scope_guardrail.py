# ASM fork migration: scope guardrail (ScopePolicy + ScopeRule).
import django.db.models.deletion
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('dashboard', '0016_project_description'),
        ('startScan', '0069_asm_epss_kev_scandiff'),
    ]

    operations = [
        migrations.CreateModel(
            name='ScopePolicy',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('strict_mode', models.BooleanField(default=False)),
                ('updated_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('project', models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name='scope_policy', to='dashboard.project')),
            ],
            options={
                'verbose_name_plural': 'Scope policies',
            },
        ),
        migrations.CreateModel(
            name='ScopeRule',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('pattern', models.CharField(max_length=300)),
                ('mandate_reference', models.CharField(blank=True, max_length=500, null=True)),
                ('is_active', models.BooleanField(default=True)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('project', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='scope_rules', to='dashboard.project')),
            ],
            options={
                'unique_together': {('project', 'pattern')},
            },
        ),
    ]
