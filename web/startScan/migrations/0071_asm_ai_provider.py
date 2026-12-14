# ASM fork migration: AI provider registry (AIProvider).
import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('startScan', '0070_asm_scope_guardrail'),
    ]

    operations = [
        migrations.CreateModel(
            name='AIProvider',
            fields=[
                ('id', models.AutoField(primary_key=True, serialize=False)),
                ('name', models.CharField(max_length=100, unique=True)),
                ('base_url', models.CharField(default='http://ollama:11434/v1', max_length=500)),
                ('api_key', models.CharField(blank=True, max_length=500, null=True)),
                ('model', models.CharField(max_length=200)),
                ('is_active', models.BooleanField(default=True)),
                ('is_default', models.BooleanField(default=False)),
                ('max_tokens', models.IntegerField(default=1024)),
                ('temperature', models.FloatField(default=0.3)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now)),
            ],
            options={
                'ordering': ['-is_default', 'name'],
            },
        ),
    ]
