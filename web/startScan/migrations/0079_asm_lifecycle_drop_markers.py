"""ASM fork: these single-value markers kept only the last cycle; the journal
keeps them all."""
from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [('startScan', '0078_asm_journal_carry_over')]

    operations = [
        migrations.RemoveField(model_name='vulnerabilitylifecycle', name='fixed_at_scan'),
        migrations.RemoveField(model_name='vulnerabilitylifecycle', name='reappeared_at_scan'),
    ]
