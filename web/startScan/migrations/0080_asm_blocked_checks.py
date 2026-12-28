# Result "blocked" and event "confirmed": labels only, no data is changed.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('startScan', '0079_asm_lifecycle_drop_markers'),
    ]

    operations = [
        migrations.AlterField(
            model_name='vulnerabilityevent',
            name='kind',
            field=models.CharField(choices=[('imported', "Reprise de l'ancien registre"), ('seen', 'Vue par un scan'), ('not_seen', 'Non vue par un scan'), ('check', 'Revérification'), ('confirmed', 'Correction confirmée'), ('decision', 'Décision'), ('expired', 'Décision expirée')], max_length=20),
        ),
        migrations.AlterField(
            model_name='vulnerabilityevent',
            name='result',
            field=models.CharField(blank=True, choices=[('present', 'Toujours présente'), ('absent', 'Plus présente'), ('unreachable', 'Service injoignable'), ('blocked', 'Test bloqué'), ('inconclusive', 'Impossible à vérifier')], default='', max_length=20),
        ),
        migrations.AlterField(
            model_name='vulnerabilitylifecycle',
            name='last_check_result',
            field=models.CharField(blank=True, choices=[('present', 'Toujours présente'), ('absent', 'Plus présente'), ('unreachable', 'Service injoignable'), ('blocked', 'Test bloqué'), ('inconclusive', 'Impossible à vérifier')], default='', max_length=20),
        ),
    ]
