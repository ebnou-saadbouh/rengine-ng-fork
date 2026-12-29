# Event "seen by a test of one address": label only, no data is changed.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('startScan', '0080_asm_blocked_checks'),
    ]

    operations = [
        migrations.AlterField(
            model_name='vulnerabilityevent',
            name='kind',
            field=models.CharField(choices=[('imported', "Reprise de l'ancien registre"), ('seen', 'Vue par un scan'), ('seen_alone', "Vue par un test d'une seule adresse"), ('not_seen', 'Non vue par un scan'), ('check', 'Revérification'), ('confirmed', 'Correction confirmée'), ('decision', 'Décision'), ('expired', 'Décision expirée')], max_length=20),
        ),
    ]
