from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('startScan', '0085_asm_fill_inventory'),
    ]

    operations = [
        migrations.AddField(
            model_name='exposure',
            name='check_requested_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
