"""What people say about an asset. Scans describe assets; only a person can say
"this one is ours" or "this team looks after it".

The states follow the asset states of Microsoft Defender EASM
(learn.microsoft.com/azure/external-attack-surface-management/understanding-inventory-assets).
They never change what is scanned: the scope rules do that.
"""
from django.contrib.auth.models import User
from django.db import models

CANDIDATE = 'candidate'
APPROVED = 'approved'
DEPENDENCY = 'dependency'
MONITOR_ONLY = 'monitor_only'
INVESTIGATE = 'investigate'

STATE_CHOICES = (
    (CANDIDATE, 'À confirmer'),
    (APPROVED, 'À nous'),
    (DEPENDENCY, 'Chez un prestataire'),
    (MONITOR_ONLY, 'À surveiller seulement'),
    (INVESTIGATE, 'À enquêter'),
)


class AssetNote(models.Model):
    """One row per address and project, created the first time a person decides.
    Without a row, the asset is still to be confirmed."""
    project = models.ForeignKey('dashboard.Project', on_delete=models.CASCADE, related_name='asset_notes')
    name = models.CharField(max_length=300)
    state = models.CharField(max_length=20, choices=STATE_CHOICES, default=CANDIDATE)
    team = models.CharField(max_length=120, blank=True, default='')
    note = models.TextField(blank=True, default='')
    updated_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
    updated_by_name = models.CharField(max_length=150, blank=True, default='')
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=['project', 'name'], name='easm_one_note_per_asset')]

    def __str__(self):
        return self.name
