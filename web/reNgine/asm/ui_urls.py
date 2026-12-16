"""ASM UI section URLs (mounted at /asm/)."""
from django.urls import path

from reNgine.asm import ui_views

urlpatterns = [
    path('<slug:slug>/vulns', ui_views.asm_register, name='asm_register'),
]
