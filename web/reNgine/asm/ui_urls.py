"""ASM UI section URLs (mounted at /asm/)."""
from django.urls import path

from reNgine.asm import ui_views

urlpatterns = [
    path('<slug:slug>/vulns', ui_views.asm_register, name='asm_register'),
    path('<slug:slug>/vuln/<int:lc_id>', ui_views.asm_vuln_detail, name='asm_vuln_detail'),
    path('<slug:slug>/vuln/<int:lc_id>/disposition', ui_views.asm_set_disposition, name='asm_set_disposition'),
    path('<slug:slug>/vuln/<int:lc_id>/recheck', ui_views.asm_recheck, name='asm_recheck'),
    path('<slug:slug>/vuln/<int:lc_id>/confirm', ui_views.asm_confirm_fix, name='asm_confirm_fix'),
]
