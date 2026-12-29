from django.conf import settings
from django.conf.urls import url
from django.conf.urls.static import static
from django.contrib import admin
from django.urls import include, path
from drf_yasg import openapi
from drf_yasg.views import get_schema_view
from rest_framework import permissions
from easm.login import Login, Logout
from .common_views import permission_denied, page_not_found

schema_view = get_schema_view(
   openapi.Info(
      title="reNgine-ng API",
      default_version='v1',
      description="reNgine: An Automated reconnaissance framework.",
      contact=openapi.Contact(email="yogesh.ojha11@gmail.com"),
   ),
   public=True,
   permission_classes=[permissions.AllowAny],
)

handler404 = 'easm.views.home.not_found'

urlpatterns = [
    url(r'^swagger(?P<format>\.json|\.yaml)$', schema_view.without_ui(cache_timeout=0), name='schema-json'),
    url(r'^swagger/$', schema_view.with_ui('swagger', cache_timeout=0), name='schema-swagger-ui'),
    path(
        'admin/',
        admin.site.urls),
    path(
        '',
        include('dashboard.urls')),
    path(
        'target/',
        include('targetApp.urls')),
    path(
        'scanEngine/',
        include('scanEngine.urls')),
    path(
        'scan/',
        include('startScan.urls')),
    # === ASM fork: dedicated ASM UI section ===
    path(
        'asm/',
        include('reNgine.asm.ui_urls')),
    path(
        'easm/',
        include('easm.urls')),
    # === end ASM fork ===
    path(
        'login/',
        Login.as_view(),
        name='login'),
    path(
        'logout/',
        Logout.as_view(),
        name='logout'),
    path(
        'api/',
        include(
            'api.urls',
            'api')),
    path(
        'permission_denied/',
        permission_denied,
        name='permission_denied'),
    path(
        'page_not_found/',
        page_not_found,
        name='page_not_found'),
    path('ws/', include('api.ws_urls')),
] + static(settings.MEDIA_URL, document_root=settings.RENGINE_RESULTS) + \
    static(settings.STATIC_URL, document_root=settings.STATIC_ROOT)
