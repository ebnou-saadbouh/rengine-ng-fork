"""Addresses of the EASM interface. A page that receives the id of an object must
also be declared in reNgine/access.py, otherwise it is refused."""
from django.urls import path

from easm.views import assets, findings, home, scans, settings, tools

urlpatterns = [
    path('', home.door, name='easm_home'),
    path('-/welcome/', settings.welcome, name='easm_welcome'),
    path('<slug:slug>/', home.today, name='easm_today'),
    path('<slug:slug>/threats/', home.threats, name='easm_threats'),
    path('<slug:slug>/charts/', home.charts, name='easm_charts'),
    path('<slug:slug>/charts/exposure/', home.exposure, name='easm_exposure'),
    path('<slug:slug>/charts/watch/', home.watch, name='easm_watch'),
    path('<slug:slug>/live/', home.live, name='easm_live'),

    path('<slug:slug>/findings/', findings.register, name='easm_findings'),
    path('<slug:slug>/findings/export/', findings.export, name='easm_findings_export'),
    path('<slug:slug>/findings/<int:lc_id>/', findings.finding, name='easm_finding'),
    path('<slug:slug>/findings/<int:lc_id>/confirm/', findings.confirm, name='easm_finding_confirm'),
    path('<slug:slug>/findings/<int:lc_id>/recheck/', findings.recheck, name='easm_finding_recheck'),
    path('<slug:slug>/findings/<int:lc_id>/explain/', findings.explain, name='easm_finding_explain'),
    path('<slug:slug>/findings/<int:lc_id>/state/', findings.finding_state, name='easm_finding_state'),

    path('<slug:slug>/assets/', assets.assets, name='easm_assets'),
    path('<slug:slug>/assets/export/', assets.export, name='easm_assets_export'),
    path('<slug:slug>/assets/map/', assets.chart, name='easm_map'),
    path('<slug:slug>/assets/screenshots/', assets.shots, name='easm_shots'),
    path('<slug:slug>/assets/pages/', assets.pages, name='easm_pages'),
    path('<slug:slug>/assets/traces/', assets.traces, name='easm_traces'),
    path('<slug:slug>/assets/domains/', assets.domains, name='easm_domains'),
    path('<slug:slug>/assets/domains/<int:domain_id>/', assets.domain, name='easm_domain'),
    path('<slug:slug>/assets/<int:host_id>/', assets.asset, name='easm_asset'),
    path('<slug:slug>/assets/<int:host_id>/test/', assets.test, name='easm_asset_test'),
    path('<slug:slug>/assets/<int:host_id>/advise/', assets.advise, name='easm_asset_advise'),
    path('<slug:slug>/assets/<int:host_id>/forget/', assets.forget, name='easm_asset_forget'),

    path('<slug:slug>/scans/', scans.launch, name='easm_scans'),
    path('<slug:slug>/scans/history/', scans.history, name='easm_history'),
    path('<slug:slug>/scans/planned/', scans.planned, name='easm_planned'),
    path('<slug:slug>/scans/<int:scan_id>/', scans.scan, name='easm_scan'),
    path('<slug:slug>/scans/<int:scan_id>/stop/', scans.stop, name='easm_scan_stop'),
    path('<slug:slug>/scans/<int:scan_id>/delete/', scans.delete, name='easm_scan_delete'),
    path('<slug:slug>/scans/<int:scan_id>/journal/', scans.journal, name='easm_journal'),
    path('<slug:slug>/scans/<int:scan_id>/list/', scans.scan_list, name='easm_scan_list'),
    path('<slug:slug>/scans/single/<int:single_id>/', scans.single, name='easm_single'),

    path('<slug:slug>/search/', tools.search, name='easm_search'),
    path('<slug:slug>/reports/', tools.reports, name='easm_reports'),
    path('<slug:slug>/reports/summary/', tools.summary, name='easm_summary'),
    path('<slug:slug>/reports/pdf/', tools.report_file, name='easm_report_file'),
    path('<slug:slug>/account/', tools.account, name='easm_account'),
    path('<slug:slug>/about/', tools.about, name='easm_about'),

    path('<slug:slug>/settings/', settings.home, name='easm_settings'),
    path('<slug:slug>/settings/scope/', settings.scope, name='easm_scope'),
    path('<slug:slug>/settings/engines/', settings.engines, name='easm_engines'),
    path('<slug:slug>/settings/engines/new/', settings.engine, name='easm_engine_new'),
    path('<slug:slug>/settings/engines/<int:engine_id>/', settings.engine, name='easm_engine'),
    path('<slug:slug>/settings/lists/', settings.lists, name='easm_lists'),
    path('<slug:slug>/settings/programs/', settings.programs, name='easm_programs'),
    path('<slug:slug>/settings/programs/files/', settings.configs, name='easm_configs'),
    path('<slug:slug>/settings/services/', settings.services, name='easm_services'),
    path('<slug:slug>/settings/services/state/', settings.pull_state, name='easm_pull_state'),
    path('<slug:slug>/settings/platform/', settings.platform, name='easm_platform'),
    path('<slug:slug>/settings/users/', settings.users, name='easm_users'),
    path('<slug:slug>/settings/projects/', settings.projects, name='easm_projects'),
]
