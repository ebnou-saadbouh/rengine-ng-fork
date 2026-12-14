from django.contrib import admin
from startScan.models import *

admin.site.register(ScanHistory)
admin.site.register(SubScan)
admin.site.register(Subdomain)
admin.site.register(ScanActivity)
admin.site.register(EndPoint)
admin.site.register(Vulnerability)
admin.site.register(CweId)
admin.site.register(CveId)
admin.site.register(VulnerabilityTags)
admin.site.register(Port)
admin.site.register(IpAddress)
admin.site.register(DirectoryFile)
admin.site.register(DirectoryScan)
admin.site.register(Technology)
admin.site.register(MetaFinderDocument)
admin.site.register(Email)
admin.site.register(Employee)
admin.site.register(Dork)
admin.site.register(Waf)
admin.site.register(CountryISO)
admin.site.register(Command)
admin.site.register(LLMVulnerabilityReport)
admin.site.register(S3Bucket)

# === ASM fork: scope guardrail admin ===
class ScopePolicyAdmin(admin.ModelAdmin):
	list_display = ('project', 'strict_mode', 'updated_at')
	list_filter = ('strict_mode',)
	list_editable = ('strict_mode',)
	search_fields = ('project__name',)


class ScopeRuleAdmin(admin.ModelAdmin):
	list_display = ('pattern', 'project', 'is_active', 'mandate_reference', 'created_at')
	list_filter = ('is_active', 'project')
	list_editable = ('is_active',)
	search_fields = ('pattern', 'mandate_reference', 'project__name')


admin.site.register(ScopePolicy, ScopePolicyAdmin)
admin.site.register(ScopeRule, ScopeRuleAdmin)


class ScanDiffAdmin(admin.ModelAdmin):
	list_display = (
		'domain', 'current_scan', 'previous_scan', 'created_at',
		'vulns_added', 'vulns_removed', 'max_new_priority_tier',
		'ports_opened', 'ports_closed',
		'subdomains_added', 'subdomains_removed', 'notified',
	)
	list_filter = ('notified', 'domain')
	date_hierarchy = 'created_at'
	readonly_fields = (
		'vulns_added_detail', 'vulns_removed_detail',
		'ports_detail', 'subdomains_detail',
		'ai_digest', 'ai_digest_at',
	)


admin.site.register(ScanDiff, ScanDiffAdmin)


class AIProviderAdmin(admin.ModelAdmin):
	list_display = ('name', 'model', 'base_url', 'is_active', 'is_default', 'created_at')
	list_filter = ('is_active', 'is_default')
	list_editable = ('is_active', 'is_default')
	search_fields = ('name', 'model', 'base_url')


admin.site.register(AIProvider, AIProviderAdmin)
# === end ASM fork ===
