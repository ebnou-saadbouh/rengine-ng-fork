from urllib.parse import urlparse
from django.contrib.auth.models import User
from django.contrib.postgres.fields import ArrayField
from django.db import models
from django.db.models import Count, Q
from django.db.models.functions import TruncDay
from datetime import datetime
from django.utils import timezone
from reNgine.definitions import (CELERY_TASK_STATUSES,
								 NUCLEI_REVERSE_SEVERITY_MAP,
								 ENGINE_DISPLAY_NAMES)
from reNgine.utilities.time import get_time_taken
from reNgine.asm.inventory import KEEP_ADDRESSES
from reNgine.llm.utils import convert_markdown_to_html
from scanEngine.models import EngineType
from targetApp.models import Domain


class hybrid_property:
	def __init__(self, func):
		self.func = func
		self.name = func.__name__
		self.exp = None

	def __get__(self, instance, owner):
		if instance is None:
			return self
		return self.func(instance)

	def __set__(self, instance, value):
		pass

	def expression(self, exp):
		self.exp = exp
		return self


class ScanHistory(models.Model):
	id = models.AutoField(primary_key=True)
	start_scan_date = models.DateTimeField()
	scan_status = models.IntegerField(choices=CELERY_TASK_STATUSES, default=-1)
	results_dir = models.CharField(max_length=255, blank=True)
	domain = models.ForeignKey(Domain, on_delete=models.CASCADE)
	scan_type = models.ForeignKey(EngineType, on_delete=models.CASCADE)
	celery_ids = ArrayField(models.CharField(max_length=100), blank=True, default=list)
	tasks = ArrayField(models.CharField(max_length=200), null=True)
	stop_scan_date = models.DateTimeField(null=True, blank=True)
	used_gf_patterns = models.CharField(max_length=500, null=True, blank=True)
	error_message = models.CharField(max_length=300, blank=True, null=True)
	emails = models.ManyToManyField('Email', related_name='emails', blank=True)
	employees = models.ManyToManyField('Employee', related_name='employees', blank=True)
	buckets = models.ManyToManyField('S3Bucket', related_name='buckets', blank=True)
	dorks = models.ManyToManyField('Dork', related_name='dorks', blank=True)
	# ASM fork: closing the account of a person does not erase the scans they started.
	initiated_by = models.ForeignKey(User, on_delete=models.SET_NULL, related_name='initiated_scans', blank=True, null=True)
	aborted_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='aborted_scans')


	def __str__(self):
		return self.domain.name

	def get_subdomain_count(self):
		return Subdomain.objects.filter(scan_history__id=self.id).count()

	def get_subdomain_change_count(self):
		last_scan = (
			ScanHistory.objects
			.filter(id=self.id)
			.filter(tasks__overlap=['subdomain_discovery'])
			.order_by('-start_scan_date')
		)
		scanned_host_q1 = (
			Subdomain.objects
			.filter(target_domain__id=self.domain.id)
			.exclude(scan_history__id=last_scan[0].id)
			.values('name')
		)
		scanned_host_q2 = (
			Subdomain.objects
			.filter(scan_history__id=last_scan[0].id)
			.values('name')
		)
		new_subdomains = scanned_host_q2.difference(scanned_host_q1).count()
		removed_subdomains = scanned_host_q1.difference(scanned_host_q2).count()
		return [new_subdomains, removed_subdomains]


	def get_endpoint_count(self):
		return (
			EndPoint.objects
			.filter(scan_history__id=self.id)
			.count()
		)

	def get_vulnerability_count(self):
		return (
			Vulnerability.objects
			.filter(scan_history__id=self.id)
			.count()
		)

	def get_unknown_vulnerability_count(self):
		return (
			Vulnerability.objects
			.filter(scan_history__id=self.id)
			.filter(severity=-1)
			.count()
		)

	def get_info_vulnerability_count(self):
		return (
			Vulnerability.objects
			.filter(scan_history__id=self.id)
			.filter(severity=0)
			.count()
		)

	def get_low_vulnerability_count(self):
		return (
			Vulnerability.objects
			.filter(scan_history__id=self.id)
			.filter(severity=1)
			.count()
		)

	def get_medium_vulnerability_count(self):
		return (
			Vulnerability.objects
			.filter(scan_history__id=self.id)
			.filter(severity=2)
			.count()
		)

	def get_high_vulnerability_count(self):
		return (
			Vulnerability.objects
			.filter(scan_history__id=self.id)
			.filter(severity=3)
			.count()
		)

	def get_critical_vulnerability_count(self):
		return (
			Vulnerability.objects
			.filter(scan_history__id=self.id)
			.filter(severity=4)
			.count()
		)

	def get_progress(self):
		"""Calculate scan progress percentage based on completed steps vs total steps.
		"""
		from reNgine.definitions import SUCCESS_TASK
		
		number_of_steps = len(self.tasks) if self.tasks else 0
		if number_of_steps == 0:
			return 0
		
		# Get unique completed task names (avoid counting duplicates if tasks are retried)
		completed_task_names = (
			self.scanactivity_set
			.filter(status=SUCCESS_TASK)
			.values_list('name', flat=True)
			.distinct()
		)
		steps_completed = len(completed_task_names)
		
		# Ensure we don't exceed 100%
		progress = min((steps_completed / number_of_steps) * 100, 100)
		return round(progress, 2)

	def get_current_task(self):
		"""Get the current running task name, formatted for display.
		"""
		from reNgine.definitions import RUNNING_TASK
		
		# Get the most recent running task
		current_activity = (
			self.scanactivity_set
			.filter(status=RUNNING_TASK)
			.order_by('-time')
			.first()
		)
		
		if current_activity:
			# Format task name for display
			task_name = current_activity.name
			
			# Map technical names to user-friendly names
			task_display_names = {
				'subdomain_discovery': 'Subdomain Discovery',
				'osint': 'OSINT Gathering',
				'pre_crawl': 'Pre-crawl Analysis',
				'port_scan': 'Port Scanning',
				'fetch_url': 'URL Discovery',
				'intermediate_crawl': 'Intermediate Crawl',
				'http_crawl': 'HTTP Crawling',
				'screenshot': 'Taking Screenshots',
				'vulnerability_scan': 'Vulnerability Scanning',
				'nuclei_scan': 'Nuclei Scanning',
				'waf_detection': 'WAF Detection',
				'dir_file_fuzz': 'Directory Fuzzing',
				'dalfox_xss_scan': 'XSS Scanning',
				'crlfuzz_scan': 'CRLF Injection Scan',
				'post_crawl': 'Post-crawl Analysis'
			}
			
			return task_display_names.get(task_name, task_name.replace('_', ' ').title())
		
		return None

	def get_completed_ago(self):
		if self.stop_scan_date:
			return self.get_time_ago(self.stop_scan_date)

	def get_total_scan_time_in_sec(self):
		if self.stop_scan_date:
			return (self.stop_scan_date - self.start_scan_date).seconds

	def get_elapsed_time(self):
		return self.get_time_ago(self.start_scan_date)

	def get_time_ago(self, time):
		duration = timezone.now() - time
		days, seconds = duration.days, duration.seconds
		hours = days * 24 + seconds // 3600
		minutes = (seconds % 3600) // 60
		seconds = seconds % 60
		if not hours and not minutes:
			return f'{seconds} seconds'
		elif not hours:
			return f'{minutes} minutes'
		elif not minutes:
			return f'{hours} hours'
		return f'{hours} hours {minutes} minutes'
	
	@classmethod
	def get_all_counts(cls, queryset):
		"""Aggregate total scans and status distribution"""
		return queryset.aggregate(
			total=Count('id'),
			pending=Count('id', filter=models.Q(scan_status=0)),
			running=Count('id', filter=models.Q(scan_status=1)),
			completed=Count('id', filter=models.Q(scan_status=2)),
			failed=Count('id', filter=models.Q(scan_status=3)),
			running_background=Count('id', filter=models.Q(scan_status=4))
		)

	@classmethod
	def get_project_counts(cls, project):
		"""Get scan statistics for a specific project"""
		return cls.get_all_counts(
			cls.objects.filter(domain__project=project)
		)

	@staticmethod
	def get_counts_by_date(queryset, date_field, since_date):
		"""Get daily scan counts for a queryset"""
		counts = queryset.filter(
			**{f"{date_field}__gte": since_date}
		).annotate(
			date=TruncDay(date_field)
		).values("date").annotate(
			count=Count('id')
		).order_by("date")
		
		return {item['date']: item['count'] for item in counts}

	@classmethod
	def get_project_timeline(cls, project, date_range, status=None):
		"""Get scan timeline data with optional status filter"""
		queryset = cls.objects.filter(domain__project=project)
		
		if status is not None:
			queryset = queryset.filter(scan_status=status)
		
		raw_data = cls.get_counts_by_date(
			queryset,
			'start_scan_date',
			date_range[0]
		)
		
		results = []
		for date in date_range:
			aware_date = timezone.make_aware(datetime.combine(date, datetime.min.time()))
			results.append(raw_data.get(aware_date, 0))
		
		return results[::-1]

class Subdomain(models.Model):
	# TODO: Add endpoint property instead of replicating endpoint fields here
	id = models.AutoField(primary_key=True)
	# ASM fork: deleting a scan never makes an address leave the inventory.
	scan_history = models.ForeignKey(ScanHistory, on_delete=KEEP_ADDRESSES, null=True, blank=True)
	target_domain = models.ForeignKey(Domain, on_delete=models.CASCADE, null=True, blank=True)
	name = models.CharField(max_length=1000)
	is_imported_subdomain = models.BooleanField(default=False)
	is_important = models.BooleanField(default=False, null=True, blank=True)
	http_url = models.CharField(max_length=10000, null=True, blank=True)
	http_header_path = models.CharField(max_length=1000, null=True, blank=True)
	discovered_date = models.DateTimeField(blank=True, null=True)
	cname = models.CharField(max_length=5000, blank=True, null=True)
	is_cdn = models.BooleanField(default=False, blank=True, null=True)
	cdn_name = models.CharField(max_length=200, blank=True, null=True)
	http_status = models.IntegerField(default=0)
	content_type = models.CharField(max_length=100, null=True, blank=True)
	response_time = models.FloatField(null=True, blank=True)
	webserver = models.CharField(max_length=1000, blank=True, null=True)
	content_length = models.IntegerField(default=0, blank=True, null=True)
	page_title = models.CharField(max_length=1000, blank=True, null=True)
	technologies = models.ManyToManyField('Technology', related_name='technologies', blank=True)
	ip_addresses = models.ManyToManyField('IPAddress', related_name='ip_addresses', blank=True)
	directories = models.ManyToManyField('DirectoryScan', related_name='directories', blank=True)
	waf = models.ManyToManyField('Waf', related_name='waf', blank=True)
	attack_surface = models.TextField(null=True, blank=True)


	class Meta:
		# === ASM fork: the screens group the rows of all the scans by address ===
		indexes = [models.Index(fields=['target_domain', 'name'], name='asm_subdomain_name')]

	def __str__(self):
		return str(self.name)

	@property
	def get_endpoint_count(self):
		endpoints = EndPoint.objects.filter(subdomain__name=self.name)
		if self.scan_history:
			endpoints = endpoints.filter(scan_history=self.scan_history)
		return endpoints.count()

	@property
	def get_unknown_vulnerability_count(self):
		return (
			self.get_vulnerabilities
			.filter(severity=-1)
			.count()
		)

	@property
	def get_info_count(self):
		return (
			self.get_vulnerabilities
			.filter(severity=0)
			.count()
		)

	@property
	def get_low_count(self):
		return (
			self.get_vulnerabilities
			.filter(severity=1)
			.count()
		)

	@property
	def get_medium_count(self):
		return (
			self.get_vulnerabilities
			.filter(severity=2)
			.count()
		)

	@property
	def get_high_count(self):
		return (
			self.get_vulnerabilities
			.filter(severity=3)
			.count()
		)

	@property
	def get_critical_count(self):
		return (
			self.get_vulnerabilities
			.filter(severity=4)
			.count()
		)

	@property
	def get_total_vulnerability_count(self):
		return self.get_vulnerabilities.count()

	@property
	def get_vulnerabilities(self):
		vulns = Vulnerability.objects.filter(subdomain__name=self.name).prefetch_related(
			'cve_ids',
			'cwe_ids',
			'tags',
			'subdomain',
			'endpoint',
			'target_domain',
			'scan_history'
		)
		if self.scan_history:
			vulns = vulns.filter(scan_history=self.scan_history)
		return vulns

	@property
	def get_vulnerabilities_without_info(self):
		vulns = Vulnerability.objects.filter(subdomain__name=self.name).exclude(severity=0).prefetch_related(
			'cve_ids',
			'cwe_ids',
			'tags',
			'subdomain',
			'endpoint',
			'target_domain',
			'scan_history'
		)
		if self.scan_history:
			vulns = vulns.filter(scan_history=self.scan_history)
		return vulns

	@property
	def get_directories_count(self):
		subdomains = (
			Subdomain.objects
			.filter(id=self.id)
		)
		dirscan = (
			DirectoryScan.objects
			.filter(directories__in=subdomains)
		)
		return (
			DirectoryFile.objects
			.filter(directory_files__in=dirscan)
			.distinct()
			.count()
		)

	@property
	def get_subscan_count(self):
		return (
			SubScan.objects
			.filter(subdomain__id=self.id)
			.distinct()
			.count()
		)

	@property
	def formatted_attack_surface(self):
		"""Format description as HTML with proper styling"""
		return convert_markdown_to_html(self.attack_surface)

	@property
	def get_ports(self):
		"""Get all ports associated with this subdomain's IP addresses"""
		ports = []
		for ip in self.ip_addresses.all():
			ports.extend(port.number for port in ip.ports.all())
		return sorted(list(set(ports)))

	@property
	def get_ports_by_ip(self):
		"""Get ports grouped by IP address with their specific service information"""
		return {
			ip.address: {
				'ports': [
					{
						'number': port.number,
						'service_name': port.service_name,
						'description': port.description,
						'is_uncommon': port.is_uncommon,
					}
					for port in ip.ports.all().order_by('number')
				],
				'is_cdn': ip.is_cdn,
			}
			for ip in self.ip_addresses.all()
		}

	@classmethod
	def get_counts(cls, queryset):
		"""Get various subdomain counts in a single query"""
		return {
			'total': queryset.count(),
			'with_ip': queryset.filter(ip_addresses__isnull=False).count(),
			'alive': queryset.exclude(http_status__exact=0).count()
		}

	@classmethod
	def get_all_counts(cls, queryset):
		"""Get all vulnerability counts in a single query"""
		# Get base counts first
		base_counts = queryset.aggregate(
			total=Count('id'),
			with_ip=Count('id', filter=Q(ip_addresses__isnull=False)),
			alive=Count('id', filter=~Q(http_status=0))
		)
		
		# Initialize vulnerability counts
		vuln_counts = {
			'vuln_info': 0,
			'vuln_low': 0,
			'vuln_medium': 0,
			'vuln_high': 0,
			'vuln_critical': 0,
			'vuln_unknown': 0
		}

		# Count vulnerabilities for each subdomain
		for subdomain in queryset.all():
			vuln_counts['vuln_info'] += subdomain.get_info_count
			vuln_counts['vuln_low'] += subdomain.get_low_count
			vuln_counts['vuln_medium'] += subdomain.get_medium_count
			vuln_counts['vuln_high'] += subdomain.get_high_count
			vuln_counts['vuln_critical'] += subdomain.get_critical_count
			vuln_counts['vuln_unknown'] += subdomain.get_unknown_vulnerability_count
		
		# Combine and calculate totals
		return {
			**base_counts,
			**vuln_counts,
			'total_vuln_count': sum(vuln_counts.values()),
			'total_vuln_ignore_info_count': sum([
				vuln_counts['vuln_low'],
				vuln_counts['vuln_medium'],
				vuln_counts['vuln_high'],
				vuln_counts['vuln_critical']
			])
		}


	@classmethod
	def get_project_counts(cls, project):
		"""Get all counts for a specific project in a single query"""
		queryset = cls.objects.filter(target_domain__project=project)
		return cls.get_all_counts(queryset)

	@staticmethod
	def get_counts_by_date(queryset, date_field, since_date):
		"""Get daily subdomain counts for a queryset"""
		counts = queryset.filter(
			**{f"{date_field}__gte": since_date}
		).annotate(
			date=TruncDay(date_field)
		).values("date").annotate(
			count=Count('id')
		).order_by("date")
		
		return {item['date']: item['count'] for item in counts}

	@classmethod
	def get_project_timeline(cls, project, date_range):
		"""Get subdomain timeline data for a specific project"""
		raw_data = cls.get_counts_by_date(
			cls.objects.filter(scan_history__domain__project=project),
			'discovered_date',
			date_range[0]
		)
		
		results = []
		for date in date_range:
			aware_date = timezone.make_aware(datetime.combine(date, datetime.min.time()))
			results.append(raw_data.get(aware_date, 0))
		
		return results[::-1]

class SubScan(models.Model):
	id = models.AutoField(primary_key=True)
	type = models.CharField(max_length=100, blank=True, null=True)
	start_scan_date = models.DateTimeField()
	status = models.IntegerField()
	celery_ids = ArrayField(models.CharField(max_length=100), blank=True, default=list)
	scan_history = models.ForeignKey(ScanHistory, on_delete=models.CASCADE)
	subdomain = models.ForeignKey(Subdomain, on_delete=models.CASCADE)
	stop_scan_date = models.DateTimeField(null=True, blank=True)
	error_message = models.CharField(max_length=300, blank=True, null=True)
	engine = models.ForeignKey(EngineType, on_delete=models.CASCADE, blank=True, null=True)
	subdomain_subscan_ids = models.ManyToManyField('Subdomain', related_name='subdomain_subscan_ids', blank=True)

	def get_completed_ago(self):
		if self.stop_scan_date:
			return get_time_taken(timezone.now(), self.stop_scan_date)

	def get_total_time_taken(self):
		if self.stop_scan_date:
			return get_time_taken(self.stop_scan_date, self.start_scan_date)

	def get_elapsed_time(self):
		return get_time_taken(timezone.now(), self.start_scan_date)

	def get_task_name_str(self):
		return dict(ENGINE_DISPLAY_NAMES).get(self.type, 'Unknown')

	@classmethod
	def get_all_counts(cls, queryset):
		"""Aggregate total subscans and status distribution"""
		return queryset.aggregate(
			total=Count('id'),
			pending=Count('id', filter=models.Q(status=-1)),
			running=Count('id', filter=models.Q(status=1)),
			completed=Count('id', filter=models.Q(status=2)),
			failed=Count('id', filter=models.Q(status=0)),
			aborted=Count('id', filter=models.Q(status=3)),
			finalizing=Count('id', filter=models.Q(status=4))
		)

	@classmethod
	def get_project_counts(cls, project):
		"""Get subscan statistics for a specific project"""
		return cls.get_all_counts(
			cls.objects.filter(
				scan_history__domain__project=project
			)
		)

	@staticmethod
	def get_counts_by_date(queryset, date_field, since_date):
		"""Get daily subscan counts for a queryset"""
		counts = queryset.filter(
			**{f"{date_field}__gte": since_date}
		).annotate(
			date=TruncDay(date_field)
		).values("date").annotate(
			count=Count('id')
		).order_by("date")
		
		return {item['date']: item['count'] for item in counts}

	@classmethod
	def get_project_timeline(cls, project, date_range, status=None):
		"""Get subscan timeline data with optional status filter"""
		queryset = cls.objects.filter(scan_history__domain__project=project)
		
		if status is not None:
			queryset = queryset.filter(status=status)
		
		raw_data = cls.get_counts_by_date(
			queryset,
			'start_scan_date',
			date_range[0]
		)
		
		results = []
		for date in date_range:
			aware_date = timezone.make_aware(datetime.combine(date, datetime.min.time()))
			results.append(raw_data.get(aware_date, 0))
		
		return results[::-1]

class EndPoint(models.Model):
	id = models.AutoField(primary_key=True)
	scan_history = models.ForeignKey(ScanHistory, on_delete=models.CASCADE, null=True, blank=True)
	target_domain = models.ForeignKey(
		Domain, on_delete=models.CASCADE, null=True, blank=True)
	subdomain = models.ForeignKey(
		Subdomain,
		on_delete=models.CASCADE,
		null=True,
		blank=True)
	source = models.CharField(max_length=200, null=True, blank=True)
	http_url = models.CharField(max_length=30000)
	content_length = models.IntegerField(default=0, null=True, blank=True)
	page_title = models.CharField(max_length=30000, null=True, blank=True)
	http_status = models.IntegerField(default=0, null=True, blank=True)
	content_type = models.CharField(max_length=100, null=True, blank=True)
	discovered_date = models.DateTimeField(blank=True, null=True)
	response_time = models.FloatField(null=True, blank=True)
	webserver = models.CharField(max_length=1000, blank=True, null=True)
	is_default = models.BooleanField(null=True, blank=True, default=False)
	matched_gf_patterns = models.CharField(max_length=10000, null=True, blank=True)
	screenshot_path = models.CharField(max_length=1000, null=True, blank=True)
	techs = models.ManyToManyField('Technology', related_name='techs', blank=True)
	# used for subscans
	endpoint_subscan_ids = models.ManyToManyField('SubScan', related_name='endpoint_subscan_ids', blank=True)

	def __str__(self):
		return self.http_url

	@hybrid_property
	def is_alive(self):
		return self.http_status

	@classmethod
	def get_counts(cls, queryset):
		"""Get endpoint counts in a single query"""
		return {
			'total': queryset.count(),
			'alive': queryset.filter(http_status__gt=0).count()
		}

	@classmethod
	def get_project_counts(cls, project):
		"""Get endpoint counts for a specific project"""
		queryset = cls.objects.filter(scan_history__domain__project=project)
		return cls.get_counts(queryset)

	@staticmethod
	def get_counts_by_date(queryset, date_field, since_date):
		"""Get daily vulnerability counts for a queryset"""
		counts = queryset.filter(
			**{f"{date_field}__gte": since_date}
		).annotate(
			date=TruncDay(date_field)
		).values("date").annotate(
			count=Count('id')
		).order_by("date")
		
		return {item['date']: item['count'] for item in counts}

	@classmethod
	def get_project_timeline(cls, project, date_range):
		"""Get vulnerability timeline data for a specific project"""
		raw_data = cls.get_counts_by_date(
			cls.objects.filter(scan_history__domain__project=project),
			'discovered_date',
			date_range[0]
		)
		
		results = []
		for date in date_range:
			aware_date = timezone.make_aware(datetime.combine(date, datetime.min.time()))
			results.append(raw_data.get(aware_date, 0))
		
		return results[::-1]

class VulnerabilityTags(models.Model):
	id = models.AutoField(primary_key=True)
	name = models.CharField(max_length=100)

	def __str__(self):
		return self.name

	@classmethod
	def get_most_common(cls, vulnerabilities, limit=7):
		"""Get most common vulnerability tags"""
		return cls.objects.filter(
			vuln_tags__in=vulnerabilities
		).values(
			'name'
		).distinct().annotate(
			nused=Count('vuln_tags', filter=Q(vuln_tags__in=vulnerabilities))
		).order_by('-nused')[:limit]



class CveId(models.Model):
	id = models.AutoField(primary_key=True)
	name = models.CharField(max_length=100)

	def __str__(self):
		return self.name

	@classmethod
	def get_most_common(cls, vulnerabilities, limit=7):
		"""Get most common CVEs in vulnerabilities"""
		return cls.objects.filter(
			cve_ids__in=vulnerabilities
		).values(
			'name'
		).distinct().annotate(
			nused=Count('cve_ids', filter=Q(cve_ids__in=vulnerabilities))
		).order_by('-nused')[:limit]


class CweId(models.Model):
	id = models.AutoField(primary_key=True)
	name = models.CharField(max_length=100)

	def __str__(self):
		return self.name

	@classmethod
	def get_most_common(cls, vulnerabilities, limit=7):
		"""Get most common CWEs in vulnerabilities"""
		return cls.objects.filter(
			cwe_ids__in=vulnerabilities
		).values(
			'name'
		).distinct().annotate(
			nused=Count('cwe_ids', filter=Q(cwe_ids__in=vulnerabilities))
		).order_by('-nused')[:limit]


class LLMVulnerabilityReport(models.Model):
	url_path = models.CharField(max_length=2000)
	title = models.CharField(max_length=2500)
	description = models.TextField(null=True, blank=True)
	impact = models.TextField(null=True, blank=True)
	remediation = models.TextField(null=True, blank=True)
	references = models.TextField(null=True, blank=True)

	def __str__(self):
		return self.title

	@property
	def formatted_description(self):
		"""Format description as HTML with proper styling"""
		return convert_markdown_to_html(self.description)

	@property
	def formatted_impact(self):
		"""Format impact as HTML with proper styling"""
		return convert_markdown_to_html(self.impact)
	
	@property
	def formatted_remediation(self):
		"""Format remediation as HTML with proper styling"""
		return convert_markdown_to_html(self.remediation)
	
	@property
	def formatted_references(self):
		"""Format references as HTML with proper styling"""
		return convert_markdown_to_html(self.references)

class Vulnerability(models.Model):
	id = models.AutoField(primary_key=True)
	scan_history = models.ForeignKey(ScanHistory, on_delete=models.CASCADE, null=True, blank=True)
	source = models.CharField(max_length=200, null=True, blank=True)
	subdomain = models.ForeignKey(
		Subdomain,
		on_delete=models.CASCADE,
		null=True,
		blank=True)
	endpoint = models.ForeignKey(
		EndPoint,
		on_delete=models.CASCADE,
		blank=True,
		null=True)
	target_domain = models.ForeignKey(
		Domain, on_delete=models.CASCADE, null=True, blank=True)
	template = models.CharField(max_length=100, null=True, blank=True)
	template_url = models.CharField(max_length=2500, null=True, blank=True)
	template_id = models.CharField(max_length=200, null=True, blank=True)
	matcher_name = models.CharField(max_length=500, null=True, blank=True)
	name = models.CharField(max_length=2500)
	severity = models.IntegerField()
	description = models.TextField(null=True, blank=True)
	impact = models.TextField(null=True, blank=True)
	remediation = models.TextField(null=True, blank=True)

	extracted_results = ArrayField(
		models.CharField(max_length=5000), blank=True, null=True
	)

	tags = models.ManyToManyField('VulnerabilityTags', related_name='vuln_tags', blank=True)
	references = models.TextField(null=True, blank=True)
	cve_ids = models.ManyToManyField('CveId', related_name='cve_ids', blank=True)
	cwe_ids = models.ManyToManyField('CweId', related_name='cwe_ids', blank=True)

	cvss_metrics = models.CharField(max_length=500, null=True, blank=True)
	cvss_score = models.FloatField(null=True, blank=True, default=None)
	curl_command = models.CharField(max_length=15000, null=True, blank=True)
	type = models.CharField(max_length=100, null=True, blank=True)
	http_url = models.CharField(max_length=10000, null=True)
	discovered_date = models.DateTimeField(null=True)
	open_status = models.BooleanField(null=True, blank=True, default=True)
	hackerone_report_id = models.CharField(max_length=50, null=True, blank=True)
	request = models.TextField(blank=True, null=True)
	response = models.TextField(blank=True, null=True)
	is_llm_used = models.BooleanField(null=True, blank=True, default=False)

	# === ASM fork additions: EPSS / KEV enrichment & risk-based triage ===
	# Populated by the post-scan enrichment task (reNgine.tasks.asm_enrichment).
	# EPSS = FIRST exploit-prediction score (probability of exploitation in next 30 days).
	epss_score = models.FloatField(null=True, blank=True, default=None)
	epss_percentile = models.FloatField(null=True, blank=True, default=None)
	# KEV = CISA Known Exploited Vulnerabilities (evidence of active exploitation).
	is_kev = models.BooleanField(default=False)
	kev_date_added = models.DateField(null=True, blank=True)
	# Exposure of the affected asset, used as the volume filter in triage.
	exposure = models.CharField(max_length=20, null=True, blank=True)  # internet | internal | unknown
	# Triage tier (lower = more urgent): 1=KEV, 2=high-EPSS & exposed, 3=remaining, 4=info/non-exposed.
	priority_tier = models.IntegerField(null=True, blank=True)
	priority_reason = models.CharField(max_length=500, null=True, blank=True)
	enrichment_date = models.DateTimeField(null=True, blank=True)
	# Address given to the tool, which is not where it matched: running a test again
	# from the matched URL (/app/.env) would request /app/.env/.env and miss it.
	input_url = models.CharField(max_length=10000, null=True, blank=True)
	# === end ASM fork additions ===

	# used for subscans
	vuln_subscan_ids = models.ManyToManyField('SubScan', related_name='vuln_subscan_ids', blank=True)

	def __str__(self):
		cve_str = ', '.join(f'`{cve.name}`' for cve in self.cve_ids.all())
		severity = NUCLEI_REVERSE_SEVERITY_MAP[self.severity]
		return f'{self.http_url} | `{severity.upper()}` | `{self.name}` | `{cve_str}`'

	def get_severity(self):
		return self.severity

	def get_cve_str(self):
		return ', '.join(f'`{cve.name}`' for cve in self.cve_ids.all())

	def get_cwe_str(self):
		return ', '.join(f'`{cwe.name}`' for cwe in self.cwe_ids.all())

	def get_tags_str(self):
		return ', '.join(f'`{tag.name}`' for tag in self.tags.all())

	def get_refs_str(self):
		return self.references

	def get_path(self):
		return urlparse(self.http_url).path

	@classmethod
	def get_project_data(cls, project):
		"""Get vulnerability data for a specific project"""
		queryset = cls.objects.filter(scan_history__domain__project=project)
		return {
			'feed': queryset.order_by('-discovered_date')[:50],
			'most_common_cve': CveId.get_most_common(queryset),
			'most_common_cwe': CweId.get_most_common(queryset),
			'most_common_tags': VulnerabilityTags.get_most_common(queryset)
		}

	@staticmethod
	def get_counts_by_date(queryset, date_field, since_date):
		"""Get daily vulnerability counts for a queryset"""
		counts = queryset.filter(
			**{f"{date_field}__gte": since_date}
		).annotate(
			date=TruncDay(date_field)
		).values("date").annotate(
			count=Count('id')
		).order_by("date")
		
		return {item['date']: item['count'] for item in counts}

	@classmethod
	def get_project_timeline(cls, project, date_range):
		"""Get vulnerability timeline data for a specific project"""
		raw_data = cls.get_counts_by_date(
			cls.objects.filter(scan_history__domain__project=project),
			'discovered_date',
			date_range[0]
		)
		
		results = []
		for date in date_range:
			aware_date = timezone.make_aware(datetime.combine(date, datetime.min.time()))
			results.append(raw_data.get(aware_date, 0))
		
		return results[::-1]

	@property
	def formatted_description(self):
		"""Format description as HTML with proper styling"""
		return convert_markdown_to_html(self.description)

	@property
	def formatted_impact(self):
		"""Format impact as HTML with proper styling"""
		return convert_markdown_to_html(self.impact)
	
	@property
	def formatted_remediation(self):
		"""Format remediation as HTML with proper styling"""
		return convert_markdown_to_html(self.remediation)
	
	@property
	def formatted_references(self):
		"""Format references as HTML with proper styling"""
		return convert_markdown_to_html(self.references)


class ScanActivity(models.Model):
	id = models.AutoField(primary_key=True)
	scan_of = models.ForeignKey(ScanHistory, on_delete=models.CASCADE, blank=True, null=True)
	title = models.CharField(max_length=1000)
	name = models.CharField(max_length=1000)
	time = models.DateTimeField()
	status = models.IntegerField()
	error_message = models.CharField(max_length=300, blank=True, null=True)
	traceback = models.TextField(blank=True, null=True)
	celery_id = models.CharField(max_length=100, blank=True, null=True)

	def __str__(self):
		return str(self.title)


class Command(models.Model):
	id = models.AutoField(primary_key=True)
	scan_history = models.ForeignKey(ScanHistory, on_delete=models.CASCADE, blank=True, null=True)
	activity = models.ForeignKey(ScanActivity, on_delete=models.CASCADE, blank=True, null=True)
	command = models.TextField(blank=True, null=True)
	return_code = models.IntegerField(blank=True, null=True)
	output = models.TextField(blank=True, null=True)
	time = models.DateTimeField()

	def __str__(self):
		return str(self.command)


class Waf(models.Model):
	id = models.AutoField(primary_key=True)
	name = models.CharField(max_length=500)
	manufacturer = models.CharField(max_length=500, blank=True, null=True)

	def __str__(self):
		return str(self.name)


class Technology(models.Model):
	id = models.AutoField(primary_key=True)
	name = models.CharField(max_length=500, blank=True, null=True)

	def __str__(self):
		return str(self.name)

	@classmethod
	def get_project_data(cls, project):
		"""Get technology data for a specific project"""
		subdomains = Subdomain.objects.filter(
			scan_history__domain__project=project
		)
		return {
			'most_used': cls.get_most_used(subdomains)
		}

	@classmethod
	def get_most_used(cls, subdomains, limit=10):
		"""Get most used technologies"""
		return cls.objects.filter(
			technologies__in=subdomains
		).values('name').annotate(
			count=Count('name')
		).order_by('-count')[:limit]


class CountryISO(models.Model):
	id = models.AutoField(primary_key=True)
	iso = models.CharField(max_length=10, blank=True)
	name = models.CharField(max_length=100, blank=True)

	def __str__(self):
		return str(self.name)

	@classmethod
	def get_project_data(cls, project):
		"""Get country data for a specific project"""
		ip_addresses = IpAddress.objects.filter(
			ip_addresses__in=Subdomain.objects.filter(
				scan_history__domain__project=project
			)
		)
		return {
			'asset_countries': cls.get_asset_countries(ip_addresses)
		}

	@classmethod
	def get_asset_countries(cls, ip_addresses):
		"""Get countries for assets"""
		return cls.objects.filter(
			ipaddress__in=ip_addresses
		).annotate(
			count=Count('iso')
		).order_by('-count')


class IpAddress(models.Model):
	id = models.AutoField(primary_key=True)
	address = models.CharField(max_length=100, blank=True, null=True)
	is_cdn = models.BooleanField(default=False)
	geo_iso = models.ForeignKey(
		CountryISO, on_delete=models.CASCADE, null=True, blank=True)
	version = models.IntegerField(blank=True, null=True)
	is_private = models.BooleanField(default=False)
	reverse_pointer = models.CharField(max_length=100, blank=True, null=True)
	# this is used for querying which ip was discovered during subcan
	ip_subscan_ids = models.ManyToManyField('SubScan', related_name='ip_subscan_ids')

	def __str__(self):
		return str(self.address)

	@classmethod
	def get_project_data(cls, project):
		"""Get IP address data for a specific project"""
		base_query = cls.objects.filter(
			ip_addresses__in=Subdomain.objects.filter(
				scan_history__domain__project=project
			)
		)
		return {
			'total_count': base_query.count(),
			'most_used': cls.get_most_used(base_query)
		}

	@classmethod
	def get_most_used(cls, queryset, subdomains=None, limit=7):
		"""Get most common IP addresses with count annotation"""
		return queryset.annotate(
			count=Count('ip_addresses')
		).order_by('-count').exclude(
			ip_addresses__isnull=True
		)[:limit]


class Port(models.Model):
	id = models.AutoField(primary_key=True)
	number = models.IntegerField(default=0)
	is_uncommon = models.BooleanField(default=False)
	service_name = models.CharField(max_length=255, blank=True, null=True)
	description = models.CharField(max_length=1000, blank=True, null=True)
	ip_address = models.ForeignKey(
		'IpAddress', 
		on_delete=models.CASCADE, 
		related_name='ports',
		null=True,
		blank=True
	)

	class Meta:
		unique_together = ('ip_address', 'number')

	def __str__(self):
		return str(self.number)

	@classmethod
	def get_project_data(cls, project):
		"""Get port data for a specific project"""
		ip_addresses = IpAddress.objects.filter(
			ip_addresses__in=Subdomain.objects.filter(
				scan_history__domain__project=project
			)
		)
		return {
			'most_used': cls.get_most_used(ip_addresses)
		}

	@classmethod
	def get_most_used(cls, ip_addresses, limit=10):
		"""Get most used ports"""
		return cls.objects.filter(
			ip_address__in=ip_addresses
		).values(
			'number', 'service_name'
		).annotate(
			count=Count('number')
		).order_by('-count')[:limit]


class DirectoryFile(models.Model):
	id = models.AutoField(primary_key=True)
	length = models.IntegerField(default=0)
	lines = models.IntegerField(default=0)
	http_status = models.IntegerField(default=0)
	words = models.IntegerField(default=0)
	name = models.CharField(max_length=500, blank=True, null=True)
	url = models.CharField(max_length=5000, blank=True, null=True)
	content_type = models.CharField(max_length=100, blank=True, null=True)

	class Meta:
		# Indexes for performance without unique constraints
		indexes = [
			models.Index(fields=['name', 'url', 'http_status']),
			models.Index(fields=['http_status']),
		]

	def __str__(self):
		return str(self.name)


class DirectoryScan(models.Model):
	id = models.AutoField(primary_key=True)
	command_line = models.CharField(max_length=5000, blank=True, null=True)
	directory_files = models.ManyToManyField('DirectoryFile', related_name='directory_files', blank=True)
	scanned_date = models.DateTimeField(null=True)
	# this is used for querying which ip was discovered during subcan
	dir_subscan_ids = models.ManyToManyField('SubScan', related_name='dir_subscan_ids', blank=True)


class MetaFinderDocument(models.Model):
	id = models.AutoField(primary_key=True)
	scan_history = models.ForeignKey(ScanHistory, on_delete=models.CASCADE, null=True, blank=True)
	target_domain = models.ForeignKey(
		Domain, on_delete=models.CASCADE, null=True, blank=True)
	subdomain = models.ForeignKey(
		Subdomain,
		on_delete=models.CASCADE,
		null=True,
		blank=True)
	doc_name = models.CharField(max_length=1000, null=True, blank=True)
	url = models.CharField(max_length=10000, null=True, blank=True)
	title = models.CharField(max_length=1000, null=True, blank=True)
	author = models.CharField(max_length=1000, null=True, blank=True)
	producer = models.CharField(max_length=1000, null=True, blank=True)
	creator = models.CharField(max_length=1000, null=True, blank=True)
	os = models.CharField(max_length=1000, null=True, blank=True)
	http_status = models.IntegerField(default=0, null=True, blank=True)
	creation_date = models.CharField(max_length=1000, blank=True, null=True)
	modified_date = models.CharField(max_length=1000, blank=True, null=True)


class Email(models.Model):
	id = models.AutoField(primary_key=True)
	address = models.CharField(max_length=200, blank=True, null=True)
	password = models.CharField(max_length=200, blank=True, null=True)

class Employee(models.Model):
	id = models.AutoField(primary_key=True)
	name = models.CharField(max_length=1000, null=True, blank=True)
	designation = models.CharField(max_length=1000, null=True, blank=True)


class Dork(models.Model):
	id = models.AutoField(primary_key=True)
	type = models.CharField(max_length=500, null=True, blank=True)
	url = models.CharField(max_length=10000, null=True, blank=True)


class S3Bucket(models.Model):
	id = models.AutoField(primary_key=True)
	name = models.CharField(max_length=500, null=True, blank=True)
	region = models.CharField(max_length=500, null=True, blank=True)
	provider = models.CharField(max_length=100, null=True, blank=True)
	owner_id = models.CharField(max_length=250, null=True, blank=True)
	owner_display_name = models.CharField(max_length=250, null=True, blank=True)
	perm_auth_users_read = models.IntegerField(default=0)
	perm_auth_users_write = models.IntegerField(default=0)
	perm_auth_users_read_acl = models.IntegerField(default=0)
	perm_auth_users_write_acl = models.IntegerField(default=0)
	perm_auth_users_full_control = models.IntegerField(default=0)
	perm_all_users_read = models.IntegerField(default=0)
	perm_all_users_write = models.IntegerField(default=0)
	perm_all_users_read_acl = models.IntegerField(default=0)
	perm_all_users_write_acl = models.IntegerField(default=0)
	perm_all_users_full_control = models.IntegerField(default=0)
	num_objects = models.IntegerField(default=0)
	size = models.IntegerField(default=0)



# ======================================================================
# ASM fork additions: scan-to-scan diffing and KEV catalog cache
# ----------------------------------------------------------------------
# Kept in a clearly delimited block at the end of the file so that
# upstream (rengine-ng) updates to the models above rarely conflict.
# ======================================================================

# Triage priority tiers (lower value = higher urgency).
PRIORITY_TIER_KEV = 1          # Actively exploited (CISA KEV) -> top priority, regardless of EPSS.
PRIORITY_TIER_EXPLOITABLE = 2  # High EPSS AND internet-exposed asset.
PRIORITY_TIER_STANDARD = 3     # Everything else with a real severity.
PRIORITY_TIER_LOW = 4          # Informational or non-exposed.

PRIORITY_TIER_CHOICES = (
	(PRIORITY_TIER_KEV, 'KEV - actively exploited'),
	(PRIORITY_TIER_EXPLOITABLE, 'Likely exploitable & exposed'),
	(PRIORITY_TIER_STANDARD, 'Standard'),
	(PRIORITY_TIER_LOW, 'Low / non-exposed'),
)


class ScanDiff(models.Model):
	"""Snapshot of what changed between two scans of the same domain.

	Built by the post-scan diff task by comparing the current ScanHistory
	with the most recent previous completed scan of the same Domain.
	The *_detail JSONFields store the actual items; the counters are kept
	denormalized for fast dashboard/alert rendering.
	"""
	id = models.AutoField(primary_key=True)
	domain = models.ForeignKey(Domain, on_delete=models.CASCADE, related_name='scan_diffs')
	current_scan = models.ForeignKey(
		ScanHistory, on_delete=models.CASCADE, related_name='diff_as_current')
	previous_scan = models.ForeignKey(
		ScanHistory, on_delete=models.SET_NULL, null=True, blank=True,
		related_name='diff_as_previous')
	created_at = models.DateTimeField(default=timezone.now)

	# Vulnerability deltas
	vulns_added = models.IntegerField(default=0)
	vulns_removed = models.IntegerField(default=0)
	vulns_unchanged = models.IntegerField(default=0)
	# Highest-priority new finding in this diff (1=KEV ... 4=low); null if none added.
	max_new_priority_tier = models.IntegerField(null=True, blank=True)

	# Port / asset deltas
	ports_opened = models.IntegerField(default=0)
	ports_closed = models.IntegerField(default=0)
	subdomains_added = models.IntegerField(default=0)
	subdomains_removed = models.IntegerField(default=0)

	# Detailed payloads (lists of dicts) for drill-down and export.
	vulns_added_detail = models.JSONField(default=list, blank=True)
	vulns_removed_detail = models.JSONField(default=list, blank=True)
	ports_detail = models.JSONField(default=dict, blank=True)
	subdomains_detail = models.JSONField(default=dict, blank=True)

	# AI digest generated from this diff (stored so it is not recomputed).
	ai_digest = models.TextField(null=True, blank=True)
	ai_digest_at = models.DateTimeField(null=True, blank=True)

	# Alerting bookkeeping
	notified = models.BooleanField(default=False)  # every channel turned on got the message
	alert = models.JSONField(default=dict, blank=True)  # {'sent': [channels], 'failed': {channel: reason}, 'at'}

	class Meta:
		ordering = ['-created_at']

	def __str__(self):
		return f'Diff {self.domain} | scan {self.current_scan_id} vs {self.previous_scan_id}'

	def has_changes(self):
		return any([
			self.vulns_added, self.vulns_removed,
			self.ports_opened, self.ports_closed,
			self.subdomains_added, self.subdomains_removed,
		])


class KevCatalog(models.Model):
	"""Local cache of the CISA Known Exploited Vulnerabilities catalog.

	Updated on demand from the interface, so enrichment can test KEV membership
	with a single local lookup instead of calling CISA per CVE.
	"""
	id = models.AutoField(primary_key=True)
	cve_id = models.CharField(max_length=50, unique=True, db_index=True)
	vulnerability_name = models.CharField(max_length=1000, null=True, blank=True)
	vendor_project = models.CharField(max_length=500, null=True, blank=True)
	product = models.CharField(max_length=500, null=True, blank=True)
	date_added = models.DateField(null=True, blank=True)
	due_date = models.DateField(null=True, blank=True)
	known_ransomware_use = models.CharField(max_length=50, null=True, blank=True)
	notes = models.TextField(null=True, blank=True)
	fetched_at = models.DateTimeField(default=timezone.now)

	class Meta:
		verbose_name_plural = 'KEV catalog entries'

	def __str__(self):
		return self.cve_id


class Certificate(models.Model):
	"""TLS certificate given by a website, read with its page. Goes away with the row of its address."""
	id = models.AutoField(primary_key=True)
	subdomain = models.ForeignKey(Subdomain, on_delete=models.CASCADE, related_name='certificates')
	port = models.IntegerField(default=443)
	not_before = models.DateTimeField(null=True, blank=True)
	not_after = models.DateTimeField()
	subject = models.CharField(max_length=300, blank=True, default='')
	names = models.JSONField(default=list, blank=True)
	issuer = models.CharField(max_length=300, blank=True, default='')
	fingerprint = models.CharField(max_length=64, blank=True, default='')
	self_signed = models.BooleanField(default=False)
	mismatched = models.BooleanField(default=False)
	seen_at = models.DateTimeField(default=timezone.now)

	class Meta:
		constraints = [models.UniqueConstraint(fields=['subdomain', 'port'], name='asm_certificate_once')]

	@property
	def expired(self):
		return self.not_after < timezone.now()

	def __str__(self):
		return f'{self.subdomain} :{self.port} {self.not_after:%Y-%m-%d}'


class EpssScore(models.Model):
	"""Last known EPSS score of a CVE, used when the EPSS site does not answer."""
	id = models.AutoField(primary_key=True)
	cve_id = models.CharField(max_length=50, unique=True)
	# None: the site answered that this CVE has no score.
	epss = models.FloatField(null=True, blank=True)
	percentile = models.FloatField(null=True, blank=True)
	score_date = models.DateField(null=True, blank=True)
	fetched_at = models.DateTimeField(default=timezone.now)

	def __str__(self):
		return f'{self.cve_id} {self.epss}'


# === ASM fork: scope guardrail ===
class ScopePolicy(models.Model):
	"""Per-project scope enforcement.

	When strict_mode is on, a scan whose target is not covered by an active
	ScopeRule of the project is blocked before it starts. Default off, so the
	operator's own assets are never hindered.
	"""
	id = models.AutoField(primary_key=True)
	project = models.OneToOneField(
		'dashboard.Project', on_delete=models.CASCADE, related_name='scope_policy')
	strict_mode = models.BooleanField(default=False)
	updated_at = models.DateTimeField(default=timezone.now)

	class Meta:
		verbose_name_plural = 'Scope policies'

	def __str__(self):
		return f'ScopePolicy(project={self.project_id}, strict={self.strict_mode})'


class ScopeRule(models.Model):
	"""An authorized target pattern for a project (scope allowlist entry).

	`pattern` is matched against the scanned domain name: an exact host
	('example.com'), a wildcard ('*.example.com'), or a bare domain which also covers its
	subdomains. `mandate_reference` records the written authorization (contract
	number, date, ...).
	"""
	id = models.AutoField(primary_key=True)
	project = models.ForeignKey(
		'dashboard.Project', on_delete=models.CASCADE, related_name='scope_rules')
	pattern = models.CharField(max_length=300)
	mandate_reference = models.CharField(max_length=500, null=True, blank=True)
	is_active = models.BooleanField(default=True)
	created_at = models.DateTimeField(default=timezone.now)

	class Meta:
		unique_together = ('project', 'pattern')

	def __str__(self):
		return f'{self.pattern} (project {self.project_id})'
# === end ASM fork ===


# === ASM fork: AI provider registry ===
class AIProvider(models.Model):
	"""A configurable LLM endpoint for the ASM AI layer.

	Any OpenAI-compatible endpoint works by setting base_url + api_key + model:
	  - OpenAI      -> https://api.openai.com/v1
	  - Anthropic   -> https://api.anthropic.com/v1
	  - OpenRouter  -> https://openrouter.ai/api/v1  (Claude, Gemini, ...)
	  - Ollama (local) -> http://ollama:11434/v1     (no api_key needed)

	The ASM AI features pick the provider flagged is_default (and is_active),
	falling back to the first active one. Kept separate from reNgine's own LLM
	config so the core LLM features stay untouched.
	"""
	id = models.AutoField(primary_key=True)
	name = models.CharField(max_length=100, unique=True)
	base_url = models.CharField(max_length=500, default='http://ollama:11434/v1')
	api_key = models.CharField(max_length=500, null=True, blank=True)
	model = models.CharField(max_length=200)
	is_active = models.BooleanField(default=True)
	is_default = models.BooleanField(default=False)
	max_tokens = models.IntegerField(default=1024)
	temperature = models.FloatField(default=0.3)
	created_at = models.DateTimeField(default=timezone.now)

	class Meta:
		ordering = ['-is_default', 'name']

	def __str__(self):
		flag = ' [default]' if self.is_default else ''
		return f'{self.name} ({self.model}){flag}'
# === end ASM fork ===


# === ASM fork: vulnerability lifecycle register (the "cahier") ===
# States set by the tool, always from an observation. Only a recheck that really
# ran can close a finding, or a person when no recheck can conclude (see
# reNgine.asm.lifecycle).
VULN_STATUS_NEW = 'new'
VULN_STATUS_OPEN = 'open'
VULN_STATUS_FIXED = 'fixed'
VULN_STATUS_NOT_EXPOSED = 'not_exposed'
VULN_STATUS_REAPPEARED = 'reappeared'
VULN_STATUS_CHOICES = (
	(VULN_STATUS_NEW, 'Nouvelle'),
	(VULN_STATUS_OPEN, 'Ouverte'),
	(VULN_STATUS_FIXED, 'Corrigée'),
	(VULN_STATUS_NOT_EXPOSED, 'Plus exposée'),
	(VULN_STATUS_REAPPEARED, 'Réapparue'),
)
VULN_STATUS_ACTIVE = (VULN_STATUS_NEW, VULN_STATUS_OPEN, VULN_STATUS_REAPPEARED)

# Human risk disposition (ISO 27005 / NIST RMF): decided by a PERSON with a
# justification, never automatically. 'remediate' is the default (to act on).
DISPOSITION_REMEDIATE = 'remediate'
DISPOSITION_FALSE_POSITIVE = 'false_positive'
DISPOSITION_RISK_ACCEPTED = 'risk_accepted'
DISPOSITION_NOT_OURS = 'not_ours'
DISPOSITION_WONT_FIX = 'wont_fix'  # kept for old rows, no longer offered: it is an accepted risk
DISPOSITION_CHOICES = (
	(DISPOSITION_REMEDIATE, 'À traiter'),
	(DISPOSITION_RISK_ACCEPTED, 'Risque accepté'),
	(DISPOSITION_FALSE_POSITIVE, 'Faux positif'),
	(DISPOSITION_NOT_OURS, 'Pas à nous'),
	(DISPOSITION_WONT_FIX, 'Ne pas corriger'),
)


# What a targeted recheck proved (see reNgine.asm.recheck).
CHECK_PRESENT = 'present'            # the test ran and found it again
CHECK_ABSENT = 'absent'              # the test ran, the service answered, nothing found
CHECK_UNREACHABLE = 'unreachable'    # the name or the port no longer answers
CHECK_BLOCKED = 'blocked'            # a firewall probably answered: a person must look
CHECK_INCONCLUSIVE = 'inconclusive'  # nothing can be concluded: the state is kept
CHECK_RESULT_CHOICES = (
	(CHECK_PRESENT, 'Toujours présente'),
	(CHECK_ABSENT, 'Plus présente'),
	(CHECK_UNREACHABLE, 'Service injoignable'),
	(CHECK_BLOCKED, 'Test bloqué'),
	(CHECK_INCONCLUSIVE, 'Impossible à vérifier'),
)


class VulnerabilityLifecycle(models.Model):
	"""One row per logical vulnerability: test (template_id) + host + port.

	The row is a summary. Everything that happened is in its journal
	(VulnerabilityEvent), and the summary is recomputed from it by
	reNgine.asm.lifecycle: never set the state or the disposition by hand.
	"""
	id = models.AutoField(primary_key=True)
	domain = models.ForeignKey(Domain, on_delete=models.CASCADE, related_name='vuln_lifecycles')
	vuln_key = models.CharField(max_length=600)
	template_id = models.CharField(max_length=300, null=True, blank=True)
	subdomain_name = models.CharField(max_length=300, null=True, blank=True)
	port = models.IntegerField(null=True, blank=True)
	name = models.CharField(max_length=2500, null=True, blank=True)
	severity = models.IntegerField(null=True, blank=True)
	priority_tier = models.IntegerField(null=True, blank=True)
	status = models.CharField(max_length=20, choices=VULN_STATUS_CHOICES, default=VULN_STATUS_NEW)
	first_seen_date = models.DateTimeField(default=timezone.now)
	last_seen_date = models.DateTimeField(null=True, blank=True)
	first_seen_scan = models.ForeignKey(ScanHistory, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	last_seen_scan = models.ForeignKey(ScanHistory, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	times_seen = models.IntegerField(default=0)
	# Scans that did not report it since the last detection. Information only.
	consecutive_missing = models.IntegerField(default=0)
	engines_seen = models.JSONField(default=list, blank=True)
	# Most recent raw Vulnerability row for this key (for technical details).
	last_vuln = models.ForeignKey(
		'Vulnerability', on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	# What is needed to run the very same test again, kept even if the scan is
	# deleted: {source, type, template, inputs: [...], url}.
	recheck_data = models.JSONField(default=dict, blank=True)
	# Last targeted recheck (see reNgine.asm.recheck).
	last_checked_at = models.DateTimeField(null=True, blank=True)
	last_check_result = models.CharField(
		max_length=20, choices=CHECK_RESULT_CHOICES, blank=True, default='')
	check_requested_at = models.DateTimeField(null=True, blank=True)
	unreachable_since = models.DateTimeField(null=True, blank=True)
	# False for a 'fixed' inherited from the old rule (two scans without it).
	fix_verified = models.BooleanField(default=False)
	# Human risk disposition: summary of the last decision of the journal.
	disposition = models.CharField(
		max_length=20, choices=DISPOSITION_CHOICES, default=DISPOSITION_REMEDIATE)
	disposition_reason = models.TextField(null=True, blank=True)
	disposition_by = models.ForeignKey(
		User, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	disposition_at = models.DateTimeField(null=True, blank=True)
	review_date = models.DateField(null=True, blank=True)
	# Why a person should look at the decision again (expired, port split...).
	review_note = models.CharField(max_length=500, blank=True, default='')
	updated_at = models.DateTimeField(default=timezone.now)

	class Meta:
		unique_together = ('domain', 'vuln_key')
		ordering = ['-updated_at']

	def __str__(self):
		return f'{self.vuln_key} [{self.status}] (domain {self.domain_id})'


EVENT_IMPORTED = 'imported'
EVENT_SEEN = 'seen'
EVENT_SEEN_ALONE = 'seen_alone'  # by a test of one address, started by a person
EVENT_NOT_SEEN = 'not_seen'
EVENT_CHECK = 'check'
EVENT_CONFIRMED = 'confirmed'
EVENT_DECISION = 'decision'
EVENT_DECISION_EXPIRED = 'expired'
EVENT_PRIORITY = 'priority'
EVENT_CHOICES = (
	(EVENT_IMPORTED, 'Reprise de l\'ancien registre'),
	(EVENT_SEEN, 'Vue par un scan'),
	(EVENT_SEEN_ALONE, 'Vue par un test d\'une seule adresse'),
	(EVENT_NOT_SEEN, 'Non vue par un scan'),
	(EVENT_CHECK, 'Revérification'),
	(EVENT_CONFIRMED, 'Correction confirmée'),
	(EVENT_DECISION, 'Décision'),
	(EVENT_DECISION_EXPIRED, 'Décision expirée'),
	(EVENT_PRIORITY, 'Priorité changée'),
)

class VulnerabilityEvent(models.Model):
	"""Append-only journal of the register: what was observed, what was decided,
	when, by whom. An entry is never changed nor removed by the application; it
	only disappears with the target it belongs to, or if an administrator removes
	what a deleted scan wrote (asm_forget_scan)."""
	id = models.AutoField(primary_key=True)
	lifecycle = models.ForeignKey(
		VulnerabilityLifecycle, on_delete=models.CASCADE, related_name='events')
	kind = models.CharField(max_length=20, choices=EVENT_CHOICES)
	result = models.CharField(max_length=20, choices=CHECK_RESULT_CHOICES, blank=True, default='')
	# When it happened, which is not when it was written: scans may be processed
	# late or out of order.
	occurred_at = models.DateTimeField()
	recorded_at = models.DateTimeField(default=timezone.now)
	scan = models.ForeignKey(ScanHistory, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	author = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	author_name = models.CharField(max_length=150, blank=True, default='')
	details = models.JSONField(default=dict, blank=True)

	class Meta:
		ordering = ['occurred_at', 'id']
		constraints = [
			# A scan counts once for a finding, however often it is processed.
			models.UniqueConstraint(
				fields=['lifecycle', 'scan', 'kind'],
				condition=models.Q(kind__in=['seen', 'not_seen']),
				name='asm_event_once_per_scan'),
		]

	def save(self, *args, **kwargs):
		if self.pk and not self._state.adding:
			raise ValueError('The vulnerability journal is append-only')
		super().save(*args, **kwargs)

	def delete(self, *args, **kwargs):
		raise ValueError('The vulnerability journal is append-only')

	def __str__(self):
		return f'{self.kind} {self.result} @ {self.occurred_at:%Y-%m-%d %H:%M} (lifecycle {self.lifecycle_id})'
# === end ASM fork ===


# === ASM fork: inventory that does not depend on the scans ===

class Asset(models.Model):
	"""One address of the inventory, with the dates that must survive the scans.

	Written when a scan ends. What an address looks like (title, IP, technologies) stays
	in Subdomain, one row per scan; see reNgine/asm/inventory.py."""
	domain = models.ForeignKey(Domain, on_delete=models.CASCADE, related_name='assets')
	name = models.CharField(max_length=300)
	first_seen = models.DateTimeField()
	last_answered = models.DateTimeField(null=True, blank=True)

	class Meta:
		constraints = [models.UniqueConstraint(fields=['domain', 'name'], name='asm_asset_once')]

	def __str__(self):
		return self.name


class AssetPort(models.Model):
	"""One open port of an address, from the day it was found to the day it was closed.

	Silence is not proof: see reNgine.asm.inventory.record_ports for what closes it."""
	asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='ports')
	ip = models.CharField(max_length=45)
	number = models.PositiveIntegerField()
	first_seen = models.DateTimeField()
	last_seen = models.DateTimeField()
	missed = models.PositiveSmallIntegerField(default=0)  # looks in a row without an answer
	missed_since = models.DateTimeField(null=True, blank=True)
	closed_at = models.DateTimeField(null=True, blank=True)

	class Meta:
		constraints = [models.UniqueConstraint(fields=['asset', 'ip', 'number'], name='asm_port_once')]

	def __str__(self):
		return f'{self.asset} {self.ip}:{self.number}'


# === ASM fork: register of the exposures ===
# Not vulnerabilities: things open to the Internet, or about to expire, that wait for a
# decision. Same principles as the register of the vulnerabilities, in reNgine/asm/exposures.py.

EXPOSURE_SERVICE, EXPOSURE_CERTIFICATE, EXPOSURE_DOMAIN = 'service', 'certificate', 'domain'
EXPOSURE_KINDS = (
	(EXPOSURE_SERVICE, 'Service sensible'), (EXPOSURE_CERTIFICATE, 'Certificat'), (EXPOSURE_DOMAIN, 'Domaine'),
	('email', 'Protection e-mail'), ('abandoned', 'Nom abandonné'))
EXPOSURE_OPEN, EXPOSURE_BACK, EXPOSURE_FIXED, EXPOSURE_GONE = 'open', 'reappeared', 'fixed', 'not_exposed'
EXPOSURE_ACTIVE = (EXPOSURE_OPEN, EXPOSURE_BACK)
EXPOSURE_STATUSES = ((EXPOSURE_OPEN, 'Présente'), (EXPOSURE_BACK, 'Réapparue'), (EXPOSURE_FIXED, 'Réglée'), (EXPOSURE_GONE, 'Plus visible'))
TO_HANDLE, INTENDED, LET_EXPIRE = 'remediate', 'intended', 'let_expire'
EXPOSURE_DECISIONS = ((TO_HANDLE, 'À traiter'), (INTENDED, 'C’est voulu'), (LET_EXPIRE, 'À laisser expirer'))


class Exposure(models.Model):
	domain = models.ForeignKey(Domain, on_delete=models.CASCADE, related_name='exposures')
	kind = models.CharField(max_length=20, choices=EXPOSURE_KINDS)
	key = models.CharField(max_length=400)
	host = models.CharField(max_length=300)  # main address, or name of the domain
	port = models.PositiveIntegerField(null=True, blank=True)
	problem = models.CharField(max_length=40)  # port number, 'expired', 'expiring'...
	facts = models.JSONField(default=dict, blank=True)
	end = models.DateTimeField(null=True, blank=True)  # end of the certificate or of the domain
	status = models.CharField(max_length=20, choices=EXPOSURE_STATUSES, default=EXPOSURE_OPEN)
	first_seen = models.DateTimeField()
	last_seen = models.DateTimeField()
	closed_at = models.DateTimeField(null=True, blank=True)
	check_requested_at = models.DateTimeField(null=True, blank=True)
	checked_at = models.DateTimeField(null=True, blank=True)
	check_result = models.CharField(max_length=20, blank=True, default='')  # present, absent, silent
	disposition = models.CharField(max_length=20, choices=EXPOSURE_DECISIONS, default=TO_HANDLE)
	accepted = models.CharField(max_length=40, blank=True, default='')  # the problem that was accepted
	reason = models.TextField(blank=True, default='')
	review_date = models.DateField(null=True, blank=True)
	decided_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	decided_by_name = models.CharField(max_length=150, blank=True, default='')
	decided_at = models.DateTimeField(null=True, blank=True)

	class Meta:
		constraints = [models.UniqueConstraint(fields=['domain', 'key'], name='asm_exposure_once')]

	@property
	def active(self):
		return self.status in EXPOSURE_ACTIVE

	def __str__(self):
		return self.key


class ExposureEvent(models.Model):
	"""Journal of an exposure: seen, back, worse, check, closed, confirmed, decision, due."""
	exposure = models.ForeignKey(Exposure, on_delete=models.CASCADE, related_name='events')
	kind = models.CharField(max_length=20)
	at = models.DateTimeField()
	author = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	author_name = models.CharField(max_length=150, blank=True, default='')
	details = models.JSONField(default=dict, blank=True)

	class Meta:
		ordering = ['at', 'id']


class DnsFact(models.Model):
	"""Last answer of the DNS about one of our names. See reNgine/asm/names.py."""
	domain = models.ForeignKey(Domain, on_delete=models.CASCADE, related_name='dns_facts')
	kind = models.CharField(max_length=20)  # email, abandoned
	name = models.CharField(max_length=300)
	problem = models.CharField(max_length=40, blank=True, default='')  # '' when all is well
	facts = models.JSONField(default=dict, blank=True)
	seen_at = models.DateTimeField()

	class Meta:
		constraints = [models.UniqueConstraint(fields=['domain', 'kind', 'name'], name='asm_dns_fact_once')]

	def __str__(self):
		return f'{self.kind} {self.name}'


# === ASM fork: what the discovery found and that nobody has recognised yet ===

LEAD_WAITING, LEAD_OURS, LEAD_PROVIDER, LEAD_FOREIGN = 'waiting', 'ours', 'provider', 'not_ours'
LEAD_ANSWERS = ((LEAD_WAITING, 'À examiner'), (LEAD_OURS, 'À nous'), (LEAD_PROVIDER, 'Prestataire'), (LEAD_FOREIGN, 'Pas à nous'))


class Lead(models.Model):
	"""A domain or an IP that looks linked to the project. Nothing is ever sent to it
	before a person answers « À nous »; see reNgine/asm/leads.py."""
	project = models.ForeignKey('dashboard.Project', on_delete=models.CASCADE, related_name='leads')
	name = models.CharField(max_length=300)
	kind = models.CharField(max_length=10, default='domain')  # domain, ip, range
	reasons = models.JSONField(default=list, blank=True)  # [{'why': code, 'via': name, 'strength': 1..3}]
	strength = models.PositiveSmallIntegerField(default=1)  # 3 strong, 2 medium, 1 weak
	first_seen = models.DateTimeField()
	last_seen = models.DateTimeField()
	answer = models.CharField(max_length=20, choices=LEAD_ANSWERS, default=LEAD_WAITING)
	note = models.TextField(blank=True, default='')
	answered_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
	answered_by_name = models.CharField(max_length=150, blank=True, default='')
	answered_at = models.DateTimeField(null=True, blank=True)

	class Meta:
		constraints = [models.UniqueConstraint(fields=['project', 'name'], name='asm_lead_once')]

	def __str__(self):
		return self.name


class Lookalike(models.Model):
	"""A registered domain that looks like one of ours. See reNgine/asm/lookalikes.py."""
	project = models.ForeignKey('dashboard.Project', on_delete=models.CASCADE, related_name='lookalikes')
	name = models.CharField(max_length=300)
	root = models.CharField(max_length=300)  # the domain of ours it looks like
	how = models.CharField(max_length=20)    # same, ending, word, missing, double, swap, hyphen, near
	mail = models.BooleanField(default=False)  # it can receive e-mail
	site = models.BooleanField(default=False)  # it leads to a server
	first_seen = models.DateTimeField(default=timezone.now)
	last_seen = models.DateTimeField(default=timezone.now)
	answer = models.CharField(max_length=10, blank=True, default='')  # '', ours, bad, harmless
	answered_by_name = models.CharField(max_length=150, blank=True, default='')
	answered_at = models.DateTimeField(null=True, blank=True)

	class Meta:
		constraints = [models.UniqueConstraint(fields=['project', 'name'], name='asm_lookalike_once')]

	def __str__(self):
		return self.name


class LookalikeSearch(models.Model):
	"""The last search of a project, always asked by a person."""
	project = models.ForeignKey('dashboard.Project', on_delete=models.CASCADE, related_name='+')
	asked_by_name = models.CharField(max_length=150, blank=True, default='')
	asked_at = models.DateTimeField(default=timezone.now)
	done_at = models.DateTimeField(null=True, blank=True)
	asked = models.PositiveIntegerField(default=0)   # names asked to the DNS
	silent = models.PositiveIntegerField(default=0)  # the ones that got no answer
	problem = models.CharField(max_length=10, blank=True, default='')  # liar, silent


# === ASM fork: who the IP addresses belong to, from the public registries ===

class Network(models.Model):
	"""A range of addresses as its registry describes it, kept so as to ask only once.
	See reNgine/asm/networks.py."""
	first = models.CharField(max_length=45)
	last = models.CharField(max_length=45)
	name = models.CharField(max_length=255, blank=True, default='')   # the one of the registry: EXAMPLE-NET
	owner = models.CharField(max_length=255, blank=True, default='')
	about = models.JSONField(default=list, blank=True)  # the texts that name the owner, compared with our names
	handle = models.CharField(max_length=100, blank=True, default='')  # the organisation, in the registry
	server = models.CharField(max_length=200, blank=True, default='')
	country = models.CharField(max_length=10, blank=True, default='')
	asn = models.PositiveBigIntegerField(null=True, blank=True)  # None: not asked, 0: announced by nobody
	as_name = models.CharField(max_length=255, blank=True, default='')
	others = models.JSONField(null=True, blank=True)     # other ranges of the same owner; None: not asked
	announced = models.JSONField(null=True, blank=True)  # ranges announced by the same AS; None: not asked
	looked_at = models.DateTimeField()

	class Meta:
		constraints = [models.UniqueConstraint(fields=['first', 'last'], name='asm_network_once')]

	def __str__(self):
		return f'{self.first} - {self.last}'


class NetworkSearch(models.Model):
	"""The last questions to the registries (no lead), or the last search for the machines
	of one range (lead), always asked by a person."""
	project = models.ForeignKey('dashboard.Project', on_delete=models.CASCADE, related_name='+')
	lead = models.ForeignKey(Lead, on_delete=models.CASCADE, null=True, blank=True, related_name='searches')
	asked_by_name = models.CharField(max_length=150, blank=True, default='')
	asked_at = models.DateTimeField(default=timezone.now)
	done_at = models.DateTimeField(null=True, blank=True)
	asked = models.PositiveIntegerField(default=0)   # addresses
	silent = models.PositiveIntegerField(default=0)  # the ones a registry did not answer about
	problem = models.CharField(max_length=10, blank=True, default='')  # silent, tool, scope
	machines = models.JSONField(default=list, blank=True)  # [{'ip', 'ports', 'name'}]


# === ASM fork: what the AI wrote, asked by a person ===

AI_WAITING, AI_DONE, AI_FAILED = 'waiting', 'done', 'failed'


class AIText(models.Model):
	"""One text written by the chosen model: explanation of a finding, advice for an
	address, summary of a scan, report on the project, or a try of the model. See
	reNgine/asm/ai/writing.py."""
	project = models.ForeignKey('dashboard.Project', on_delete=models.CASCADE, related_name='ai_texts')
	domain = models.ForeignKey(Domain, on_delete=models.CASCADE, null=True, blank=True, related_name='+')
	scan = models.ForeignKey(ScanHistory, on_delete=models.CASCADE, null=True, blank=True, related_name='+')  # goes away with it
	kind = models.CharField(max_length=20)  # finding, address, scan, report, try
	about = models.CharField(max_length=400)  # id of the finding, name of the address...
	language = models.CharField(max_length=5, default='fr')
	status = models.CharField(max_length=10, default=AI_WAITING)
	content = models.JSONField(default=dict, blank=True)
	doubts = models.JSONField(default=list, blank=True)  # references the model wrote and that we never gave it
	model = models.CharField(max_length=200, blank=True, default='')
	is_local = models.BooleanField(default=True)
	speed = models.FloatField(null=True, blank=True)  # tokens per second, when the server says it
	error = models.CharField(max_length=300, blank=True, default='')
	asked_by_name = models.CharField(max_length=150, blank=True, default='')
	asked_at = models.DateTimeField(default=timezone.now)
	started_at = models.DateTimeField(null=True, blank=True)
	done_at = models.DateTimeField(null=True, blank=True)

	class Meta:
		ordering = ['-asked_at', '-id']
		indexes = [models.Index(fields=['project', 'kind', 'about'], name='asm_ai_text_about')]
# === end ASM fork ===
