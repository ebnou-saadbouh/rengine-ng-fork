from functools import wraps
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse
from .models import Project

def has_all_projects(user):
    # Superusers and sys_admins are not limited to the projects they belong to
    return user.is_superuser or get_user_groups(user) == 'sys_admin'

def get_user_projects(user):
    # Return all projects for superuser and sys_admin
    if has_all_projects(user):
        return Project.objects.all()
    # Return only projects where user is a member
    return Project.objects.filter(users=user)

def get_current_project(request):
    # Project selected in the interface, else the first one the user can access.
    # Superusers are usually not members of any project, hence the second case.
    return getattr(request, 'current_project', None) or get_user_projects(request.user).first()

def user_has_project_access(view_func):
    @wraps(view_func)
    def _wrapped_view(request, *args, **kwargs):
        project_slug = kwargs.get('slug')
        if project_slug:
            project = Project.objects.filter(slug=project_slug).first()
            if project and project in get_user_projects(request.user):
                return view_func(request, *args, **kwargs)
            if not project and request.user.is_superuser:
                return redirect(reverse('onboarding'))

            return redirect(reverse('page_not_found'))
        
        # Check if it's an API request
        if request.path.startswith('/api/'):
            return JsonResponse({'error': 'Permission denied'}, status=403)
        
        return redirect(reverse('permission_denied'))

    return _wrapped_view

def get_user_groups(user):
    if user.is_superuser or user.groups.filter(name='sys_admin').exists():
        return 'sys_admin'
    elif user.groups.filter(name='auditor').exists():
        return 'auditor'
    elif user.groups.filter(name='penetration_tester').exists():
        return 'penetration_tester'
    else:
        return 'unknown'
