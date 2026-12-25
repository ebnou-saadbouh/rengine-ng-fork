"""Role checks of the API (=== ASM fork ===).

Default permission of every API view (REST_FRAMEWORK setting):
- the user must be authenticated;
- reading (GET) is open to every project member, unless the view restricts it;
- anything else is refused unless the view states which role permission it needs.

A view states its needs with `required_permissions`, for example
    required_permissions = {'POST': PERM_INITATE_SCANS_SUBSCANS}
READ marks a POST that only reads data.

These checks say what the user may DO. Which ROWS the user may touch is decided by
reNgine.access.authorized(), used by the views themselves.
"""
from rest_framework.permissions import BasePermission
from rolepermissions.checkers import has_permission

READ = None


class ApiAccess(BasePermission):
    message = "You don't have permission to perform this action."

    def has_permission(self, request, view):
        user = request.user
        if not (user and user.is_authenticated):
            return False
        # DRF answers HEAD with the GET handler: same rule for both.
        method = 'GET' if request.method == 'HEAD' else request.method
        required = getattr(view, 'required_permissions', {})
        if method not in required:
            return method in ('GET', 'OPTIONS')
        return required[method] is READ or has_permission(user, required[method])
