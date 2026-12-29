"""One login address for both interfaces: the page asked for decides which one is shown."""
from django.contrib.auth import views as auth
from django.http import HttpResponse
from django.template import loader
from django.utils import translation

from easm.base import frame, language


class Login(auth.LoginView):
    template_name = 'base/login.html'

    def _easm(self):
        return (self.request.POST.get('next') or self.request.GET.get('next') or '').startswith('/easm/')

    def render_to_response(self, context, **kwargs):
        if not self._easm():
            return super().render_to_response(context, **kwargs)
        with translation.override(language(self.request)):
            return HttpResponse(loader.get_template('easm/login.html').render(
                {**frame(self.request), 'form': context['form'], 'next': self.get_redirect_url() or '/easm/'}))


class Logout(auth.LogoutView):
    """Leaving the EASM interface leads back to its own login page."""
    template_name = 'base/logout.html'

    def get_next_page(self):
        if self.request.GET.get('next') == '/easm/':
            return '/login/?next=/easm/'
        return super().get_next_page()
