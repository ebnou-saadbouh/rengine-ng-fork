"""
This file contains the test cases for the API views.
"""

from django.utils import timezone
from django.urls import reverse
from rest_framework import status
from utils.test_base import BaseTestCase

__all__ = [
    'TestCreateProjectApi',
]

class TestCreateProjectApi(BaseTestCase):
    """Tests for the Create Project API."""

    def test_create_project_success(self):
        """Test successful project creation."""
        api_url = reverse("api:create_project")
        response = self.client.get(
            api_url,
            {
                "name": "New Project",
                "insert_date": timezone.now(),
                "slug": "new-project",
            },
        )
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertTrue(response.data["status"])
        self.assertEqual(response.data["project_name"], "New Project")

    def test_create_project_failure(self):
        """Test project creation failure when no name is provided."""
        api_url = reverse("api:create_project")
        response = self.client.get(api_url)
        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)
        self.assertFalse(response.data["status"])
