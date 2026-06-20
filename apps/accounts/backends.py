"""
apps/accounts/backends.py
==========================
Custom authentication backend that authenticates by email instead of username.
Django's default backend looks up users by USERNAME_FIELD but some internal
paths still use 'username' — this backend ensures email always works.
"""

from django.contrib.auth.backends import ModelBackend
from django.contrib.auth import get_user_model

User = get_user_model()


class EmailBackend(ModelBackend):
    """
    Authenticate using email + password.
    Replaces the default username-based lookup.
    """

    def authenticate(self, request, email=None, password=None, username=None, **kwargs):
        # Support both email= and username= kwargs
        # simplejwt passes the value via the USERNAME_FIELD key
        # which may arrive as either email= or username= depending on version
        lookup_email = email or username

        if not lookup_email or not password:
            return None

        try:
            user = User.objects.get(email=lookup_email)
        except User.DoesNotExist:
            return None

        if user.check_password(password) and self.user_can_authenticate(user):
            return user

        return None

    def get_user(self, user_id):
        try:
            return User.objects.get(pk=user_id)
        except User.DoesNotExist:
            return None