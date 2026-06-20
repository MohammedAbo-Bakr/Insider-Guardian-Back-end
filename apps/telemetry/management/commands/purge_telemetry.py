"""
apps/telemetry/management/commands/purge_telemetry.py
======================================================
Management command to clean up expired telemetry snapshots and stale requests.

Usage:
  python manage.py purge_telemetry

Schedule this in cron or a startup script:
  */30 * * * * cd /app && python manage.py purge_telemetry >> /var/log/telemetry_purge.log 2>&1
"""

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Purge expired telemetry snapshots and mark stale requests as timed_out."

    def handle(self, *args, **options):
        from apps.telemetry.services import purge_expired_snapshots, purge_stale_requests

        snap_count = purge_expired_snapshots()
        req_count = purge_stale_requests()

        self.stdout.write(
            self.style.SUCCESS(
                f"Purged {snap_count} expired snapshots, "
                f"marked {req_count} requests as timed_out."
            )
        )