"""#450 review: SQLModel/SQLite can read expires_at back naive. It is UTC, and
the alert of check_expiring_keys must say so (#870): astimezone() would read a
naive value as local time."""
from datetime import datetime, timezone

from qwed_new.core.key_rotation import _as_utc, _expiry_message
from qwed_new.core.models import ApiKey


def test_naive_timestamp_is_normalised_to_utc():
    naive = datetime(2026, 1, 1, 12, 0, 0)  # no tzinfo, as an old DB row reads back
    normalised = _as_utc(naive)
    assert normalised.tzinfo is timezone.utc
    assert normalised == naive.replace(tzinfo=timezone.utc)


def test_aware_timestamp_is_unchanged():
    aware = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert _as_utc(aware) is aware


class _WithoutLocalTime(datetime):
    """Refuses to be read as local time, which is UTC on the CI machines."""

    def astimezone(self, tz=None):
        assert self.tzinfo is not None, "read as local time"
        return super().astimezone(tz)


def test_the_alert_reads_a_naive_expiry_as_utc():
    key = ApiKey(id=1, key_hash="h", key_preview="p", organization_id=1,
                 expires_at=_WithoutLocalTime(2026, 1, 1, 12, 30))
    assert _expiry_message([key]) == "API Key p (id 1) expires on 2026-01-01 12:30 UTC"
