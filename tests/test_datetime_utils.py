from datetime import datetime, timedelta, timezone

from app.core.datetime_utils import ensure_aware_utc, to_local


class TestEnsureAwareUtc:
    def test_naive_dt_treated_as_utc(self):
        dt = datetime(2026, 6, 8, 5, 5, 0)
        result = ensure_aware_utc(dt)
        assert result.tzinfo is not None
        assert result.tzinfo == timezone.utc
        assert result.hour == 5

    def test_aware_positive_offset_converted_to_utc(self):
        tz_plus3 = timezone(timedelta(hours=3))
        dt = datetime(2026, 6, 8, 8, 5, 0, tzinfo=tz_plus3)
        result = ensure_aware_utc(dt)
        assert result.tzinfo == timezone.utc
        assert result.hour == 5
        assert result.minute == 5

    def test_aware_negative_offset_converted_to_utc(self):
        tz_minus5 = timezone(timedelta(hours=-5))
        dt = datetime(2026, 6, 8, 3, 0, 0, tzinfo=tz_minus5)
        result = ensure_aware_utc(dt)
        assert result.tzinfo == timezone.utc
        assert result.hour == 8

    def test_already_utc_stays_utc(self):
        dt = datetime(2026, 6, 8, 5, 5, 0, tzinfo=timezone.utc)
        result = ensure_aware_utc(dt)
        assert result.tzinfo == timezone.utc
        assert result == dt


class TestToLocal:
    def test_utc_to_hcm(self):
        utc_dt = datetime(2026, 6, 8, 5, 5, 0, tzinfo=timezone.utc)
        local = to_local(utc_dt, "Asia/Ho_Chi_Minh")
        assert local.hour == 12
        assert local.minute == 5

    def test_naive_dt_treated_as_utc_then_converted(self):
        naive = datetime(2026, 6, 8, 5, 5, 0)
        local = to_local(naive, "Asia/Ho_Chi_Minh")
        assert local.hour == 12

    def test_cross_midnight(self):
        utc_dt = datetime(2026, 6, 8, 21, 0, 0, tzinfo=timezone.utc)
        local = to_local(utc_dt, "Asia/Ho_Chi_Minh")
        assert local.day == 9
