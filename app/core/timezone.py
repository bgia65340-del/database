"""UTC storage and Vietnam (Asia/Ho_Chi_Minh, UTC+7) presentation utilities.

All timestamps persisted in Turso 01/02/03 are ISO-8601 UTC strings ending in 'Z'.
All customer-facing displays and Telegram messages convert UTC -> UTC+7.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

VN_TZ = timezone(timedelta(hours=7), name="Asia/Ho_Chi_Minh")
UTC = timezone.utc


def utc_now() -> datetime:
    return datetime.now(UTC)


def utc_now_iso() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_after_iso(
    *,
    days: int = 0,
    hours: int = 0,
    minutes: int = 0,
    seconds: int = 0,
    base: Optional[datetime] = None,
) -> str:
    dt = (base or utc_now()) + timedelta(
        days=days, hours=hours, minutes=minutes, seconds=seconds
    )
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def format_vn(value: Optional[str | datetime], fmt: str = "%d/%m/%Y %H:%M:%S (UTC+7)") -> str:
    if value is None:
        return "-"
    dt = parse_utc(value) if isinstance(value, str) else value.astimezone(UTC)
    if dt is None:
        return "-"
    return dt.astimezone(VN_TZ).strftime(fmt)


def current_hour_bucket_utc() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:00:00Z")


def vn_date_bounds_utc(days_back: int = 0) -> tuple[str, str]:
    """Return UTC ISO bounds for a Vietnam local calendar day."""
    now_vn = utc_now().astimezone(VN_TZ) - timedelta(days=days_back)
    start_vn = now_vn.replace(hour=0, minute=0, second=0, microsecond=0)
    end_vn = start_vn + timedelta(days=1)
    return (
        start_vn.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        end_vn.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
