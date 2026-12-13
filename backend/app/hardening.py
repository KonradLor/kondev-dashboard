from datetime import datetime, timezone


def origin_allowed(method: str, origin: str | None, sec_fetch_site: str | None, allowed: set[str]) -> bool:
    if method in {"GET", "HEAD", "OPTIONS"}:
        return True
    if origin is not None:
        return origin not in {"", "null"} and origin in allowed
    return sec_fetch_site != "cross-site"


def parse_cutoff(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        cutoff = datetime.fromisoformat(value)
        if cutoff.tzinfo is None:
            raise ValueError
        return cutoff.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("SESSIONS_VALID_AFTER must be an ISO-8601 timestamp with Z or a UTC offset") from None


def issued_before(created: datetime, cutoff: datetime | None) -> bool:
    if cutoff is None:
        return False
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return created < cutoff
