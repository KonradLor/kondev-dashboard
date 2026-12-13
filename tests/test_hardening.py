import unittest
from datetime import datetime, timedelta, timezone

from backend.app.hardening import issued_before, origin_allowed, parse_cutoff


class OriginTests(unittest.TestCase):
    allowed = {"https://kondev.app"}

    def test_safe_methods_ignore_headers(self):
        for method in ("GET", "HEAD", "OPTIONS"):
            self.assertTrue(origin_allowed(method, "null", "cross-site", self.allowed))

    def test_writes_require_exact_origin_when_present(self):
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            self.assertTrue(origin_allowed(method, "https://kondev.app", "cross-site", self.allowed))
            for origin in ("http://kondev.app", "https://kondev.app/", "https://kondev.app/vault/"):
                self.assertFalse(origin_allowed(method, origin, "same-origin", self.allowed))

    def test_null_and_empty_origins_never_match(self):
        for origin in ("null", ""):
            self.assertFalse(origin_allowed("POST", origin, None, {origin}))

    def test_missing_origin_uses_fetch_site(self):
        self.assertFalse(origin_allowed("POST", None, "cross-site", self.allowed))
        for site in (None, "same-origin", "same-site", "none"):
            self.assertTrue(origin_allowed("POST", None, site, self.allowed))


class CutoffTests(unittest.TestCase):
    cutoff = datetime(2026, 12, 13, 18, tzinfo=timezone.utc)

    def test_z_and_offset(self):
        for value in ("2026-12-13T18:00:00Z", "2026-12-13T20:00:00+02:00"):
            parsed = parse_cutoff(value)
            self.assertEqual(parsed, self.cutoff)
            self.assertIs(parsed.tzinfo, timezone.utc)

    def test_disabled(self):
        for value in (None, ""):
            self.assertIsNone(parse_cutoff(value))
        self.assertFalse(issued_before(self.cutoff, None))

    def test_invalid_cutoff(self):
        for value in ("invalid", "2026-02-30T18:00:00Z", "2026-12-13T18:00:00"):
            with self.assertRaisesRegex(ValueError, "SESSIONS_VALID_AFTER"):
                parse_cutoff(value)

    def test_only_earlier_sessions_are_revoked(self):
        delta = timedelta(microseconds=1)
        for created in (self.cutoff, self.cutoff.replace(tzinfo=None)):
            self.assertTrue(issued_before(created - delta, self.cutoff))
            self.assertFalse(issued_before(created, self.cutoff))
            self.assertFalse(issued_before(created + delta, self.cutoff))
