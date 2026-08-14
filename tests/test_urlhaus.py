"""
Regression tests for the URLhaus provider.

The failure being pinned
------------------------
``CTI_ERROR_URLHAUS`` appeared on every scan of every domain — google.com,
github.com, academic.iitg.ac.in, amtso.org. A blanket failure independent of
the URL is the signature of a misconfiguration, not of a threat-intel miss.

Five defects in the original implementation:

1. **No authentication.** abuse.ch requires an ``Auth-Key`` header. The
   provider had no key concept, so every request was rejected.
2. **Registered unconditionally.** Unlike VirusTotal, URLhaus was always added
   to the provider list, so an unusable provider emitted an error signal on
   every scan and consumed a rate-limit token doing it.
3. **HTTP status codes collapsed.** ``raise_for_status()`` turned 401, 429 and
   503 into one opaque error, making a permanent misconfiguration
   indistinguishable from a transient outage.
4. **Every non-"ok" query_status became UNKNOWN.** ``invalid_url`` and
   ``http_post_expected`` mean *we* sent a bad request; reporting them as
   "no record found" hid integration bugs permanently.
5. **No test seam.** ``import httpx`` inside ``_query`` meant the HTTP layer
   could not be substituted, which is why none of the above was caught.

The load-bearing test here is
``test_auth_failure_never_becomes_clean_or_lowers_a_verdict``: the fix must not
be achieved by softening what a failed lookup means.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishguard.cti import CTIBundle, ProviderStatus, URLhausProvider  # noqa: E402
from phishguard.scoring import Band, RiskScorer, ScoringConfig  # noqa: E402


class FakeResponse:
    """Minimal stand-in for an httpx response."""

    def __init__(self, status_code=200, payload=None, text="", raises=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text
        self._raises = raises

    def json(self):
        if self._raises:
            raise self._raises
        return self._payload


def provider_returning(response, auth_key="test-key"):
    calls = []

    def http_post(endpoint, data, headers, timeout):
        calls.append({"endpoint": endpoint, "data": data, "headers": headers,
                      "timeout": timeout})
        if isinstance(response, Exception):
            raise response
        return response

    p = URLhausProvider(auth_key=auth_key, http_post=http_post)
    p._calls = calls
    return p


class TestConfiguration(unittest.TestCase):
    def test_unconfigured_provider_is_skipped_not_errored(self):
        """REGRESSION: this produced CTI_ERROR_URLHAUS on every page load.

        A provider with no credentials is a configuration state, not a lookup
        failure. SKIPPED already existed for exactly this and VirusTotal used
        it; URLhaus could not, because it had no key concept.
        """
        p = URLhausProvider(auth_key=None, http_post=lambda *a: 1 / 0)
        result = p.lookup("https://github.com/", "github.com")
        self.assertEqual(result.status, ProviderStatus.SKIPPED)
        self.assertIn("Auth-Key", result.detail["reason"])
        self.assertIn("ABUSECH_AUTH_KEY", result.detail["fix"])

    def test_unconfigured_provider_makes_no_request(self):
        # The lambda above would raise ZeroDivisionError if called at all.
        self.assertFalse(URLhausProvider(auth_key=None).is_configured)

    def test_unconfigured_provider_does_not_consume_rate_budget(self):
        p = URLhausProvider(auth_key=None)
        before = p.bucket.available()
        for _ in range(10):
            p.lookup("https://x.com/", "x.com")
        self.assertEqual(p.bucket.available(), before)

    def test_auth_key_is_sent_as_a_header(self):
        p = provider_returning(FakeResponse(200, {"query_status": "no_results"}),
                               auth_key="secret-123")
        p.lookup("https://x.com/", "x.com")
        self.assertEqual(p._calls[0]["headers"]["Auth-Key"], "secret-123")
        self.assertEqual(p._calls[0]["data"], {"url": "https://x.com/"})

    def test_env_var_is_read(self):
        import os

        os.environ["ABUSECH_AUTH_KEY"] = "from-env"
        try:
            self.assertEqual(URLhausProvider().auth_key, "from-env")
        finally:
            del os.environ["ABUSECH_AUTH_KEY"]


class TestHttpStatusHandling(unittest.TestCase):
    """REGRESSION: raise_for_status() collapsed every code into one error."""

    def test_401_is_an_actionable_auth_error(self):
        p = provider_returning(FakeResponse(401, text="Unauthorized"))
        r = p.lookup("https://x.com/", "x.com")
        self.assertEqual(r.status, ProviderStatus.ERROR)
        self.assertEqual(r.detail["http_status"], 401)
        self.assertIn("ABUSECH_AUTH_KEY", r.detail["fix"])
        self.assertIn("authentication", r.error.lower())

    def test_403_is_treated_like_401(self):
        r = provider_returning(FakeResponse(403)).lookup("https://x.com/", "x.com")
        self.assertEqual(r.status, ProviderStatus.ERROR)
        self.assertIn("ABUSECH_AUTH_KEY", r.detail["fix"])

    def test_429_is_rate_limited_not_a_generic_error(self):
        r = provider_returning(FakeResponse(429)).lookup("https://x.com/", "x.com")
        self.assertEqual(r.status, ProviderStatus.RATE_LIMITED)

    def test_server_error_reports_its_status_code(self):
        r = provider_returning(FakeResponse(503)).lookup("https://x.com/", "x.com")
        self.assertEqual(r.status, ProviderStatus.ERROR)
        self.assertEqual(r.detail["http_status"], 503)

    def test_transport_exception_is_contained(self):
        r = provider_returning(RuntimeError("connection refused")) \
            .lookup("https://x.com/", "x.com")
        self.assertEqual(r.status, ProviderStatus.ERROR)
        self.assertIn("connection refused", r.error)

    def test_malformed_json_is_an_error_with_the_body(self):
        p = provider_returning(FakeResponse(200, raises=ValueError("no json"),
                                            text="<html>maintenance</html>"))
        r = p.lookup("https://x.com/", "x.com")
        self.assertEqual(r.status, ProviderStatus.ERROR)
        self.assertIn("maintenance", r.detail["body"])


class TestQueryStatusHandling(unittest.TestCase):
    def test_ok_is_a_hit_with_threat_detail(self):
        payload = {"query_status": "ok", "threat": "malware_download",
                   "date_added": "2026-08-01", "url_status": "online",
                   "tags": ["phishing"]}
        r = provider_returning(FakeResponse(200, payload)) \
            .lookup("http://bad.tk/x", "bad.tk")
        self.assertEqual(r.status, ProviderStatus.HIT)
        self.assertEqual(r.detail["threat"], "malware_download")
        self.assertTrue(r.is_malicious)

    def test_no_results_is_unknown(self):
        r = provider_returning(FakeResponse(200, {"query_status": "no_results"})) \
            .lookup("https://github.com/", "github.com")
        self.assertEqual(r.status, ProviderStatus.UNKNOWN)

    def test_client_side_errors_are_not_disguised_as_unknown(self):
        """REGRESSION: these all became UNKNOWN, hiding integration bugs.

        'invalid_url' and 'http_post_expected' mean WE sent a bad request.
        Reporting that as 'no record found' means the bug is never noticed.
        """
        for status in ("invalid_url", "http_post_expected", "unauthorized"):
            r = provider_returning(FakeResponse(200, {"query_status": status})) \
                .lookup("https://x.com/", "x.com")
            self.assertEqual(r.status, ProviderStatus.ERROR, status)
            self.assertIn(status, r.detail["query_status"])

    def test_unrecognised_status_surfaces_rather_than_degrading_quietly(self):
        """An upstream API change must be visible, not silently absorbed."""
        r = provider_returning(FakeResponse(200, {"query_status": "brand_new_value"})) \
            .lookup("https://x.com/", "x.com")
        self.assertEqual(r.status, ProviderStatus.ERROR)
        self.assertIn("unrecognised", r.error)

    def test_missing_query_status_is_an_error(self):
        r = provider_returning(FakeResponse(200, {})).lookup("https://x.com/", "x.com")
        self.assertEqual(r.status, ProviderStatus.ERROR)


class TestSemanticsArePreserved(unittest.TestCase):
    """The fix must not be achieved by weakening what a failure means."""

    def setUp(self):
        self.scorer = RiskScorer(ScoringConfig(malicious_threshold=0.9,
                                               suspicious_threshold=0.5))

    def _verdict(self, model_score, result):
        bundle = CTIBundle(url="https://x.com/", registered_domain="x.com",
                           results=[result])
        return self.scorer.score("https://x.com/", model_score, cti=bundle)

    def test_auth_failure_never_becomes_clean_or_lowers_a_verdict(self):
        """A blocklist that could not be consulted has told us nothing.

        It must never imply the URL was checked and cleared.
        """
        failed = provider_returning(FakeResponse(401)).lookup("https://x.com/", "x.com")
        self.assertNotEqual(failed.status, ProviderStatus.CLEAN)
        self.assertFalse(failed.is_malicious)

        # A high model score must survive a failed lookup untouched.
        self.assertEqual(self._verdict(0.97, failed).band, Band.MALICIOUS)
        # A low one must not be inflated by it either.
        self.assertEqual(self._verdict(0.05, failed).band, Band.BENIGN)

    def test_skipped_provider_adds_no_signal_noise(self):
        """REGRESSION: an unusable provider polluted every analyst report."""
        skipped = URLhausProvider(auth_key=None).lookup("https://x.com/", "x.com")
        codes = {s.code for s in self._verdict(0.05, skipped).signals}
        self.assertNotIn("CTI_ERROR_URLHAUS", codes)

    def test_error_is_still_surfaced_when_the_provider_is_configured(self):
        """Suppressing SKIPPED noise must not suppress genuine failures."""
        failed = provider_returning(FakeResponse(503)).lookup("https://x.com/", "x.com")
        codes = {s.code for s in self._verdict(0.05, failed).signals}
        self.assertIn("CTI_ERROR_URLHAUS", codes)

    def test_a_hit_still_overrides_the_model(self):
        """The provider's core value must be intact after the rewrite."""
        hit = provider_returning(FakeResponse(200, {"query_status": "ok",
                                                    "threat": "phishing"})) \
            .lookup("https://x.com/", "x.com")
        self.assertEqual(self._verdict(0.02, hit).band, Band.MALICIOUS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
