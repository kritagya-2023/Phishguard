"""
Tests for Phase 3: caching, rate limiting, risk fusion, and the scan service.

None of these need a network, an API key, or a running server — every provider
is a deterministic fake and the scorer takes plain values. That is the payoff
from keeping decision logic out of the web framework: the code that decides
whether a user sees a warning is the code that is most thoroughly tested.
"""

from __future__ import annotations

import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishguard.cache import InFlightRegistry, TokenBucket, TTLCache  # noqa: E402
from phishguard.cti import (  # noqa: E402
    CTIBundle,
    CTIResult,
    FakeProvider,
    ProviderStatus,
    collect,
)
from phishguard.scoring import Band, RiskScorer, ScoringConfig, Severity  # noqa: E402
from phishguard.service import ScanService, cache_key  # noqa: E402


class StubModel:
    """Returns a scripted probability per URL, with a default."""

    def __init__(self, scores: dict[str, float] | None = None, default: float = 0.1):
        self.scores = scores or {}
        self.default = default
        self.threshold = 0.9
        self.metadata = {"trained_at": "test", "suspicious_threshold": 0.5}
        self.calls = 0

    def predict_proba(self, urls):
        self.calls += 1
        return [self.scores.get(u, self.default) for u in urls]


# ===========================================================================
# cache
# ===========================================================================


class TestTTLCache(unittest.TestCase):
    def test_hit_miss_and_expiry(self):
        c = TTLCache(ttl=0.05, stale_grace=0.0)
        self.assertEqual(c.get("k"), (None, "miss"))
        c.set("k", "v")
        self.assertEqual(c.get("k"), ("v", "fresh"))
        time.sleep(0.07)
        self.assertEqual(c.get("k"), (None, "miss"))

    def test_stale_while_revalidate(self):
        c = TTLCache(ttl=0.05, stale_grace=5.0)
        c.set("k", "v")
        time.sleep(0.07)
        value, state = c.get("k")
        self.assertEqual((value, state), ("v", "stale"))
        # a caller that cannot use stale data gets a miss instead
        self.assertEqual(c.get("k", allow_stale=False), (None, "miss"))

    def test_negative_entries_expire_sooner(self):
        c = TTLCache(ttl=10.0, negative_ttl=0.05, stale_grace=0.0)
        c.set("neg", "nothing-known", negative=True)
        c.set("pos", "known")
        time.sleep(0.07)
        self.assertEqual(c.get("neg")[1], "miss")
        self.assertEqual(c.get("pos")[1], "fresh")

    def test_lru_eviction_is_bounded(self):
        c = TTLCache(maxsize=3, ttl=100)
        for i in range(5):
            c.set(f"k{i}", i)
        self.assertEqual(len(c), 3)
        self.assertEqual(c.get("k0")[1], "miss")     # oldest evicted
        self.assertEqual(c.get("k4")[1], "fresh")
        self.assertEqual(c.stats.evictions, 2)

    def test_access_refreshes_lru_position(self):
        c = TTLCache(maxsize=2, ttl=100)
        c.set("a", 1)
        c.set("b", 2)
        c.get("a")            # 'a' becomes most-recent
        c.set("c", 3)         # evicts 'b'
        self.assertEqual(c.get("a")[1], "fresh")
        self.assertEqual(c.get("b")[1], "miss")

    def test_concurrent_writes_do_not_corrupt(self):
        c = TTLCache(maxsize=10_000, ttl=100)

        def worker(n):
            for i in range(200):
                c.set(f"k{n}-{i}", i)
                c.get(f"k{n}-{i}")

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(len(c), 1600)


class TestInFlightRegistry(unittest.TestCase):
    def test_only_one_caller_claims_a_key(self):
        reg = InFlightRegistry()
        self.assertTrue(reg.claim("x"))
        self.assertFalse(reg.claim("x"))
        reg.release("x")
        self.assertTrue(reg.claim("x"))

    def test_stampede_yields_exactly_one_winner(self):
        reg = InFlightRegistry()
        winners = []
        barrier = threading.Barrier(20)

        def contend():
            barrier.wait()
            if reg.claim("hot-key"):
                winners.append(threading.current_thread().name)

        threads = [threading.Thread(target=contend) for _ in range(20)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(len(winners), 1)


class TestTokenBucket(unittest.TestCase):
    def test_burst_then_denial(self):
        b = TokenBucket(rate_per_minute=4, burst=4)
        self.assertEqual(sum(b.try_acquire() for _ in range(4)), 4)
        self.assertFalse(b.try_acquire())

    def test_refills_over_time(self):
        b = TokenBucket(rate_per_minute=6000, burst=1)   # 100/sec
        self.assertTrue(b.try_acquire())
        self.assertFalse(b.try_acquire())
        time.sleep(0.05)
        self.assertTrue(b.try_acquire())

    def test_wait_time_is_reported(self):
        b = TokenBucket(rate_per_minute=60, burst=1)
        b.try_acquire()
        self.assertGreater(b.wait_time(), 0.0)


# ===========================================================================
# providers
# ===========================================================================


class TestProviders(unittest.TestCase):
    def test_provider_exception_never_escapes(self):
        """A provider outage must degrade the verdict, not break the request."""
        p = FakeProvider("boom", raises=RuntimeError("upstream down"))
        result = p.lookup("http://x.com/", "x.com")
        self.assertEqual(result.status, ProviderStatus.ERROR)
        self.assertIn("upstream down", result.error)

    def test_rate_limited_provider_reports_status_not_error(self):
        p = FakeProvider("slowfeed", rate_per_minute=1)
        p.bucket = TokenBucket(rate_per_minute=1, burst=1)
        self.assertEqual(p.lookup("http://a.com/", "a.com").status,
                         ProviderStatus.UNKNOWN)
        second = p.lookup("http://b.com/", "b.com")
        self.assertEqual(second.status, ProviderStatus.RATE_LIMITED)
        self.assertEqual(p.call_count, 1)   # the second never ran

    def test_collect_bundles_all_providers(self):
        a = FakeProvider("a", default=CTIResult("a", ProviderStatus.CLEAN))
        b = FakeProvider("b", default=CTIResult("b", ProviderStatus.HIT))
        bundle = collect([a, b], "http://x.com/", "x.com")
        self.assertEqual(len(bundle.results), 2)
        self.assertEqual(len(bundle.malicious_hits), 1)

    def test_unknown_is_not_clean(self):
        """The distinction the whole fusion design rests on."""
        unknown = CTIResult("vt", ProviderStatus.UNKNOWN)
        clean = CTIResult("vt", ProviderStatus.CLEAN)
        self.assertFalse(unknown.is_malicious)
        self.assertFalse(clean.is_malicious)
        self.assertNotEqual(unknown.status, clean.status)


# ===========================================================================
# fusion
# ===========================================================================


def bundle_with(*results: CTIResult, url="http://x.com/", domain="x.com") -> CTIBundle:
    return CTIBundle(url=url, registered_domain=domain, results=list(results))


class TestRiskScorer(unittest.TestCase):
    def setUp(self):
        self.scorer = RiskScorer(ScoringConfig(malicious_threshold=0.9,
                                               suspicious_threshold=0.5))

    def test_bands_follow_the_calibrated_thresholds(self):
        for score, expected in ((0.95, Band.MALICIOUS), (0.90, Band.MALICIOUS),
                                (0.70, Band.SUSPICIOUS), (0.50, Band.SUSPICIOUS),
                                (0.10, Band.BENIGN)):
            v = self.scorer.score("http://example.com/", score)
            self.assertEqual(v.band, expected, f"score={score}")

    def test_cti_hit_overrides_a_low_model_score(self):
        """Ground truth beats the model. A blocklist hit is not a probability."""
        v = self.scorer.score(
            "http://x.com/", model_score=0.02,
            cti=bundle_with(CTIResult("urlhaus", ProviderStatus.HIT,
                                      {"threat": "malware_download"})))
        self.assertEqual(v.band, Band.MALICIOUS)
        self.assertIn("CTI_HIT_URLHAUS", {s.code for s in v.signals})

    def test_unknown_cti_does_not_lower_a_high_model_score(self):
        """The zero-day case: absent from every feed must not mean safe."""
        v = self.scorer.score(
            "http://paypal.com.secure-login.tk/webscr", model_score=0.97,
            cti=bundle_with(
                CTIResult("virustotal", ProviderStatus.UNKNOWN),
                CTIResult("urlhaus", ProviderStatus.UNKNOWN),
            ))
        self.assertEqual(v.band, Band.MALICIOUS)

    def test_clean_cti_does_not_lower_a_high_model_score(self):
        """Even an affirmative 'clean' cannot clear a URL the model rejects."""
        v = self.scorer.score(
            "http://x.com/", model_score=0.97,
            cti=bundle_with(CTIResult("virustotal", ProviderStatus.CLEAN,
                                      {"malicious": 0, "harmless": 70})))
        self.assertEqual(v.band, Band.MALICIOUS)

    def test_new_domain_plus_brand_abuse_escalates(self):
        v = self.scorer.score(
            "http://paypal.com.verify-account.tk/login", model_score=0.60,
            cti=bundle_with(CTIResult("whois", ProviderStatus.CLEAN,
                                      {"age_days": 2})))
        self.assertEqual(v.band, Band.MALICIOUS)
        self.assertIn("ESCALATED_NEW_DOMAIN_BRAND_ABUSE",
                      {s.code for s in v.signals})

    def test_new_domain_alone_does_not_escalate(self):
        """Plenty of legitimate domains are new. One weak fact is not enough."""
        v = self.scorer.score(
            "http://brandnewstartup.com/", model_score=0.60,
            cti=bundle_with(CTIResult("whois", ProviderStatus.CLEAN,
                                      {"age_days": 2})))
        self.assertEqual(v.band, Band.SUSPICIOUS)

    def test_allowlist_downgrades_but_never_beats_a_cti_hit(self):
        cfg = ScoringConfig(malicious_threshold=0.9, suspicious_threshold=0.5,
                            allowlist=frozenset({"example.com"}))
        scorer = RiskScorer(cfg)

        v = scorer.score("https://example.com/weird?x=1", model_score=0.99)
        self.assertEqual(v.band, Band.BENIGN)

        # Compromised legitimate site: the blocklist hit must still win.
        v2 = scorer.score(
            "https://example.com/hacked", model_score=0.99,
            cti=bundle_with(CTIResult("urlhaus", ProviderStatus.HIT),
                            domain="example.com"))
        self.assertEqual(v2.band, Band.MALICIOUS)

    def test_provider_failure_is_surfaced_not_hidden(self):
        v = self.scorer.score(
            "http://x.com/", model_score=0.3,
            cti=bundle_with(CTIResult("whois", ProviderStatus.ERROR,
                                      error="timeout")))
        codes = {s.code for s in v.signals}
        self.assertIn("CTI_ERROR_WHOIS", codes)

    def test_signals_explain_the_verdict(self):
        v = self.scorer.score(
            "http://paypal.com.secure-verify.tk/webscr?cmd=login",
            model_score=0.96)
        codes = {s.code for s in v.signals}
        self.assertIn("BRAND_IN_SUBDOMAIN", codes)
        self.assertIn("MODEL_HIGH_CONFIDENCE", codes)
        self.assertTrue(all(s.message for s in v.signals))

    def test_signals_are_ordered_by_severity(self):
        v = self.scorer.score(
            "http://paypa1.com/login", model_score=0.95,
            cti=bundle_with(CTIResult("urlhaus", ProviderStatus.HIT)))
        order = ["critical", "high", "medium", "low", "info"]
        ranks = [order.index(s.severity.value) for s in v.signals]
        self.assertEqual(ranks, sorted(ranks))

    def test_verdict_serializes_cleanly(self):
        import json

        v = self.scorer.score("http://x.com/", 0.95)
        payload = json.dumps(v.as_dict())
        self.assertIn("model_score", payload)
        self.assertIn("signals", payload)


# ===========================================================================
# service
# ===========================================================================


class TestScanService(unittest.TestCase):
    def tearDown(self):
        svc = getattr(self, "svc", None)
        if svc:
            svc.shutdown()

    def test_fast_path_returns_without_waiting_for_cti(self):
        """The core architectural claim, asserted rather than assumed.

        The provider sleeps for 2s. If the fast path were blocking on it, the
        scan could not return in milliseconds.
        """
        slow = FakeProvider("slow", delay=2.0,
                            default=CTIResult("slow", ProviderStatus.HIT))
        self.svc = ScanService(StubModel(default=0.95), providers=[slow])

        t0 = time.perf_counter()
        verdict = self.svc.scan("http://evil.tk/login")
        elapsed_ms = (time.perf_counter() - t0) * 1000

        self.assertLess(elapsed_ms, 200, "fast path blocked on a provider")
        self.assertEqual(verdict.cti_status, "pending")
        self.assertEqual(verdict.band, Band.MALICIOUS)   # model alone sufficed

    def test_second_scan_uses_enriched_cache(self):
        provider = FakeProvider(
            "feed", default=CTIResult("feed", ProviderStatus.HIT,
                                      {"threat": "phishing"}))
        self.svc = ScanService(StubModel(default=0.05), providers=[provider])

        first = self.svc.scan("http://x.tk/a")
        self.assertEqual(first.cti_status, "pending")
        self.assertEqual(first.band, Band.BENIGN)        # no CTI yet

        self.assertTrue(self.svc.worker.drain())
        second = self.svc.scan("http://x.tk/a")
        self.assertEqual(second.cti_status, "complete")
        self.assertEqual(second.band, Band.MALICIOUS)    # CTI arrived

    def test_stampede_produces_one_lookup(self):
        provider = FakeProvider("feed", delay=0.15)
        self.svc = ScanService(StubModel(), providers=[provider], workers=4)

        threads = [threading.Thread(target=self.svc.scan,
                                    args=("http://same.tk/page",))
                   for _ in range(25)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertTrue(self.svc.worker.drain())
        self.assertEqual(provider.call_count, 1)

    def test_queue_overflow_drops_instead_of_growing(self):
        provider = FakeProvider("feed", delay=0.5)
        self.svc = ScanService(StubModel(), providers=[provider],
                               max_queue=5, workers=1)
        for i in range(60):
            self.svc.scan(f"http://host{i}.tk/p")
        self.assertLessEqual(self.svc.worker.queue.qsize(), 5)
        self.assertGreater(self.svc.worker.stats.dropped, 0)

    def test_dropped_enrichment_still_returns_a_verdict(self):
        provider = FakeProvider("feed", delay=0.5)
        self.svc = ScanService(StubModel(default=0.95), providers=[provider],
                               max_queue=1, workers=1)
        verdicts = [self.svc.scan(f"http://h{i}.tk/p") for i in range(30)]
        self.assertTrue(all(v.band == Band.MALICIOUS for v in verdicts))

    def test_service_runs_without_any_providers(self):
        self.svc = ScanService(StubModel(default=0.95), providers=None)
        v = self.svc.scan("http://x.tk/")
        self.assertEqual(v.cti_status, "unavailable")
        self.assertEqual(v.band, Band.MALICIOUS)

    def test_cache_key_separates_urls_on_one_domain(self):
        """A compromised site has one bad path among many clean ones."""
        self.assertNotEqual(cache_key("https://site.com/good", "site.com"),
                            cache_key("https://site.com/hacked", "site.com"))

    def test_health_reports_queue_and_cache_state(self):
        self.svc = ScanService(StubModel(), providers=[FakeProvider("f")])
        self.svc.scan("http://x.com/")
        health = self.svc.health()
        self.assertEqual(health["status"], "ok")
        self.assertIn("queue_depth", health["enrichment"])
        self.assertIn("hit_rate", health["cti_cache"])
        self.assertEqual(health["service"]["scans"], 1)

    def test_history_is_bounded(self):
        self.svc = ScanService(StubModel(), providers=None)
        self.svc._max_history = 10
        for i in range(50):
            self.svc.scan(f"http://h{i}.com/")
        self.assertLessEqual(len(self.svc.history), 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
