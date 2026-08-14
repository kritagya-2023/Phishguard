"""
The service layer: fast path, background enrichment, and the seam between them.

Request flow
------------
::

    /scan  ->  extract features        (~0.3 ms)
           ->  model.predict_proba     (~1 ms)
           ->  cache lookup for CTI    (~0 ms, in-memory)
           ->  fuse + return           <- responds HERE, never waits on network
           ->  enqueue enrichment if the CTI cache was cold

The response never blocks on a provider. On a cache miss the verdict goes out
with ``cti_status="pending"``, and the client can re-query a moment later to
get the enriched version. That is the entire reason the sub-500ms budget is
achievable while still using rate-limited threat feeds.

Backpressure
------------
The enrichment queue is bounded and **drops on overflow**. A browser extension
fires on every navigation, so an unbounded queue is a memory leak driven by
attacker-controlled input. Enrichment is best-effort by construction: the fast
path already produced a usable verdict, so dropping a queued job degrades
quality slightly instead of failing the request or exhausting the host.
"""

from __future__ import annotations

import hashlib
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .cache import InFlightRegistry, TTLCache
from .cti import CTIBundle, CTIProvider, collect
from .features import extract_features
from .scoring import RiskScorer, ScoringConfig, Verdict
from .urlutils import parse_url


def cache_key(url: str, registered_domain: str) -> str:
    """CTI is cached per registered domain, with a URL-scoped component.

    Domain-level facts (WHOIS age, DNS) are shared across every URL on a
    domain, so caching per URL would multiply lookups for no benefit. But
    URL-level blocklist hits are not shareable: a compromised legitimate site
    serves one malicious path among thousands of clean ones, and caching that
    hit against the whole domain would flag the entire site.

    So the key carries both, and the enrichment result records which parts are
    domain-scoped.
    """
    digest = hashlib.sha1(url.encode("utf-8")).hexdigest()[:16]
    return f"{registered_domain or '<none>'}|{digest}"


@dataclass
class ServiceStats:
    scans: int = 0
    cti_fresh: int = 0
    cti_stale: int = 0
    cti_miss: int = 0
    enqueued: int = 0
    dropped: int = 0
    enriched: int = 0
    enrich_errors: int = 0
    total_latency_ms: float = 0.0

    @property
    def mean_latency_ms(self) -> float:
        return self.total_latency_ms / self.scans if self.scans else 0.0

    def as_dict(self) -> dict:
        return {**self.__dict__, "mean_latency_ms": round(self.mean_latency_ms, 3)}


class EnrichmentWorker:
    """Bounded background queue running CTI lookups off the request path."""

    def __init__(
        self,
        providers: list[CTIProvider],
        cache: TTLCache[CTIBundle],
        max_queue: int = 1000,
        workers: int = 2,
        on_complete: Callable[[CTIBundle], None] | None = None,
    ) -> None:
        self.providers = providers
        self.cache = cache
        self.queue: queue.Queue[tuple[str, str, str]] = queue.Queue(maxsize=max_queue)
        self.inflight = InFlightRegistry()
        self.on_complete = on_complete
        self.stats = ServiceStats()
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._workers = workers

    def start(self) -> "EnrichmentWorker":
        for i in range(self._workers):
            t = threading.Thread(target=self._run, name=f"enrich-{i}", daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=timeout)
        self._threads.clear()

    def submit(self, url: str, registered_domain: str, key: str) -> bool:
        """Queue an enrichment job. Returns False if dropped or already running.

        Dedup happens here rather than in the worker so that a stampede is
        rejected before it consumes queue capacity.
        """
        if not self.inflight.claim(key):
            return False
        try:
            self.queue.put_nowait((url, registered_domain, key))
            self.stats.enqueued += 1
            return True
        except queue.Full:
            self.inflight.release(key)
            self.stats.dropped += 1
            return False

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                url, domain, key = self.queue.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                bundle = collect(self.providers, url, domain)
                # Negative-cache bundles where nothing was learned, so an
                # unknown domain is not re-queried on every page load.
                learned = any(r.status.value in ("hit", "clean")
                              for r in bundle.results)
                self.cache.set(key, bundle, negative=not learned)
                self.stats.enriched += 1
                if self.on_complete:
                    self.on_complete(bundle)
            except Exception:  # noqa: BLE001 - a worker must never die
                self.stats.enrich_errors += 1
            finally:
                self.inflight.release(key)
                self.queue.task_done()

    def drain(self, timeout: float = 5.0) -> bool:
        """Block until the queue empties. Test helper — not for production."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.queue.unfinished_tasks == 0 and len(self.inflight) == 0:
                return True
            time.sleep(0.01)
        return False


class ScanService:
    """Everything ``/scan`` needs, with no HTTP framework in sight."""

    def __init__(
        self,
        model: Any,
        providers: list[CTIProvider] | None = None,
        scorer: RiskScorer | None = None,
        cti_ttl: float = 3600.0,
        max_queue: int = 1000,
        workers: int = 2,
        enable_enrichment: bool = True,
    ) -> None:
        self.model = model
        self.scorer = scorer or RiskScorer(ScoringConfig.from_model(model))
        self.cti_cache: TTLCache[CTIBundle] = TTLCache(ttl=cti_ttl)
        self.stats = ServiceStats()
        self.history: list[Verdict] = []
        self._history_lock = threading.Lock()
        self._max_history = 5000

        self.worker: EnrichmentWorker | None = None
        if enable_enrichment and providers:
            self.worker = EnrichmentWorker(
                providers, self.cti_cache, max_queue=max_queue, workers=workers
            ).start()

    @property
    def model_version(self) -> str:
        meta = getattr(self.model, "metadata", {}) or {}
        return str(meta.get("trained_at", "unknown"))

    def scan(self, url: str, record: bool = True) -> Verdict:
        """The fast path. Never performs network I/O."""
        t0 = time.perf_counter()
        parsed = parse_url(url)
        features = extract_features(url)
        score = float(self.model.predict_proba([url])[0])

        key = cache_key(url, parsed.registered_domain)
        bundle, state = self.cti_cache.get(key)

        if state == "fresh":
            self.stats.cti_fresh += 1
            cti_status = "complete"
        elif state == "stale":
            self.stats.cti_stale += 1
            cti_status = "complete"
            # Serve the stale bundle now, refresh behind the scenes.
            if self.worker:
                self.worker.submit(url, parsed.registered_domain, key)
        else:
            self.stats.cti_miss += 1
            bundle = None
            cti_status = "pending" if self.worker else "unavailable"
            if self.worker:
                self.worker.submit(url, parsed.registered_domain, key)

        verdict = self.scorer.score(
            url=url,
            model_score=score,
            features=features,
            cti=bundle,
            cti_status=cti_status,
            model_version=self.model_version,
            latency_ms=(time.perf_counter() - t0) * 1000,
        )

        self.stats.scans += 1
        self.stats.total_latency_ms += verdict.latency_ms
        if record:
            with self._history_lock:
                self.history.append(verdict)
                if len(self.history) > self._max_history:
                    del self.history[: len(self.history) - self._max_history]
        return verdict

    def scan_batch(self, urls: list[str]) -> list[Verdict]:
        return [self.scan(u) for u in urls]

    def health(self) -> dict:
        return {
            "status": "ok",
            "model_version": self.model_version,
            "service": self.stats.as_dict(),
            "cti_cache": {"size": len(self.cti_cache),
                          **self.cti_cache.stats.as_dict()},
            "enrichment": (
                {
                    "running": self.worker is not None,
                    "queue_depth": self.worker.queue.qsize(),
                    "inflight": len(self.worker.inflight),
                    **self.worker.stats.as_dict(),
                }
                if self.worker else {"running": False}
            ),
        }

    def shutdown(self) -> None:
        if self.worker:
            self.worker.stop()
