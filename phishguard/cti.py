"""
Cyber Threat Intelligence providers.

Every network call in PhishGuard lives in this file, behind one interface. That
boundary is deliberate: it lets the scoring logic — the part that decides
whether a user sees a warning — be tested exhaustively offline, deterministically,
with no API keys and no rate limits.

Contract every provider must honour
-----------------------------------
1. **Never raise into the caller.** A provider outage must degrade the verdict,
   not break the request. Failures return ``status=ERROR`` and are recorded.
2. **Always return within ``timeout``.** A hung provider must not pin an
   enrichment worker forever.
3. **Distinguish "clean" from "unknown".** These are completely different
   claims. No feed knows about a zero-day phish, so absence of evidence is not
   evidence of benignness — see ``ProviderStatus.UNKNOWN``.

That third point drives the whole fusion design: CTI can raise a risk score
confidently but can almost never lower one.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Protocol

from .cache import TokenBucket


class ProviderStatus(str, Enum):
    HIT = "hit"              # provider affirmatively knows this is malicious
    CLEAN = "clean"          # provider affirmatively vouches for it
    UNKNOWN = "unknown"      # provider has no record — NOT the same as clean
    ERROR = "error"          # lookup failed
    RATE_LIMITED = "rate_limited"
    SKIPPED = "skipped"      # not configured (e.g. no API key)


@dataclass
class CTIResult:
    provider: str
    status: ProviderStatus
    detail: dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0
    error: str | None = None

    @property
    def is_malicious(self) -> bool:
        return self.status is ProviderStatus.HIT

    @property
    def is_usable(self) -> bool:
        return self.status in (ProviderStatus.HIT, ProviderStatus.CLEAN,
                               ProviderStatus.UNKNOWN)

    def as_dict(self) -> dict:
        return {
            "provider": self.provider,
            "status": self.status.value,
            "detail": self.detail,
            "latency_ms": round(self.latency_ms, 1),
            "error": self.error,
        }


@dataclass
class CTIBundle:
    """All provider results for one URL, plus the derived domain facts."""

    url: str
    registered_domain: str
    results: list[CTIResult] = field(default_factory=list)
    collected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def by_provider(self, name: str) -> CTIResult | None:
        return next((r for r in self.results if r.provider == name), None)

    @property
    def malicious_hits(self) -> list[CTIResult]:
        return [r for r in self.results if r.is_malicious]

    @property
    def domain_age_days(self) -> int | None:
        whois = self.by_provider("whois")
        if whois and whois.status is ProviderStatus.CLEAN:
            return whois.detail.get("age_days")
        return None

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "registered_domain": self.registered_domain,
            "collected_at": self.collected_at,
            "results": [r.as_dict() for r in self.results],
        }


class CTIProvider(Protocol):
    name: str

    def lookup(self, url: str, registered_domain: str) -> CTIResult: ...


# ---------------------------------------------------------------------------
# base class handling timing, error containment, and rate limiting
# ---------------------------------------------------------------------------


class BaseProvider:
    name = "base"
    rate_per_minute: float = 60.0

    def __init__(self, timeout: float = 3.0, rate_per_minute: float | None = None):
        self.timeout = timeout
        self.bucket = TokenBucket(rate_per_minute or self.rate_per_minute)

    def _query(self, url: str, registered_domain: str) -> CTIResult:
        raise NotImplementedError

    def lookup(self, url: str, registered_domain: str) -> CTIResult:
        """Wraps ``_query`` so no subclass can violate the never-raise contract."""
        if not self.bucket.try_acquire():
            return CTIResult(self.name, ProviderStatus.RATE_LIMITED,
                             detail={"retry_in_s": round(self.bucket.wait_time(), 1)})
        t0 = time.monotonic()
        try:
            result = self._query(url, registered_domain)
        except Exception as exc:  # noqa: BLE001 - containment is the point
            result = CTIResult(self.name, ProviderStatus.ERROR,
                               error=f"{type(exc).__name__}: {exc}")
        result.latency_ms = (time.monotonic() - t0) * 1000
        return result


# ---------------------------------------------------------------------------
# real providers  (require network + credentials; not exercised in CI)
# ---------------------------------------------------------------------------


class URLhausProvider(BaseProvider):
    """URLhaus is an exact-match blocklist of known-malicious URLs.

    A hit here is about as close to ground truth as CTI gets, which is why the
    fusion layer lets it override the model outright.

    Authentication
    --------------
    abuse.ch requires an ``Auth-Key`` header on its API endpoints. Without one
    the service rejects every request, which presents as a blanket failure on
    every URL regardless of domain — the signature of a misconfiguration, not
    of a threat-intel miss.

    Get a free key from an abuse.ch account and supply it as ``ABUSECH_AUTH_KEY``
    (or ``URLHAUS_AUTH_KEY``). With no key the provider reports ``SKIPPED``,
    exactly as ``VirusTotalProvider`` does, rather than issuing a doomed request
    and reporting ``ERROR``.

    Failure semantics
    -----------------
    An authentication or transport failure NEVER becomes ``CLEAN`` or a
    contributing ``UNKNOWN``. A blocklist that could not be consulted has told
    us nothing, and the verdict must say so honestly instead of implying the
    URL was checked and cleared.
    """

    name = "urlhaus"
    rate_per_minute = 120.0
    ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"

    # query_status values that mean "we asked correctly, URLhaus has no record"
    _NO_RECORD = frozenset({"no_results", "ok_no_results"})
    # values that indicate WE sent a bad request — an integration bug, not a
    # threat-intel answer. Previously these collapsed into UNKNOWN and were
    # therefore invisible forever.
    _CLIENT_ERROR = frozenset({
        "invalid_url", "http_post_expected", "missing_parameter",
        "unauthorized", "invalid_auth_key",
    })

    def __init__(self, auth_key: str | None = None, timeout: float = 3.0,
                 http_post=None):
        super().__init__(timeout=timeout)
        self.auth_key = auth_key or os.getenv("ABUSECH_AUTH_KEY") \
            or os.getenv("URLHAUS_AUTH_KEY")
        # Injectable transport. Without this seam the HTTP layer cannot be
        # substituted in tests, which is why the auth failure went unnoticed.
        self._http_post = http_post

    @property
    def is_configured(self) -> bool:
        return bool(self.auth_key)

    def _post(self, data: dict, headers: dict):
        if self._http_post is not None:
            return self._http_post(self.ENDPOINT, data, headers, self.timeout)
        import httpx

        return httpx.post(self.ENDPOINT, data=data, headers=headers,
                          timeout=self.timeout)

    def lookup(self, url: str, registered_domain: str) -> CTIResult:
        # Checked before the rate-limit gate: an unconfigured provider should
        # not consume budget, and SKIPPED is a configuration state rather than
        # a lookup outcome.
        if not self.is_configured:
            return CTIResult(self.name, ProviderStatus.SKIPPED, detail={
                "reason": "no abuse.ch Auth-Key configured",
                "fix": "set ABUSECH_AUTH_KEY (free from abuse.ch)",
            })
        return super().lookup(url, registered_domain)

    def _query(self, url: str, registered_domain: str) -> CTIResult:
        response = self._post({"url": url}, {"Auth-Key": self.auth_key})
        status = getattr(response, "status_code", None)

        # Distinguish HTTP failure modes. raise_for_status() collapsed 401,
        # 429 and 503 into one opaque error, so a permanent misconfiguration
        # was indistinguishable from a transient outage and never got fixed.
        if status in (401, 403):
            return CTIResult(self.name, ProviderStatus.ERROR, detail={
                "http_status": status,
                "fix": "abuse.ch rejected the Auth-Key; check ABUSECH_AUTH_KEY",
            }, error=f"authentication rejected (HTTP {status})")
        if status == 429:
            return CTIResult(self.name, ProviderStatus.RATE_LIMITED,
                             detail={"http_status": status})
        if status is not None and status >= 400:
            return CTIResult(self.name, ProviderStatus.ERROR,
                             detail={"http_status": status},
                             error=f"HTTP {status} from urlhaus")

        try:
            data = response.json()
        except Exception as exc:  # noqa: BLE001
            body = str(getattr(response, "text", ""))[:120]
            return CTIResult(self.name, ProviderStatus.ERROR,
                             detail={"http_status": status, "body": body},
                             error=f"malformed JSON: {type(exc).__name__}")

        query_status = str(data.get("query_status", "")).lower()

        if query_status == "ok":
            return CTIResult(self.name, ProviderStatus.HIT, detail={
                "threat": data.get("threat"),
                "date_added": data.get("date_added"),
                "url_status": data.get("url_status"),
                "tags": data.get("tags") or [],
            })
        if query_status in self._NO_RECORD:
            return CTIResult(self.name, ProviderStatus.UNKNOWN,
                             detail={"query_status": query_status})
        if query_status in self._CLIENT_ERROR:
            return CTIResult(self.name, ProviderStatus.ERROR,
                             detail={"query_status": query_status},
                             error=f"urlhaus rejected the request: {query_status}")
        # Unrecognised value: report it rather than silently calling it UNKNOWN,
        # so an upstream API change surfaces instead of degrading quietly.
        return CTIResult(self.name, ProviderStatus.ERROR,
                         detail={"query_status": query_status or "<missing>"},
                         error="unrecognised query_status from urlhaus")


class VirusTotalProvider(BaseProvider):
    """VirusTotal URL report.

    Free tier is 4 requests/minute — roughly 5,760/day, which a single active
    browser can exhaust. This provider will spend most of its life
    RATE_LIMITED, and that is a normal operating state, not a failure.
    """

    name = "virustotal"
    rate_per_minute = 4.0
    ENDPOINT = "https://www.virustotal.com/api/v3/urls/{url_id}"

    def __init__(self, api_key: str | None = None, timeout: float = 5.0,
                 malicious_threshold: int = 2):
        super().__init__(timeout=timeout)
        self.api_key = api_key
        self.malicious_threshold = malicious_threshold

    def _url_id(self, url: str) -> str:
        import base64

        return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    def _query(self, url: str, registered_domain: str) -> CTIResult:
        if not self.api_key:
            return CTIResult(self.name, ProviderStatus.SKIPPED,
                             detail={"reason": "no api key configured"})
        import httpx

        r = httpx.get(
            self.ENDPOINT.format(url_id=self._url_id(url)),
            headers={"x-apikey": self.api_key}, timeout=self.timeout,
        )
        if r.status_code == 404:
            return CTIResult(self.name, ProviderStatus.UNKNOWN,
                             detail={"reason": "not previously scanned"})
        r.raise_for_status()
        stats = (r.json().get("data", {}).get("attributes", {})
                 .get("last_analysis_stats", {}))
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        detail = {"malicious": malicious, "suspicious": suspicious,
                  "harmless": int(stats.get("harmless", 0))}
        if malicious >= self.malicious_threshold:
            return CTIResult(self.name, ProviderStatus.HIT, detail=detail)
        # A handful of engines flagging it is not consensus; report as unknown
        # rather than clean so it neither triggers nor suppresses a warning.
        if malicious + suspicious > 0:
            return CTIResult(self.name, ProviderStatus.UNKNOWN, detail=detail)
        return CTIResult(self.name, ProviderStatus.CLEAN, detail=detail)


class WhoisProvider(BaseProvider):
    """Domain age. Newly registered domains are the core phishing tell.

    Note this returns CLEAN with an ``age_days`` payload rather than a verdict:
    WHOIS reports a fact, and interpreting that fact is the scorer's job.
    """

    name = "whois"
    rate_per_minute = 30.0

    def _query(self, url: str, registered_domain: str) -> CTIResult:
        import whois  # python-whois

        if not registered_domain:
            return CTIResult(self.name, ProviderStatus.UNKNOWN,
                             detail={"reason": "no registered domain (IP host?)"})
        record = whois.whois(registered_domain)
        created = record.creation_date
        if isinstance(created, list):
            created = created[0] if created else None
        if not isinstance(created, datetime):
            return CTIResult(self.name, ProviderStatus.UNKNOWN,
                             detail={"reason": "no creation date in record"})
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - created).days
        return CTIResult(self.name, ProviderStatus.CLEAN, detail={
            "age_days": age_days,
            "created": created.isoformat(),
            "registrar": str(record.registrar) if record.registrar else None,
        })


class DNSProvider(BaseProvider):
    """Passive DNS facts: resolution, record count, TTL.

    A domain that does not resolve at all, or resolves with a very low TTL
    (fast-flux hosting), is worth noting. Again: facts, not verdicts.
    """

    name = "dns"
    rate_per_minute = 120.0

    def _query(self, url: str, registered_domain: str) -> CTIResult:
        import dns.resolver

        if not registered_domain:
            return CTIResult(self.name, ProviderStatus.UNKNOWN)
        resolver = dns.resolver.Resolver()
        resolver.lifetime = self.timeout
        try:
            answer = resolver.resolve(registered_domain, "A")
        except Exception:
            return CTIResult(self.name, ProviderStatus.UNKNOWN,
                             detail={"resolves": False})
        return CTIResult(self.name, ProviderStatus.CLEAN, detail={
            "resolves": True,
            "a_record_count": len(answer),
            "ttl": int(answer.rrset.ttl) if answer.rrset else None,
        })


# ---------------------------------------------------------------------------
# fakes — used by the test suite and by offline development
# ---------------------------------------------------------------------------


class FakeProvider(BaseProvider):
    """Scriptable provider for tests. No network, fully deterministic."""

    def __init__(self, name: str, responses: dict[str, CTIResult] | None = None,
                 default: CTIResult | None = None, delay: float = 0.0,
                 raises: Exception | None = None, rate_per_minute: float = 10_000):
        super().__init__(rate_per_minute=rate_per_minute)
        self.name = name
        self.responses = responses or {}
        self.default = default
        self.delay = delay
        self.raises = raises
        self.call_count = 0
        self.calls: list[str] = []

    def _query(self, url: str, registered_domain: str) -> CTIResult:
        self.call_count += 1
        self.calls.append(url)
        if self.delay:
            time.sleep(self.delay)
        if self.raises:
            raise self.raises
        if url in self.responses:
            return self.responses[url]
        if registered_domain in self.responses:
            return self.responses[registered_domain]
        return self.default or CTIResult(self.name, ProviderStatus.UNKNOWN)


def collect(providers: list[CTIProvider], url: str,
            registered_domain: str) -> CTIBundle:
    """Run every provider and bundle the results.

    Sequential on purpose: this runs on a background worker where wall-clock
    time is not user-visible, and sequential execution keeps rate-limit
    accounting simple and predictable. Parallelise only if enrichment lag
    becomes a measured problem.
    """
    return CTIBundle(
        url=url,
        registered_domain=registered_domain,
        results=[p.lookup(url, registered_domain) for p in providers],
    )
