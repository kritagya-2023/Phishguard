"""
Risk fusion — turning a model probability plus CTI facts into a verdict.

The governing principle
-----------------------
**CTI raises confidently; it lowers almost never.**

No feed knows about a phishing site registered twenty minutes ago. If "absent
from VirusTotal" were allowed to pull a score down, the system would be most
confident exactly when it is most wrong — on zero-day phishing, which is the
threat the spec names in its first sentence. So ``UNKNOWN`` is inert, and only
a narrow, explicit allowlist can lower a verdict.

Preserving the Phase 2 calibration
----------------------------------
The model's thresholds were selected at a measured false-positive rate. Fusion
must not quietly undo that work, so the model contributes its band through
those exact thresholds, and CTI applies *discrete, named overrides* on top.
Nothing multiplies the probability by a fudge factor: every adjustment is a
listed rule with a reason string attached, which is also what makes the
analyst report explainable rather than a bare number.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .cti import CTIBundle, ProviderStatus
from .features import extract_features
from .urlutils import parse_url


class Band(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"

    @property
    def rank(self) -> int:
        return {"benign": 0, "suspicious": 1, "malicious": 2}[self.value]


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Signal:
    """One human-readable reason contributing to the verdict."""

    code: str
    severity: Severity
    message: str
    source: str            # "model" | "lexical" | provider name
    detail: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {**asdict(self), "severity": self.severity.value}


@dataclass
class Verdict:
    url: str
    registered_domain: str
    band: Band
    model_score: float
    signals: list[Signal]
    cti_status: str                 # "complete" | "pending" | "unavailable"
    thresholds: dict[str, float]
    latency_ms: float = 0.0
    model_version: str = "unknown"
    evaluated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def blocked(self) -> bool:
        return self.band is Band.MALICIOUS

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "registered_domain": self.registered_domain,
            "band": self.band.value,
            "blocked": self.blocked,
            "model_score": round(self.model_score, 4),
            "cti_status": self.cti_status,
            "signals": [s.as_dict() for s in self.signals],
            "thresholds": self.thresholds,
            "latency_ms": round(self.latency_ms, 2),
            "model_version": self.model_version,
            "evaluated_at": self.evaluated_at,
        }


# ---------------------------------------------------------------------------
# lexical signals — explain WHY the model saw what it saw
# ---------------------------------------------------------------------------

_LEXICAL_RULES: list[tuple[str, Severity, str]] = [
    ("brand_in_subdomain", Severity.HIGH,
     "A known brand name appears in the subdomain while the registered domain "
     "belongs to someone else."),
    ("brand_homoglyph_match", Severity.CRITICAL,
     "The domain matches a known brand only after substituting "
     "visually-confusable characters."),
    ("brand_is_typosquat", Severity.HIGH,
     "The domain is within a one- or two-character edit of a known brand."),
    ("brand_compound_label", Severity.MEDIUM,
     "A brand name is embedded inside a longer domain label."),
    ("is_ip_host", Severity.MEDIUM,
     "The host is a raw IP address rather than a domain name."),
    ("has_at_before_host", Severity.HIGH,
     "The URL uses an '@' before the host, which hides the real destination."),
    ("is_punycode", Severity.MEDIUM,
     "The domain uses punycode encoding, often used for lookalike domains."),
    ("has_base64_segment", Severity.LOW,
     "The URL contains a high-entropy encoded segment."),
]


def lexical_signals(features: dict[str, Any]) -> list[Signal]:
    """Named reasons derived from the feature vector.

    These do not change the score — the model already consumed these features.
    They exist so a verdict can be explained to a human, which the spec
    requires as a deliverable ("structured threat reports").
    """
    signals: list[Signal] = []
    for key, severity, message in _LEXICAL_RULES:
        if features.get(key):
            signals.append(Signal(code=key.upper(), severity=severity,
                                  message=message, source="lexical"))

    if features.get("encoding_depth", 0) >= 2:
        signals.append(Signal(
            "NESTED_ENCODING", Severity.MEDIUM,
            "The URL is percent-encoded more than once, which obscures its "
            "true destination.", "lexical",
            {"depth": features["encoding_depth"]}))

    if features.get("num_embedded_urls", 0) > 0:
        signals.append(Signal(
            "EMBEDDED_URL", Severity.MEDIUM,
            "Another URL is embedded in the query string (possible open "
            "redirect).", "lexical", {"count": features["num_embedded_urls"]}))

    if features.get("is_shortener"):
        signals.append(Signal(
            "URL_SHORTENER", Severity.INFO,
            "Shortened URL — the true destination cannot be assessed without "
            "expansion.", "lexical"))
    return signals


# ---------------------------------------------------------------------------
# the scorer
# ---------------------------------------------------------------------------


@dataclass
class ScoringConfig:
    """Thresholds come from the Phase 2 sweep, not from intuition.

    ``malicious_threshold`` is the calibrated operating point (max recall at
    the target FPR). ``suspicious_threshold`` is a looser point used to warn
    rather than block. Both belong in the saved model metadata so serving and
    training can never drift apart.
    """

    malicious_threshold: float = 0.90
    suspicious_threshold: float = 0.50
    new_domain_days: int = 30
    very_new_domain_days: int = 7
    allowlist: frozenset[str] = frozenset()

    @classmethod
    def from_model(cls, model, **overrides) -> "ScoringConfig":
        meta = getattr(model, "metadata", {}) or {}
        return cls(
            malicious_threshold=getattr(model, "threshold", 0.9),
            suspicious_threshold=float(
                meta.get("suspicious_threshold", getattr(model, "threshold", 0.9) / 2)
            ),
            **overrides,
        )


class RiskScorer:
    """Combines model output and CTI into an explainable verdict.

    Deliberately has no knowledge of HTTP, databases, or FastAPI: it takes
    values and returns a value. That is what makes the decision logic testable
    without a running server.
    """

    def __init__(self, config: ScoringConfig | None = None):
        self.config = config or ScoringConfig()

    # -- model band ---------------------------------------------------------

    def _band_from_score(self, score: float) -> tuple[Band, list[Signal]]:
        cfg = self.config
        if score >= cfg.malicious_threshold:
            return Band.MALICIOUS, [Signal(
                "MODEL_HIGH_CONFIDENCE", Severity.HIGH,
                f"The classifier scored this URL {score:.1%}, at or above the "
                f"calibrated blocking threshold.", "model",
                {"score": round(score, 4), "threshold": cfg.malicious_threshold})]
        if score >= cfg.suspicious_threshold:
            return Band.SUSPICIOUS, [Signal(
                "MODEL_ELEVATED", Severity.MEDIUM,
                f"The classifier scored this URL {score:.1%}, above the warning "
                f"threshold but below the blocking threshold.", "model",
                {"score": round(score, 4)})]
        return Band.BENIGN, []

    # -- CTI overrides ------------------------------------------------------

    def _cti_signals(self, cti: CTIBundle | None) -> tuple[Band | None, list[Signal]]:
        """Return an override band (or None) plus the reasons.

        Only HIT results and concrete facts move the verdict. UNKNOWN is inert
        by design.
        """
        if cti is None:
            return None, []

        signals: list[Signal] = []
        override: Band | None = None

        for hit in cti.malicious_hits:
            signals.append(Signal(
                f"CTI_HIT_{hit.provider.upper()}", Severity.CRITICAL,
                f"{hit.provider} affirmatively lists this URL as malicious.",
                hit.provider, hit.detail))
            override = Band.MALICIOUS

        age = cti.domain_age_days
        if age is not None:
            if age <= self.config.very_new_domain_days:
                signals.append(Signal(
                    "DOMAIN_VERY_NEW", Severity.HIGH,
                    f"The domain was registered {age} day(s) ago. Phishing "
                    f"infrastructure is typically days old.", "whois",
                    {"age_days": age}))
            elif age <= self.config.new_domain_days:
                signals.append(Signal(
                    "DOMAIN_NEW", Severity.MEDIUM,
                    f"The domain was registered {age} days ago.", "whois",
                    {"age_days": age}))

        dns = cti.by_provider("dns")
        if dns and dns.status is ProviderStatus.CLEAN:
            if dns.detail.get("resolves") is False:
                signals.append(Signal(
                    "DNS_NO_RESOLUTION", Severity.LOW,
                    "The domain does not currently resolve.", "dns"))
            ttl = dns.detail.get("ttl")
            if ttl is not None and ttl < 300:
                signals.append(Signal(
                    "DNS_LOW_TTL", Severity.LOW,
                    f"Very low DNS TTL ({ttl}s), consistent with fast-flux "
                    f"hosting.", "dns", {"ttl": ttl}))

        for r in cti.results:
            if r.status is ProviderStatus.ERROR:
                signals.append(Signal(
                    f"CTI_ERROR_{r.provider.upper()}", Severity.INFO,
                    f"{r.provider} lookup failed; its intelligence is missing "
                    f"from this verdict.", r.provider, {"error": r.error}))
            elif r.status is ProviderStatus.RATE_LIMITED:
                signals.append(Signal(
                    f"CTI_RATE_LIMITED_{r.provider.upper()}", Severity.INFO,
                    f"{r.provider} is rate limited; its intelligence is missing "
                    f"from this verdict.", r.provider, r.detail))

        return override, signals

    # -- escalation ---------------------------------------------------------

    def _escalate(self, band: Band, signals: list[Signal]) -> tuple[Band, list[Signal]]:
        """A suspicious URL on a brand-new domain becomes malicious.

        Neither fact alone is conclusive: plenty of benign domains are new, and
        the model's suspicious band sits below its calibrated blocking point.
        Together they are the standard phishing profile, and the combination is
        far more specific than either part.
        """
        if band is not Band.SUSPICIOUS:
            return band, signals
        codes = {s.code for s in signals}
        if "DOMAIN_VERY_NEW" in codes and (
            {"BRAND_IN_SUBDOMAIN", "BRAND_IS_TYPOSQUAT", "BRAND_HOMOGLYPH_MATCH",
             "BRAND_COMPOUND_LABEL"} & codes
        ):
            signals.append(Signal(
                "ESCALATED_NEW_DOMAIN_BRAND_ABUSE", Severity.HIGH,
                "Escalated to malicious: brand impersonation on a domain "
                "registered within the last week.", "fusion"))
            return Band.MALICIOUS, signals
        return band, signals

    # -- entry point --------------------------------------------------------

    def score(
        self,
        url: str,
        model_score: float,
        features: dict[str, Any] | None = None,
        cti: CTIBundle | None = None,
        cti_status: str = "pending",
        model_version: str = "unknown",
        latency_ms: float = 0.0,
    ) -> Verdict:
        parsed = parse_url(url)
        feats = features if features is not None else extract_features(url)

        band, signals = self._band_from_score(model_score)
        signals += lexical_signals(feats)

        override, cti_sigs = self._cti_signals(cti)
        signals += cti_sigs

        # CTI raises only. An override can never pull a verdict downward.
        if override is not None and override.rank > band.rank:
            band = override

        band, signals = self._escalate(band, signals)

        # The one downgrade path: an explicit allowlist, and only when no
        # provider has affirmatively flagged the URL. A compromised legitimate
        # site is exactly why the CTI hit still wins here.
        if (parsed.registered_domain in self.config.allowlist
                and not (cti and cti.malicious_hits)):
            if band is not Band.BENIGN:
                signals.append(Signal(
                    "ALLOWLISTED", Severity.INFO,
                    "Domain is on the configured allowlist; verdict downgraded.",
                    "fusion", {"domain": parsed.registered_domain}))
            band = Band.BENIGN

        signals.sort(key=lambda s: ["critical", "high", "medium", "low",
                                    "info"].index(s.severity.value))

        return Verdict(
            url=url,
            registered_domain=parsed.registered_domain,
            band=band,
            model_score=model_score,
            signals=signals,
            cti_status=cti_status,
            thresholds={
                "malicious": self.config.malicious_threshold,
                "suspicious": self.config.suspicious_threshold,
            },
            latency_ms=latency_ms,
            model_version=model_version,
        )
