"""
Lexical feature extraction — the fast path of PhishGuard.

Everything here is pure string math: no DNS, no WHOIS, no network of any kind.
That is a hard architectural rule, not a preference. The browser extension
blocks on this code, so it must stay in the low-milliseconds range. Anything
requiring I/O belongs in the async enrichment layer.

Feature families
----------------
1. structural  - lengths, counts, ratios over the URL components
2. host        - character statistics of the hostname (entropy, consonant runs)
3. obfuscation - encoding depth, embedded URLs, shorteners, IP literals
4. brand       - keyword hits, brand-in-subdomain, typosquat edit distance

Every feature is numeric except ``tld``, which is emitted as a string and
encoded downstream (see ``pipeline.py``) so the model learns TLD risk from data
instead of a hardcoded "suspicious TLD" list.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from .lexicons import (
    BENIGN_INFRA_SUFFIXES,
    BRANDS,
    HOMOGLYPHS,
    KEYWORDS_ALL,
    KEYWORDS_AUTH,
    KEYWORDS_FINANCE,
    KEYWORDS_URGENCY,
    REDIRECT_PARAMS,
    SHORTENERS,
)
from .urlutils import ParsedURL, decode_layers, parse_url

_VOWELS = frozenset("aeiou")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_BASE64ish_RE = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
_HEXish_RE = re.compile(r"(?:0x|%)[0-9a-fA-F]{2,}")
_EMBEDDED_URL_RE = re.compile(r"(?:https?%3a|https?:)//?", re.IGNORECASE)


# ---------------------------------------------------------------------------
# primitives
# ---------------------------------------------------------------------------


def shannon_entropy(text: str) -> float:
    """Bits per character. Random-looking (DGA) hostnames score high."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def max_consonant_run(text: str) -> int:
    """Longest run of consecutive consonants — pronounceability proxy."""
    best = run = 0
    for ch in text:
        if ch.isalpha() and ch not in _VOWELS:
            run += 1
            best = max(best, run)
        else:
            run = 0
    return best


def vowel_ratio(text: str) -> float:
    letters = [c for c in text if c.isalpha()]
    if not letters:
        return 0.0
    return sum(c in _VOWELS for c in letters) / len(letters)


def damerau_levenshtein(a: str, b: str, max_distance: int = 3) -> int:
    """Optimal String Alignment distance with an early-exit bound.

    Bounded because we only care whether a domain is *near* a brand; anything
    past ``max_distance`` is "not a typosquat" and computing the exact value
    would waste time in the request path.
    """
    if a == b:
        return 0
    if abs(len(a) - len(b)) > max_distance:
        return max_distance + 1

    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * len(b)
        row_best = cur[0]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                val = min(val, prev2[j - 2] + 1)
            cur[j] = val
            row_best = min(row_best, val)
        if row_best > max_distance:
            return max_distance + 1
        prev2, prev = prev, cur
    return prev[len(b)]


def fold_homoglyphs(text: str) -> str:
    """Canonicalize visually-confusable characters before distance comparison.

    Multi-character rules ("rn" -> "m") are applied before single-character
    ones so ``paypaI`` and ``paypa1`` both fold onto ``paypal``.
    """
    out = text.lower()
    for src, dst in HOMOGLYPHS.items():
        if len(src) > 1:
            out = out.replace(src, dst)
    return "".join(HOMOGLYPHS.get(c, c) if len(HOMOGLYPHS.get(c, c)) == 1 else c
                    for c in out)


def tokenize(text: str) -> list[str]:
    """Split on non-alphanumerics; used for keyword and brand matching."""
    return [t for t in _TOKEN_SPLIT_RE.split(text.lower()) if t]


def _count_any(text: str, chars: str) -> int:
    return sum(text.count(c) for c in chars)


# ---------------------------------------------------------------------------
# brand / typosquat analysis
# ---------------------------------------------------------------------------


def punycode_decode(label: str) -> str:
    """Decode an IDNA/punycode label to Unicode so homoglyph folding can see it.

    ``xn--pypal-4ve`` is opaque as ASCII but decodes to a Cyrillic-spoofed
    "paypal", which then folds onto the real brand. Without this step every
    IDN homograph attack looks like an unremarkable random domain.
    """
    if "xn--" not in label:
        return label
    try:
        return label.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return label


def brand_analysis(p: ParsedURL, brands: frozenset[str] = BRANDS) -> dict[str, Any]:
    """Signals derived from comparing the URL against known brand names.

    Four mutually exclusive relationships a domain can have to a brand, and the
    features that express each:

    ==========================  ====================================  =========
    relationship                example                               distance
    ==========================  ====================================  =========
    legitimate exact brand      ``google.com``                        raw 0
    homoglyph / folded spoof    ``paypa1.com``, ``xn--pypal-4ve``     raw >= 1
    close typosquat             ``gooogle.com``                       raw 1-2
    no meaningful relation      ``brightlabs.io``                     raw >= 3
    ==========================  ====================================  =========

    TWO distances are emitted, deliberately:

    ``brand_min_edit_distance``     computed on the RAW label. Zero if and only
                                    if the domain genuinely IS the brand.
    ``brand_folded_edit_distance``  computed AFTER homoglyph folding. Zero for
                                    a legitimate brand *or* a lookalike spoof.

    Their difference is itself the impersonation signal: a large gap means the
    domain only resembles a brand once confusable characters are normalised,
    which is precisely what a homoglyph attack does.

    Previously a single distance was computed on the folded label, so
    ``google.com`` and ``paypa1.com`` both scored 0 and were indistinguishable
    to the model on the strongest brand feature. That is the same conflation
    already fixed for ``brand_exact_match`` vs ``brand_homoglyph_match``; it
    simply had not been propagated to the distance.

    The three boolean relationship flags are mutually exclusive by
    construction, so at most one can fire for any domain.
    """
    domain = p.domain_label.lower()
    unicode_domain = punycode_decode(domain)
    folded_domain = fold_homoglyphs(unicode_domain)

    # exact  -> the label really IS the brand                     => benign
    # folded -> matches only AFTER folding ("paypa1", "arnazon",
    #           "xn--pypal-4ve")                                  => attack
    exact_brand = domain in brands
    folded_match = (not exact_brand) and folded_domain in brands

    def _nearest(label: str) -> int:
        """Bounded distance from ``label`` to the closest brand."""
        if not label:
            return 4
        if label in brands:
            return 0
        best = 4
        for brand in brands:
            if abs(len(brand) - len(label)) > 3:
                continue
            d = damerau_levenshtein(label, brand, max_distance=3)
            if d < best:
                best = d
                if d == 1:
                    break
        return best

    # RAW distance: 0 only when the domain genuinely is the brand.
    raw_distance = _nearest(domain)
    # FOLDED distance: 0 for a legitimate brand OR a lookalike spoof.
    folded_distance = 0 if (exact_brand or folded_match) else _nearest(folded_domain)

    # Typosquat means "close to a brand without being one and without being a
    # character-substitution lookalike" — kept exclusive of the other two flags
    # so the three relationships never overlap.
    is_typosquat = (not exact_brand) and (not folded_match) and 1 <= raw_distance <= 2

    # A brand token living in the SUBDOMAIN while the registered domain is
    # something else: paypal.com.secure-login.xyz -> registered "secure-login".
    sub_tokens = set(tokenize(p.subdomain))
    brand_in_subdomain = bool(sub_tokens & brands) and not exact_brand

    # Brand appearing in the path/query of a non-brand domain.
    path_tokens = set(tokenize(p.path + " " + p.query))
    brand_in_path = bool(path_tokens & brands) and not exact_brand

    # A brand token glued into a longer label: "paypal-secure-login".
    brand_compound = False
    if not exact_brand and folded_domain:
        for part in re.split(r"[-_]", folded_domain):
            if part in brands:
                brand_compound = True
                break
        if not brand_compound:
            for brand in brands:
                if len(brand) >= 5 and brand in folded_domain:
                    brand_compound = True
                    break

    on_benign_infra = any(
        p.hostname == s or p.hostname.endswith("." + s)
        for s in BENIGN_INFRA_SUFFIXES
    )

    return {
        # --- mutually exclusive relationship flags ---
        # legitimate brand domain — should push the score DOWN
        "brand_exact_match": int(exact_brand),
        # spoofed brand domain — should push the score UP, hard
        "brand_homoglyph_match": int(folded_match),
        "brand_is_typosquat": int(is_typosquat),
        # --- distances (see brand_analysis docstring) ---
        "brand_min_edit_distance": raw_distance,        # 0 <=> genuinely IS the brand
        "brand_folded_edit_distance": folded_distance,  # 0 <=> is OR imitates
        # gap > 0 means the resemblance only appears after normalising
        # confusable characters — the defining shape of a homoglyph attack
        "brand_impersonation_gap": raw_distance - folded_distance,
        # --- context ---
        "brand_in_subdomain": int(brand_in_subdomain),
        "brand_in_path": int(brand_in_path),
        "brand_compound_label": int(brand_compound),
        "brand_homoglyph_shift": int(folded_domain != domain),
        "brand_is_punycode_idn": int("xn--" in domain),
        "on_benign_infra": int(on_benign_infra),
    }


# ---------------------------------------------------------------------------
# main entry point
# ---------------------------------------------------------------------------


def extract_features(
    url: str, brands: frozenset[str] = BRANDS
) -> dict[str, Any]:
    """Return the full lexical feature dict for a single URL.

    The dict is flat and stable in key order so it can be fed straight into a
    ``pandas.DataFrame`` or a ``DictVectorizer`` without reordering surprises.
    """
    p = parse_url(url)
    raw = p.raw
    host = p.hostname
    path = p.path
    query = p.query

    decoded_full, decode_depth = decode_layers(raw)

    host_labels = [l for l in host.split(".") if l] if host else []
    path_segments = [s for s in path.split("/") if s]
    query_pairs = [kv for kv in query.split("&") if kv] if query else []
    query_keys = {kv.split("=", 1)[0].lower() for kv in query_pairs}

    digits_in_host = sum(c.isdigit() for c in host)
    digits_in_url = sum(c.isdigit() for c in raw)
    letters_in_url = sum(c.isalpha() for c in raw)

    features: dict[str, Any] = {}

    # -- 1. structural ------------------------------------------------------
    features.update(
        {
            "url_length": len(raw),
            "hostname_length": len(host),
            "path_length": len(path),
            "query_length": len(query),
            "fragment_length": len(p.fragment),
            "num_dots": host.count("."),
            "num_hyphens_host": host.count("-"),
            "num_underscore": raw.count("_"),
            "num_slashes_path": path.count("/"),
            "num_at": raw.count("@"),
            "num_question": raw.count("?"),
            "num_equals": raw.count("="),
            "num_ampersand": raw.count("&"),
            "num_percent": raw.count("%"),
            "num_tilde": raw.count("~"),
            "num_special_chars": _count_any(raw, "!#$&'()*+,;<>[]^`{|}"),
            "subdomain_count": max(0, len(host_labels) - 2) if not p.is_ip_host else 0,
            "path_depth": len(path_segments),
            "num_query_params": len(query_pairs),
            "longest_path_segment": max((len(s) for s in path_segments), default=0),
            "longest_host_label": max((len(l) for l in host_labels), default=0),
            "digit_ratio_url": digits_in_url / len(raw) if raw else 0.0,
            "digit_ratio_host": digits_in_host / len(host) if host else 0.0,
            "letter_ratio_url": letters_in_url / len(raw) if raw else 0.0,
            "has_file_extension": int(
                bool(re.search(r"\.(php|html?|aspx?|jsp|cgi|exe|zip|apk|scr)$",
                               path, re.IGNORECASE))
            ),
        }
    )

    # -- 2. host character statistics --------------------------------------
    features.update(
        {
            "host_entropy": shannon_entropy(host),
            "domain_entropy": shannon_entropy(p.domain_label),
            "host_max_consonant_run": max_consonant_run(host.replace(".", "")),
            "host_vowel_ratio": vowel_ratio(host),
            "domain_label_length": len(p.domain_label),
            "subdomain_length": len(p.subdomain),
            "has_www": int(host.startswith("www.")),
            "tld_length": len(p.suffix.split(".")[-1]) if p.suffix else 0,
            "is_multipart_suffix": int("." in p.suffix),
        }
    )

    # -- 3. obfuscation -----------------------------------------------------
    # Run embedded-URL detection on the DECODED string. An open-redirect
    # payload is almost always percent-encoded (`?next=http%3A%2F%2Fevil.tk`),
    # so scanning the raw URL finds nothing — which was the entire reason for
    # decoding it in the first place.
    embedded_scan = decoded_full[8:] if len(decoded_full) > 8 else ""
    embedded = _EMBEDDED_URL_RE.findall(embedded_scan)
    b64_hits = [m for m in _BASE64ish_RE.findall(path + query)
                if shannon_entropy(m) > 3.5]

    features.update(
        {
            "is_ip_host": int(p.is_ip_host),
            "is_https": int(p.scheme == "https"),
            "has_port": int(p.port is not None),
            "is_nonstandard_port": int(
                p.port is not None and p.port not in (80, 443)
            ),
            "is_punycode": int("xn--" in host),
            "is_shortener": int(p.registered_domain in SHORTENERS),
            "encoding_depth": decode_depth,
            "decoded_length_delta": len(raw) - len(decoded_full),
            "num_hex_escapes": len(_HEXish_RE.findall(raw)),
            "has_double_slash_in_path": int("//" in path),
            "num_embedded_urls": len(embedded),
            "has_base64_segment": int(bool(b64_hits)),
            "num_redirect_params": len(query_keys & REDIRECT_PARAMS),
            "has_at_before_host": int("@" in raw.split("//", 1)[-1].split("/", 1)[0]),
        }
    )

    # -- 4. keywords + brand ------------------------------------------------
    url_tokens = tokenize(decoded_full)
    token_set = set(url_tokens)
    host_tokens = set(tokenize(host))

    features.update(
        {
            "kw_auth_count": len(token_set & KEYWORDS_AUTH),
            "kw_urgency_count": len(token_set & KEYWORDS_URGENCY),
            "kw_finance_count": len(token_set & KEYWORDS_FINANCE),
            "kw_total_count": len(token_set & KEYWORDS_ALL),
            "kw_in_hostname": len(host_tokens & KEYWORDS_ALL),
            "token_count": len(url_tokens),
            "mean_token_length": (
                sum(len(t) for t in url_tokens) / len(url_tokens)
                if url_tokens else 0.0
            ),
        }
    )
    features.update(brand_analysis(p, brands=brands))

    # Categorical, encoded downstream — never one-hot here.
    features["tld"] = p.suffix or "<none>"

    return features


FEATURE_NAMES: tuple[str, ...] = tuple(
    k for k in extract_features("https://example.com/").keys() if k != "tld"
)
CATEGORICAL_FEATURES: tuple[str, ...] = ("tld",)


def extract_batch(urls: list[str], brands: frozenset[str] = BRANDS) -> list[dict]:
    """Vectorized-ish helper for dataset construction."""
    return [extract_features(u, brands=brands) for u in urls]
