"""
URL parsing and normalization utilities.

Design note
-----------
Registered-domain extraction ideally uses the full Public Suffix List (via the
``tldextract`` package). This module ships a compact multi-part-suffix table so
the feature extractor has ZERO third-party dependencies and stays fast in the
request path. If ``tldextract`` is installed it is used automatically and the
built-in table is bypassed.

Swap order:
    1. tldextract (full PSL, ~1500 suffixes)  -- preferred in production
    2. built-in MULTI_PART_SUFFIXES table     -- fallback, covers ~99% of traffic
    3. last-two-labels heuristic              -- final fallback
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

try:  # optional dependency, wider Public Suffix List coverage when present
    import tldextract as _tldextract

    # include_psl_private_domains=True is REQUIRED, not an optimisation.
    # It defaults to False, which loads only the ICANN section of the Public
    # Suffix List and discards the PRIVATE section. The private section is
    # where the abused hosting providers live -- duckdns.org, github.io,
    # herokuapp.com, netlify.app. Without it, `victim.duckdns.org` resolves to
    # a registered domain of `duckdns.org`, so every phishing site on the
    # service shares one identity with the legitimate provider and inherits
    # its age and reputation. See _split_suffix for the full rationale.
    _TLD_EXTRACTOR = _tldextract.TLDExtract(
        suffix_list_urls=(),            # offline: use the bundled snapshot
        include_psl_private_domains=True,
    )
except Exception:  # pragma: no cover - exercised only when tldextract absent
    _TLD_EXTRACTOR = None


# Multi-label public suffixes that would otherwise be mis-split by a naive
# "last two labels" rule. Covers the long tail of country-code registries.
MULTI_PART_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "sch.uk",
        "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "res.in",
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "lg.jp",
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "co.za", "org.za", "net.za", "gov.za", "ac.za",
        "com.mx", "org.mx", "net.mx", "gob.mx", "edu.mx",
        "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr",
        "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
        "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
        "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw",
        "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr",
        "com.ar", "com.co", "com.pe", "com.ve", "com.ec", "com.uy",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
        "co.id", "or.id", "ac.id", "go.id", "web.id",
        "com.my", "net.my", "org.my", "gov.my", "edu.my",
        "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph",
        "com.pk", "net.pk", "org.pk", "gov.pk", "edu.pk",
        "com.bd", "com.np", "com.lk", "com.sa", "com.eg", "com.ng",
        "com.ua", "com.pl", "com.ru", "org.ru", "net.ru",
        "co.il", "org.il", "net.il", "ac.il", "gov.il",
        "com.vn", "net.vn", "org.vn", "gov.vn", "edu.vn",
        # widely abused free/dynamic-DNS style suffixes worth treating as
        # public suffixes so that "victim.duckdns.org" -> registered "victim"
        "duckdns.org", "no-ip.org", "hopto.org", "ddns.net", "serveo.net",
        "github.io", "gitlab.io", "netlify.app", "vercel.app", "pages.dev",
        "workers.dev", "web.app", "firebaseapp.com", "herokuapp.com",
        "r2.dev", "repl.co", "glitch.me", "onrender.com", "azurewebsites.net",
        "s3.amazonaws.com", "blob.core.windows.net", "weeblysite.com",
        "000webhostapp.com", "weebly.com", "wixsite.com", "square.site",
    }
)

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_PORT_RE = re.compile(r":(\d{1,5})$")


@dataclass(frozen=True, slots=True)
class ParsedURL:
    """Normalized view of a URL, computed once and reused by all extractors."""

    raw: str
    scheme: str
    hostname: str          # lowercased, port stripped, trailing dot removed
    port: int | None
    path: str
    query: str
    fragment: str
    subdomain: str         # "" when none
    registered_domain: str # e.g. "example.co.uk" ("" for IP hosts)
    domain_label: str      # e.g. "example" ("" for IP hosts)
    suffix: str            # e.g. "co.uk"
    is_ip_host: bool

    @property
    def host_and_path(self) -> str:
        return f"{self.hostname}{self.path}"

    @property
    def full_no_scheme(self) -> str:
        out = self.hostname + self.path
        if self.query:
            out += "?" + self.query
        if self.fragment:
            out += "#" + self.fragment
        return out


def ensure_scheme(url: str, default: str = "http") -> str:
    """Prepend a scheme when missing so urlsplit treats the host as a host.

    ``urlsplit("example.com/a")`` puts everything in ``path`` — a classic source
    of silently-broken features when datasets ship scheme-less domains.
    """
    url = url.strip()
    if not url:
        return url
    if _SCHEME_RE.match(url):
        return url
    if url.startswith("//"):
        return f"{default}:{url}"
    return f"{default}://{url}"


def _match_curated_suffix(labels: list[str]) -> tuple[str, str, str] | None:
    """Match against MULTI_PART_SUFFIXES, longest suffix first.

    Returns (subdomain, registered_domain, suffix) or None if no entry applies.
    """
    for take in (3, 2):
        if len(labels) > take:
            candidate = ".".join(labels[-take:])
            if candidate in MULTI_PART_SUFFIXES:
                registered = ".".join(labels[-(take + 1):])
                subdomain = ".".join(labels[: -(take + 1)])
                return subdomain, registered, candidate
    return None


def _split_suffix(hostname: str) -> tuple[str, str, str]:
    """Return (subdomain, registered_domain, suffix) for a hostname.

    Resolution order, and why it is this order:

    1. **Curated MULTI_PART_SUFFIXES table.** Authoritative. These entries are
       deliberate project decisions about where the ownership boundary sits,
       and they must produce the same answer on every machine.
    2. **tldextract**, when installed. Broad PSL coverage for the long tail the
       curated table does not enumerate.
    3. **Last-two-labels heuristic.** Final fallback.

    The curated table is checked FIRST on purpose. It previously ran second,
    which meant an *optional* dependency could silently override a deliberate
    decision: with tldextract installed (and its private-domain section off by
    default), `victim.duckdns.org` parsed as `duckdns.org`, while the same
    input on a machine without tldextract parsed as `victim.duckdns.org`.

    Feature extraction that changes with the installed package set is a
    correctness bug even when every value looks plausible: a model trained on
    one machine and served on another would silently disagree, with no error
    raised anywhere.
    """
    labels = hostname.split(".")
    if len(labels) < 2:
        return "", hostname, ""

    curated = _match_curated_suffix(labels)
    if curated is not None:
        return curated

    if _TLD_EXTRACTOR is not None:
        ext = _TLD_EXTRACTOR(hostname)
        if ext.domain and ext.suffix:
            registered = f"{ext.domain}.{ext.suffix}"
            return ext.subdomain, registered, ext.suffix

    suffix = labels[-1]
    registered = ".".join(labels[-2:])
    subdomain = ".".join(labels[:-2])
    return subdomain, registered, suffix


def _is_ip_literal(host: str) -> bool:
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        pass
    # Decimal / octal / hex encoded IPv4 obfuscation, e.g. http://2130706433/
    if host.isdigit():
        try:
            ipaddress.ip_address(int(host))
            return True
        except (ValueError, OverflowError):
            return False
    if re.fullmatch(r"0x[0-9a-fA-F]+", host):
        return True
    return False


def parse_url(url: str) -> ParsedURL:
    """Parse a URL into the normalized form used by every feature extractor."""
    raw = url.strip()
    with_scheme = ensure_scheme(raw)
    parts = urlsplit(with_scheme)

    hostname = (parts.hostname or "").lower().rstrip(".")
    port = None
    try:
        port = parts.port
    except ValueError:
        # Malformed port such as "http://a.com:99999/" — keep the URL usable
        # and let the "malformed" signal surface via other features.
        m = _PORT_RE.search(parts.netloc)
        if m:
            port = None

    is_ip = _is_ip_literal(hostname)
    if is_ip:
        subdomain, registered, suffix = "", "", ""
    else:
        subdomain, registered, suffix = _split_suffix(hostname)

    domain_label = registered.split(".")[0] if registered else ""

    return ParsedURL(
        raw=raw,
        scheme=parts.scheme.lower(),
        hostname=hostname,
        port=port,
        path=parts.path or "",
        query=parts.query or "",
        fragment=parts.fragment or "",
        subdomain=subdomain,
        registered_domain=registered,
        domain_label=domain_label,
        suffix=suffix,
        is_ip_host=is_ip,
    )


def decode_layers(text: str, max_depth: int = 3) -> tuple[str, int]:
    """Repeatedly percent-decode ``text``.

    Returns the fully decoded string and the number of decoding rounds that
    actually changed it. Depth > 1 means nested encoding, which is a strong
    obfuscation signal (``%2542%25 -> %42 -> B``).
    """
    current = text
    depth = 0
    for _ in range(max_depth):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
        depth += 1
    return current, depth
