"""
Lexicons used by the rule-flavoured features.

These are deliberately kept in one file and loadable from disk so they are
*configuration*, not magic constants buried in the extractor. In the report,
state clearly which signals are learned (the model) and which are curated
(these lists) — mentors ask.

Replace BRANDS at training time with the top-N registered domains from the
Tranco list; the built-in set is a bootstrap so the extractor works standalone.
"""

from __future__ import annotations

import json
from pathlib import Path

# --------------------------------------------------------------------------
# Words that disproportionately appear in credential-harvesting URLs.
# Grouped so you can ablate a group and report the delta in your evaluation.
# --------------------------------------------------------------------------
KEYWORDS_AUTH: frozenset[str] = frozenset(
    {"login", "signin", "logon", "session", "auth", "authenticate", "sso",
     "password", "passwd", "credential", "token", "oauth", "unlock"}
)

KEYWORDS_URGENCY: frozenset[str] = frozenset(
    {"verify", "verification", "confirm", "validate", "update", "suspended",
     "locked", "alert", "warning", "urgent", "expire", "expired", "restore",
     "recovery", "recover", "reactivate", "unusual", "limited"}
)

KEYWORDS_FINANCE: frozenset[str] = frozenset(
    {"bank", "banking", "billing", "invoice", "payment", "payout", "refund",
     "wallet", "transfer", "transaction", "account", "secure", "security",
     "customer", "support", "service", "webscr", "cmd"}
)

KEYWORDS_ALL: frozenset[str] = KEYWORDS_AUTH | KEYWORDS_URGENCY | KEYWORDS_FINANCE

# --------------------------------------------------------------------------
# Brands most frequently impersonated. Used for typosquat distance and for the
# brand-in-subdomain check. Stored as bare domain labels (no TLD).
# --------------------------------------------------------------------------
BRANDS: frozenset[str] = frozenset(
    {
        "paypal", "apple", "icloud", "microsoft", "office365", "outlook",
        "google", "gmail", "youtube", "facebook", "instagram", "whatsapp",
        "amazon", "netflix", "linkedin", "twitter", "dropbox", "adobe",
        "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "barclays",
        "santander", "americanexpress", "discover", "coinbase", "binance",
        "blockchain", "metamask", "steam", "roblox", "discord", "telegram",
        "dhl", "fedex", "ups", "usps", "royalmail", "irs", "hmrc",
        "sbi", "hdfc", "icici", "axisbank", "paytm", "phonepe", "npci",
        "flipkart", "myntra", "swiggy", "zomato", "irctc", "aadhaar", "uidai",
        "netbanking", "docusign", "wetransfer", "onedrive", "sharepoint",
    }
)

# Legitimate hosts that trip naive "many subdomains + brand token" rules.
# Whitelisting these prevents your FPR from being dominated by CDN noise.
BENIGN_INFRA_SUFFIXES: frozenset[str] = frozenset(
    {
        "googleusercontent.com", "gstatic.com", "googleapis.com",
        "cloudfront.net", "akamaized.net", "akamai.net", "fastly.net",
        "cdn.cloudflare.net", "cloudflare.com", "amazonaws.com",
        "windows.net", "office.com", "live.com", "msftconnecttest.com",
    }
)

# URL shorteners hide the destination from lexical analysis entirely; treat as
# "unknown, needs expansion" rather than "malicious".
SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
        "adf.ly", "bit.do", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly",
        "tiny.cc", "lnkd.in", "db.tt", "qr.ae", "v.gd", "trib.al", "s.id",
        "short.io", "clck.ru", "u.to", "shorte.st", "soo.gd", "linktr.ee",
    }
)

# Query parameters that carry a redirect target — abused for open redirects.
REDIRECT_PARAMS: frozenset[str] = frozenset(
    {"url", "redirect", "redirect_uri", "redirect_url", "next", "goto", "go",
     "target", "dest", "destination", "return", "returnurl", "return_to",
     "continue", "r", "u", "link", "out", "forward", "callback"}
)

# Visually confusable substitutions used in homoglyph attacks. Applied left to
# right to fold a domain into a canonical form before distance comparison.
HOMOGLYPHS: dict[str, str] = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "$": "s", "@": "a", "!": "i", "|": "l",
    "rn": "m", "vv": "w", "cl": "d", "nn": "m",
    # Cyrillic / Greek lookalikes commonly used in IDN homograph attacks
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u03bf": "o", "\u03b1": "a",
}


def load_brands(path: str | Path | None = None) -> frozenset[str]:
    """Load brand labels from a JSON file, falling back to the built-in set.

    Expected format: ``["paypal", "apple", ...]`` or ``{"brands": [...]}``.
    Generate a real one from Tranco with ``scripts/build_brand_list.py``.
    """
    if path is None:
        return BRANDS
    p = Path(path)
    if not p.exists():
        return BRANDS
    data = json.loads(p.read_text(encoding="utf-8"))
    items = data["brands"] if isinstance(data, dict) else data
    return frozenset(str(x).strip().lower() for x in items if str(x).strip())
