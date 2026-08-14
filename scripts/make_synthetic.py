"""
Synthetic corpus generator — DEVELOPMENT SCAFFOLD ONLY.

READ THIS BEFORE QUOTING ANY NUMBER PRODUCED FROM THIS DATA
-----------------------------------------------------------
This generator writes URLs according to rules I chose. A model trained on it
learns those rules and nothing else. Accuracy measured here is a measure of my
generator, not of phishing detection. **Never put a number derived from this
file in your report.**

What it IS for: exercising the full pipeline end to end — loaders, audit,
splitting, encoding, training, evaluation, serialization — so that when you
drop in real PhishTank / URLhaus / Tranco files, everything already works and
the only new variable is the data.

To keep the task non-trivial it deliberately includes:
  * hard negatives  - benign URLs that are long, deep, query-heavy, many
                      subdomains, hyphenated (the stuff naive models flag)
  * hard positives  - phishing on short, clean, plausible domains
  * campaigns       - many phishing URLs sharing one domain, so group_split
                      actually has something to do
  * label noise     - ~2% flipped, so perfect separation is impossible and a
                      99.9% score is immediately recognisable as a bug

Usage:  python scripts/make_synthetic.py --out data/synthetic.csv -n 20000
"""

from __future__ import annotations

import argparse
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

BENIGN_WORDS = [
    "cloud", "data", "north", "bright", "vertex", "orbit", "harbor", "summit",
    "quill", "meridian", "atlas", "lumen", "forge", "kite", "maple", "granite",
    "delta", "prism", "cobalt", "willow", "beacon", "anchor", "ember", "fjord",
    "juniper", "onyx", "quartz", "saffron", "tundra", "zenith", "arbor", "cove",
]
BENIGN_SUFFIX = ["labs", "works", "group", "tech", "systems", "digital", "io",
                 "hq", "app", "studio", "co", "media", "solutions"]
BENIGN_TLDS = ["com"] * 12 + ["org"] * 4 + ["net"] * 3 + ["io", "co", "dev",
               "in", "co.uk", "com.au", "de", "fr", "edu", "gov"]
BENIGN_PATHS = [
    "", "/", "/about", "/pricing", "/blog/2026/03/scaling-postgres",
    "/docs/getting-started", "/products/widget-pro", "/careers/engineering",
    "/support/faq", "/api/v2/reference", "/legal/privacy-policy",
    "/search?q=deployment+guide&page=2", "/u/profile/settings",
    "/articles/how-to-configure-your-account-security-settings",
    "/shop/category/electronics/laptops?sort=price&order=asc&page=3",
]
BENIGN_SUBS = [""] * 6 + ["www", "app", "api", "docs", "blog", "shop",
                          "cdn", "static", "mail", "support", "eu-west-1.api"]

BRANDS = ["paypal", "apple", "microsoft", "google", "amazon", "netflix",
          "chase", "hdfc", "sbi", "dhl", "coinbase", "instagram", "facebook",
          "icloud", "outlook", "fedex", "irctc", "paytm", "binance", "steam"]
PHISH_TLDS = ["tk", "ml", "ga", "cf", "gq", "top", "xyz", "buzz", "click",
              "link", "online", "site", "info", "icu", "rest", "com", "net"]
PHISH_WORDS = ["secure", "verify", "account", "login", "signin", "update",
               "confirm", "billing", "support", "service", "recovery",
               "unlock", "alert", "notice", "portal", "auth"]
PHISH_PATHS = [
    "/login.php", "/signin/verify", "/account/update.html",
    "/webscr?cmd=_login-run&dispatch=5885d", "/secure/confirm-identity",
    "/wp-content/themes/x/inc/log.php", "/auth/session/validate?id=8f2a",
    "/verify?next=http%3A%2F%2Fredirect.tk%2Fdone", "/update/billing/index.htm",
]
FREE_HOSTS = ["duckdns.org", "000webhostapp.com", "weebly.com", "glitch.me",
              "repl.co", "netlify.app", "pages.dev", "firebaseapp.com"]
HOMOGLYPH_SUBS = {"a": "4", "e": "3", "o": "0", "i": "1", "l": "1", "s": "5"}


def _force_mutation(rng: random.Random, brand: str) -> str:
    """Apply a homoglyph substitution that is GUARANTEED to change the brand.

    The previous implementation substituted each character independently with
    probability 0.35, so with probability 0.65^k (k = substitutable characters)
    it emitted the brand UNCHANGED and labelled it phishing. For ``google``
    that is 0.65^4 = 18% of the time; for ``sbi``, 42%.

    The corpus therefore contained ``paypal.com`` and ``outlook.com`` labelled
    as attacks, and — since no benign URL was ever a real brand — taught the
    model that being a genuine brand means phishing. This is the label-
    generation bug that produced a 0.95 score on google.com.

    Fix: substitute probabilistically as before, then if nothing changed, force
    one substitution at a randomly chosen substitutable position.
    """
    substitutable = [i for i, c in enumerate(brand) if c in HOMOGLYPH_SUBS]
    if not substitutable:
        # No confusable characters at all — this brand cannot be homoglyphed.
        return ""

    chars = [
        HOMOGLYPH_SUBS.get(c, c) if (i in substitutable and rng.random() < 0.35) else c
        for i, c in enumerate(brand)
    ]
    if "".join(chars) == brand:
        i = rng.choice(substitutable)
        chars[i] = HOMOGLYPH_SUBS[brand[i]]
    result = "".join(chars)
    return result if result != brand else ""


def _force_typo(rng: random.Random, brand: str) -> str:
    """Apply a typo that is GUARANTEED to change the brand.

    Same bug class as ``_force_mutation``: the old code chose an operation and
    then silently skipped it when its guard failed — ``drop`` on a brand of
    four characters or fewer, ``swap`` at the final index — emitting the
    unmodified brand as a phishing example.

    Duplication is used as the fallback because it always changes the string
    and needs no length guard.
    """
    if len(brand) < 3:
        return ""
    for _ in range(8):
        b = list(brand)
        i = rng.randrange(len(b))
        op = rng.choice(["dup", "drop", "swap"])
        if op == "dup":
            b.insert(i, b[i])
        elif op == "drop" and len(b) > 4:
            b.pop(i)
        elif op == "swap" and i < len(b) - 1:
            b[i], b[i + 1] = b[i + 1], b[i]
        candidate = "".join(b)
        if candidate != brand:
            return candidate
    # Deterministic fallback: duplicating any character always differs.
    return brand[0] + brand


def make_benign_brand(rng: random.Random, brand: str, hard: bool = False) -> str:
    """A LEGITIMATE apex domain for a brand the phishing generator attacks.

    Without these, ``brand_exact_match=1`` appears only in phishing rows and
    the model learns the inverted rule "real brand => phishing".

    Structure is drawn from the SAME pools as ordinary benign URLs — same
    subdomains, same paths, same scheme distribution — so these rows are not
    separable from other benign traffic by shape. Making them uniformly short
    and clean would simply trade one artificial shortcut for another.
    """
    sub = rng.choice(BENIGN_SUBS)
    tld = rng.choice(["com"] * 8 + ["net", "org", "co", "in"])
    host = f"{sub + '.' if sub else ''}{brand}.{tld}"
    scheme = "https" if rng.random() < 0.9 else "http"
    if hard:
        path = rng.choice([
            "/account/security/update-password?token=" + _dga(rng, 24),
            "/signin?redirect_uri=%2Fdashboard&state=x9f",
            "/en-us/support/verify-your-account-ownership-for-secure-access",
        ])
    else:
        path = rng.choice(BENIGN_PATHS)
    return f"{scheme}://{host}{path}"


def _rand_ip(rng: random.Random) -> str:
    return ".".join(str(rng.randint(1, 254)) for _ in range(4))


def _dga(rng: random.Random, n: int = 12) -> str:
    return "".join(rng.choice("bcdfghjklmnpqrstvwxyz0123456789") for _ in range(n))


def make_benign(rng: random.Random, hard: bool = False) -> str:
    label = f"{rng.choice(BENIGN_WORDS)}{rng.choice(['', '-', ''])}{rng.choice(BENIGN_SUFFIX)}"
    tld = rng.choice(BENIGN_TLDS)
    sub = rng.choice(BENIGN_SUBS)
    host = f"{sub + '.' if sub else ''}{label}.{tld}"
    scheme = "https" if rng.random() < 0.88 else "http"

    if hard:
        # Legitimate URLs that look alarming to a naive model.
        path = rng.choice([
            "/checkout/payment/confirm?session=a8f2c91b4e7d&step=3&locale=en-IN",
            "/account/security/update-password?token=" + _dga(rng, 24),
            "/en-us/support/verify-your-account-ownership-for-secure-access",
            "/api/v1/auth/login?redirect_uri=%2Fdashboard%2Foverview&state=x9f",
        ])
        if rng.random() < 0.4:
            host = f"{rng.choice(['secure', 'login', 'account', 'my'])}.{host}"
        return f"{scheme}://{host}{path}"

    return f"{scheme}://{host}{rng.choice(BENIGN_PATHS)}"


def make_phishing(rng: random.Random, hard: bool = False) -> str:
    brand = rng.choice(BRANDS)
    scheme = "http" if rng.random() < 0.6 else "https"

    if hard:
        # Short, clean, plausible — no obvious tell. These are the ones that
        # keep real-world recall honest.
        host = f"{brand}{rng.choice(['-', ''])}{rng.choice(['id', 'go', 'my', 'net'])}.com"
        return f"{scheme}://{host}/{rng.choice(['login', 'signin', 'auth'])}"

    style = rng.choices(
        ["subdomain", "typosquat", "compound", "dga", "ip", "freehost", "homoglyph"],
        weights=[26, 16, 22, 10, 8, 12, 6],
    )[0]
    path = rng.choice(PHISH_PATHS)

    if style == "subdomain":
        host = (f"{brand}.com.{rng.choice(PHISH_WORDS)}-"
                f"{rng.choice(PHISH_WORDS)}.{rng.choice(PHISH_TLDS)}")
    elif style == "typosquat":
        mutated = _force_typo(rng, brand)
        host = f"{mutated}.{rng.choice(['com', 'net', 'co'])}"
    elif style == "compound":
        host = (f"{brand}-{rng.choice(PHISH_WORDS)}-"
                f"{rng.choice(PHISH_WORDS)}.{rng.choice(PHISH_TLDS)}")
    elif style == "dga":
        host = f"{_dga(rng, rng.randint(10, 18))}.{rng.choice(PHISH_TLDS)}"
    elif style == "ip":
        port = rng.choice(["", "", ":8080", ":8000", ":81"])
        return f"http://{_rand_ip(rng)}{port}{path}"
    elif style == "freehost":
        host = (f"{brand}-{rng.choice(PHISH_WORDS)}-{rng.randint(100, 9999)}"
                f".{rng.choice(FREE_HOSTS)}")
    else:  # homoglyph
        mutated = _force_mutation(rng, brand)
        if not mutated:
            # Brand has no confusable characters; fall back to a typo rather
            # than emitting the unmodified brand as an attack.
            mutated = _force_typo(rng, brand)
        host = f"{mutated}.{rng.choice(['com', 'net', 'top'])}"

    return f"{scheme}://{host}{path}"


def generate(n: int, seed: int = 7, phish_frac: float = 0.42,
             hard_frac: float = 0.18, noise: float = 0.02,
             brand_benign_frac: float = 0.12) -> list[dict]:
    rng = random.Random(seed)
    base = datetime(2026, 1, 1)
    rows: list[dict] = []

    n_phish = int(n * phish_frac)
    n_benign = n - n_phish

    # ---- benign ----------------------------------------------------------
    # ANCHORS: one guaranteed legitimate URL per brand that the phishing
    # generator attacks. Without these, `brand_exact_match=1` occurs only in
    # phishing rows and the model learns "real brand => phishing" — the bug
    # that scored google.com at 0.95.
    #
    # Anchors are exempt from label noise. Noise models real feed errors, but
    # it must not be capable of erasing the class coverage these rows exist to
    # guarantee. Everything else, including the extra brand URLs below, remains
    # subject to noise.
    brands_sorted = sorted(BRANDS)
    for brand in brands_sorted:
        rows.append({"url": make_benign_brand(rng, brand), "label": 0,
                     "source": "synthetic_benign_brand_anchor", "first_seen": "",
                     "_anchor": True})

    n_brand_extra = max(0, int(n_benign * brand_benign_frac) - len(brands_sorted))
    for _ in range(n_brand_extra):
        brand = rng.choice(brands_sorted)
        rows.append({
            "url": make_benign_brand(rng, brand, hard=rng.random() < hard_frac),
            "label": 0, "source": "synthetic_benign_brand", "first_seen": "",
            "_anchor": False,
        })

    for _ in range(max(0, n_benign - len(rows))):
        rows.append({"url": make_benign(rng, hard=rng.random() < hard_frac),
                     "label": 0, "source": "synthetic_benign", "first_seen": "",
                     "_anchor": False})

    # ---- phishing --------------------------------------------------------
    # Phishing arrives in campaigns: one domain, many paths. This is what makes
    # random splitting dishonest and group splitting necessary.
    made = 0
    while made < n_phish:
        seed_url = make_phishing(rng, hard=rng.random() < hard_frac)
        campaign = rng.choices([1, 1, 1, 2, 3, 5, 9, 20], weights=[40, 20, 10, 10, 8, 6, 4, 2])[0]
        head = seed_url.split("/", 3)[:3]
        prefix = "/".join(head)
        day = base + timedelta(days=rng.randint(0, 150),
                               seconds=rng.randint(0, 86399))
        for _ in range(min(campaign, n_phish - made)):
            url = prefix + random.Random(rng.random()).choice(PHISH_PATHS)
            if campaign > 1:
                url += f"?id={rng.randrange(10**6):06d}"
            rows.append({
                "url": url, "label": 1, "source": "synthetic_phish",
                "first_seen": day.isoformat(timespec="seconds"),
                "_anchor": False,
            })
            made += 1

    # Label noise: real feeds contain mistakes, and a model that cannot be
    # wrong on training data is a model you cannot trust on test data.
    for row in rows:
        if row["_anchor"]:
            continue
        if rng.random() < noise:
            row["label"] = 1 - row["label"]
            row["source"] += "_noisy"

    for row in rows:
        del row["_anchor"]

    rng.shuffle(rows)
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="data/synthetic.csv")
    ap.add_argument("-n", "--count", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    rows = generate(args.count, seed=args.seed)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["url", "label", "source", "first_seen"])
        w.writeheader()
        w.writerows(rows)

    pos = sum(r["label"] for r in rows)
    print(f"wrote {len(rows):,} rows -> {out}")
    print(f"  phishing {pos:,} ({pos / len(rows):.1%})   benign {len(rows) - pos:,}")
    print("\n  SYNTHETIC DATA — metrics from this corpus are meaningless.")
    print("  Replace with PhishTank + URLhaus + Tranco before reporting.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
