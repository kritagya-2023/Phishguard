"""
Test suite for the lexical feature extractor.

Runs under pytest OR standalone (``python tests/test_features.py``).

The tests are grouped by what they protect against:
  * TestParsing        - URL parsing edge cases that silently corrupt features
  * TestPrimitives     - the math helpers
  * TestAttackSignals  - each attack class produces the signal it should
  * TestBenignSafety   - ordinary URLs do NOT light up (false-positive guard)
  * TestRobustness     - no crashes on hostile/malformed input
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishguard.features import (  # noqa: E402
    damerau_levenshtein,
    extract_features,
    fold_homoglyphs,
    max_consonant_run,
    punycode_decode,
    shannon_entropy,
)
from phishguard import urlutils  # noqa: E402
from phishguard.urlutils import ensure_scheme, decode_layers, parse_url  # noqa: E402


class TestParsing(unittest.TestCase):
    def test_scheme_is_added_when_missing(self):
        # Without this, urlsplit dumps the host into `path` and every
        # host-based feature silently becomes zero.
        self.assertEqual(parse_url("example.com/a").hostname, "example.com")
        self.assertEqual(ensure_scheme("example.com"), "http://example.com")
        self.assertEqual(ensure_scheme("https://a.com"), "https://a.com")

    def test_multipart_suffix_split(self):
        p = parse_url("https://shop.example.co.uk/cart")
        self.assertEqual(p.registered_domain, "example.co.uk")
        self.assertEqual(p.subdomain, "shop")
        self.assertEqual(p.domain_label, "example")

    def test_simple_suffix_split(self):
        p = parse_url("https://a.b.example.com/x")
        self.assertEqual(p.registered_domain, "example.com")
        self.assertEqual(p.subdomain, "a.b")

    def test_abused_hosting_suffix_is_a_public_suffix(self):
        """`victim.duckdns.org` must register as `victim.duckdns.org`.

        DuckDNS hands out free subdomains to anyone, so `duckdns.org` is a
        public suffix and the ownership boundary is one label below it. If this
        resolves to `duckdns.org` instead:

          * every phishing site on the service shares one identity with the
            legitimate provider, and WHOIS returns DuckDNS's own (old, clean)
            registration date -- killing the newly-registered-domain signal;
          * `group_split` collapses thousands of unrelated campaigns into a
            single group, reintroducing the leakage Phase 2 prevents;
          * `domain_label` becomes `duckdns`, so `paypal-verify.duckdns.org`
            is never checked against the brand list.
        """
        for host, expected_registered, expected_label in (
            ("victim.duckdns.org", "victim.duckdns.org", "victim"),
            ("paypal-verify.duckdns.org", "paypal-verify.duckdns.org",
             "paypal-verify"),
            ("attacker.github.io", "attacker.github.io", "attacker"),
            ("fake-login.netlify.app", "fake-login.netlify.app", "fake-login"),
        ):
            p = parse_url(f"http://{host}/login")
            self.assertEqual(p.registered_domain, expected_registered, host)
            self.assertEqual(p.domain_label, expected_label, host)

    def test_curated_suffixes_win_over_the_tldextract_backend(self):
        """REGRESSION: parsing must not depend on the installed package set.

        This reproduces the exact production failure. `tldextract` defaults to
        ``include_psl_private_domains=False``, which discards the PSL PRIVATE
        section where duckdns.org / github.io / herokuapp.com live. Installing
        tldextract therefore USED TO CHANGE the parse result: machines without
        it returned `victim.duckdns.org`, machines with it returned
        `duckdns.org`, and no error was raised on either.

        The stub below mimics that misconfigured backend. The curated table is
        consulted first, so the result must be identical either way.
        """
        class _IcannOnlyStub:
            """Mimics tldextract with the private PSL section disabled."""

            class _Ext:
                def __init__(self, sub, dom, suf):
                    self.subdomain, self.domain, self.suffix = sub, dom, suf

            def __call__(self, hostname):
                labels = hostname.split(".")
                return self._Ext(".".join(labels[:-2]), labels[-2], labels[-1])

        cases = ["victim.duckdns.org", "attacker.github.io",
                 "shop.example.co.uk", "a.b.example.com"]

        original = urlutils._TLD_EXTRACTOR
        try:
            urlutils._TLD_EXTRACTOR = None
            without = {h: parse_url(f"http://{h}/").registered_domain
                       for h in cases}
            urlutils._TLD_EXTRACTOR = _IcannOnlyStub()
            with_stub = {h: parse_url(f"http://{h}/").registered_domain
                         for h in cases}
        finally:
            urlutils._TLD_EXTRACTOR = original

        self.assertEqual(without, with_stub)
        self.assertEqual(without["victim.duckdns.org"], "victim.duckdns.org")
        self.assertEqual(without["shop.example.co.uk"], "example.co.uk")

    def test_tldextract_is_configured_with_private_domains(self):
        """If tldextract IS installed, it must load the PSL private section.

        Skipped when the package is absent, so the suite stays green in a
        minimal environment while still catching the misconfiguration in one
        that has it. Guards the fallback path in _split_suffix, which the
        curated table does not cover.
        """
        if urlutils._TLD_EXTRACTOR is None:
            self.skipTest("tldextract not installed")
        # herokuapp.com is in the PSL private section and deliberately NOT in
        # the curated table, so this exercises the tldextract path only.
        p = parse_url("http://evil-login.herokuapp.com/verify")
        self.assertEqual(p.registered_domain, "evil-login.herokuapp.com")
        self.assertEqual(p.domain_label, "evil-login")

    def test_ip_host_detection(self):
        self.assertTrue(parse_url("http://192.168.1.1/x").is_ip_host)
        self.assertTrue(parse_url("http://2130706433/x").is_ip_host)  # decimal
        self.assertTrue(parse_url("http://[::1]/x").is_ip_host)
        self.assertFalse(parse_url("http://192.168.1.1.evil.com/x").is_ip_host)

    def test_port_and_userinfo(self):
        p = parse_url("http://user:pw@evil.com:8080/path")
        self.assertEqual(p.hostname, "evil.com")
        self.assertEqual(p.port, 8080)

    def test_nested_percent_decoding(self):
        decoded, depth = decode_layers("%2541")
        self.assertEqual(decoded, "A")
        self.assertEqual(depth, 2)


class TestPrimitives(unittest.TestCase):
    def test_entropy_ordering(self):
        self.assertLess(shannon_entropy("aaaaaaaa"), shannon_entropy("google"))
        self.assertLess(shannon_entropy("google"), shannon_entropy("x7fq2mzk"))
        self.assertEqual(shannon_entropy(""), 0.0)

    def test_consonant_run(self):
        self.assertEqual(max_consonant_run("google"), 2)  # "gl" in goo-gl-e
        self.assertEqual(max_consonant_run("xkcdfgh"), 7)

    def test_edit_distance(self):
        self.assertEqual(damerau_levenshtein("paypal", "paypal"), 0)
        self.assertEqual(damerau_levenshtein("paypa", "paypal"), 1)
        self.assertEqual(damerau_levenshtein("payapl", "paypal"), 1)  # transposition
        # bounded: anything far away returns max+1 rather than the true value
        self.assertEqual(damerau_levenshtein("zzzzzzzzzz", "paypal", 3), 4)

    def test_homoglyph_folding(self):
        self.assertEqual(fold_homoglyphs("paypa1"), "paypal")
        self.assertEqual(fold_homoglyphs("arnazon"), "amazon")
        self.assertEqual(fold_homoglyphs("g00gle"), "google")

    def test_punycode_decode(self):
        self.assertIn("xn--", "xn--pypal-4ve")
        self.assertNotEqual(punycode_decode("xn--pypal-4ve"), "xn--pypal-4ve")
        self.assertEqual(punycode_decode("google"), "google")


class TestAttackSignals(unittest.TestCase):
    """Each attack class must produce its characteristic signal."""

    def test_brand_in_subdomain(self):
        f = extract_features("http://paypal.com.secure-login.verify.tk/webscr")
        self.assertEqual(f["brand_in_subdomain"], 1)
        self.assertEqual(f["brand_exact_match"], 0)
        self.assertGreaterEqual(f["subdomain_count"], 2)
        self.assertGreater(f["kw_total_count"], 1)

    def test_homoglyph_squat_is_not_mistaken_for_the_real_brand(self):
        # Regression guard: folding used to set brand_exact_match=1 here,
        # which inverted the single strongest signal in the model.
        for url in ("http://paypa1.com/", "http://arnazon.com/",
                    "https://xn--pypal-4ve.com/"):
            f = extract_features(url)
            self.assertEqual(f["brand_exact_match"], 0, url)
            self.assertEqual(f["brand_homoglyph_match"], 1, url)

    def test_typosquat_distance(self):
        f = extract_features("http://gooogle.com/")
        self.assertEqual(f["brand_is_typosquat"], 1)
        self.assertEqual(f["brand_min_edit_distance"], 1)

    def test_ip_literal_host(self):
        f = extract_features("http://192.168.0.5:8080/secure/login.php")
        self.assertEqual(f["is_ip_host"], 1)
        self.assertEqual(f["is_nonstandard_port"], 1)
        self.assertEqual(f["has_file_extension"], 1)

    def test_at_sign_redirect(self):
        f = extract_features("http://google.com@evil.ru/login")
        self.assertEqual(f["has_at_before_host"], 1)
        self.assertEqual(f["num_at"], 1)

    def test_open_redirect_params(self):
        f = extract_features("https://site.com/go?next=http%3A%2F%2Fevil.tk")
        self.assertGreaterEqual(f["num_redirect_params"], 1)
        self.assertGreaterEqual(f["num_embedded_urls"], 1)

    def test_shortener(self):
        self.assertEqual(extract_features("https://bit.ly/3xYz")["is_shortener"], 1)

    def test_high_entropy_dga_host(self):
        f = extract_features("http://x7kfq2mzpwlrvb.top/")
        self.assertGreater(f["host_entropy"], 3.0)
        self.assertGreater(f["host_max_consonant_run"], 3)


class TestBrandRelationship(unittest.TestCase):
    """The four mutually exclusive relationships a domain can have to a brand.

    REGRESSION: `brand_min_edit_distance` used to be computed on the FOLDED
    label, so a legitimate brand (`google.com`) and a homoglyph spoof
    (`paypa1.com`) both scored 0 and were indistinguishable on the single
    strongest brand feature. Combined with a training corpus where real brands
    appeared almost exclusively as phishing, this drove google.com to a 0.95
    score in production.

    Two distances are now emitted: raw (0 only for a genuine brand) and folded
    (0 for genuine OR lookalike). Their gap is the impersonation signal.
    """

    def rel(self, url):
        f = extract_features(url)
        return (f["brand_exact_match"], f["brand_homoglyph_match"],
                f["brand_is_typosquat"], f["brand_min_edit_distance"],
                f["brand_folded_edit_distance"], f["brand_impersonation_gap"])

    def test_legitimate_brand_apex(self):
        for url in ("https://google.com/", "https://www.paypal.com/us/home",
                    "https://amazon.com/dp/B08", "https://microsoft.com/"):
            exact, homo, typo, raw, folded, gap = self.rel(url)
            self.assertEqual(exact, 1, url)
            self.assertEqual(homo, 0, url)
            self.assertEqual(typo, 0, url)
            self.assertEqual(raw, 0, url)      # genuinely IS the brand
            self.assertEqual(gap, 0, url)      # no impersonation gap

    def test_homoglyph_spoof(self):
        for url in ("http://paypa1.com/", "http://arnazon.com/",
                    "http://g00gle.com/"):
            exact, homo, typo, raw, folded, gap = self.rel(url)
            self.assertEqual(exact, 0, url)
            self.assertEqual(homo, 1, url)
            self.assertGreaterEqual(raw, 1, url)   # NOT zero — the fix
            self.assertEqual(folded, 0, url)       # matches once folded
            self.assertGreater(gap, 0, url)        # impersonation signal

    def test_punycode_idn_spoof(self):
        url = "https://xn--pypal-4ve.com/signin"
        exact, homo, typo, raw, folded, gap = self.rel(url)
        self.assertEqual(exact, 0)
        self.assertEqual(homo, 1)
        self.assertGreater(gap, 0)
        self.assertEqual(extract_features(url)["brand_is_punycode_idn"], 1)

    def test_close_typosquat(self):
        for url in ("http://gooogle.com/", "http://payppal.com/"):
            exact, homo, typo, raw, folded, gap = self.rel(url)
            self.assertEqual(exact, 0, url)
            self.assertEqual(homo, 0, url)
            self.assertEqual(typo, 1, url)
            self.assertIn(raw, (1, 2), url)

    def test_no_brand_relation(self):
        for url in ("https://brightlabs.io/", "https://stackoverflow.com/",
                    "https://en.wikipedia.org/wiki/Phishing"):
            exact, homo, typo, raw, folded, gap = self.rel(url)
            self.assertEqual((exact, homo, typo), (0, 0, 0), url)
            self.assertGreaterEqual(raw, 3, url)

    def test_subdomain_impersonation_is_not_an_exact_match(self):
        """The registered domain belongs to the attacker, so exact must be 0
        even though a brand token is present."""
        url = "http://paypal.com.secure-login.verify.tk/webscr"
        exact, homo, typo, raw, folded, gap = self.rel(url)
        self.assertEqual(exact, 0)
        self.assertEqual(extract_features(url)["brand_in_subdomain"], 1)
        self.assertGreaterEqual(raw, 3)

    def test_relationship_flags_are_mutually_exclusive(self):
        """At most one of exact/homoglyph/typosquat may fire."""
        urls = [
            "https://google.com/", "http://paypa1.com/", "http://gooogle.com/",
            "https://brightlabs.io/", "https://xn--pypal-4ve.com/",
            "http://paypal.com.verify.tk/", "http://arnazon.com/",
            "http://paypal-secure-login.tk/", "https://github.com/",
        ]
        for url in urls:
            exact, homo, typo, *_ = self.rel(url)
            self.assertLessEqual(exact + homo + typo, 1, url)

    def test_legitimate_and_spoof_are_now_separable(self):
        """The exact failure that caused the production false positive.

        Before the fix these two produced identical values on every distance
        feature, leaving the model no way to tell them apart.
        """
        legit = self.rel("https://google.com/")
        spoof = self.rel("http://g00gle.com/")
        self.assertNotEqual(legit, spoof)
        self.assertNotEqual(legit[3], spoof[3])   # raw distance differs


class TestBenignSafety(unittest.TestCase):
    """False positives are the expensive error. These must stay quiet."""

    BENIGN = [
        "https://www.google.com/search?q=python+tutorial",
        "https://github.com/psf/requests/blob/main/README.md",
        "https://en.wikipedia.org/wiki/Phishing",
        "https://mail.google.com/mail/u/0/#inbox",
        "https://www.amazon.in/dp/B08N5WRWNW?ref=sr_1_3",
        "https://docs.python.org/3/library/urllib.parse.html",
        "https://stackoverflow.com/questions/1234567/how-to-parse-a-url",
    ]

    def test_benign_urls_do_not_trigger_brand_spoof_signals(self):
        for url in self.BENIGN:
            f = extract_features(url)
            self.assertEqual(f["brand_in_subdomain"], 0, url)
            self.assertEqual(f["brand_homoglyph_match"], 0, url)
            self.assertEqual(f["is_ip_host"], 0, url)
            self.assertEqual(f["has_at_before_host"], 0, url)

    def test_legitimate_brand_is_recognised(self):
        for url in ("https://www.paypal.com/us/home",
                    "https://accounts.google.com/signin"):
            self.assertEqual(extract_features(url)["brand_exact_match"], 1, url)

    def test_cdn_infra_is_flagged_as_benign_infra(self):
        f = extract_features("https://lh3.googleusercontent.com/abc123")
        self.assertEqual(f["on_benign_infra"], 1)


class TestRobustness(unittest.TestCase):
    """Hostile input must degrade gracefully, never raise."""

    NASTY = [
        "", "   ", "http://", "https://.", "://///", "http://:80",
        "not a url at all", "javascript:alert(1)", "data:text/html;base64,PHNj",
        "http://a" * 500, "http://" + "x" * 300 + ".com",
        "http://exam ple.com/a b c", "http://user@@@host.com",
        "http://a.com:99999/", "//protocol-relative.com/x",
        "http://\u0430pple.com/",  # raw Cyrillic
        "ftp://files.example.com/pub",
    ]

    def test_no_crashes_and_stable_schema(self):
        reference = set(extract_features("https://example.com/").keys())
        for url in self.NASTY:
            with self.subTest(url=url[:40]):
                f = extract_features(url)
                self.assertEqual(set(f.keys()), reference)
                for k, v in f.items():
                    if k != "tld":
                        self.assertIsInstance(v, (int, float), k)

    def test_feature_values_are_finite(self):
        import math
        for url in self.NASTY:
            for k, v in extract_features(url).items():
                if isinstance(v, float):
                    self.assertTrue(math.isfinite(v), f"{k} on {url[:30]}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
