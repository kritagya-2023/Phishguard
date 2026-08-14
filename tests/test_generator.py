"""
Regression tests for the synthetic generator's label correctness.

Context
-------
The generator contained a label-generation bug that inverted the strongest
signal in the model. Two phishing branches could emit the brand UNMODIFIED and
label it phishing:

  * homoglyph — substituted each character with p=0.35, so with probability
    0.65^k it changed nothing (18% for "google", 42% for "sbi");
  * typosquat — chose an operation then silently skipped it when its guard
    failed ("drop" on a short brand, "swap" at the last index).

Meanwhile no benign URL was ever a real brand, so `brand_exact_match=1` was
271:3 phishing. The model learned "real brand => phishing" and scored
google.com at 0.95.

These tests pin both halves of the fix: attacks always mutate, and every
attacked brand has genuine benign representation.
"""

from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from make_synthetic import (  # noqa: E402
    BRANDS,
    HOMOGLYPH_SUBS,
    _force_mutation,
    _force_typo,
    generate,
    make_benign_brand,
    make_phishing,
)

from phishguard.features import extract_features  # noqa: E402
from phishguard.urlutils import parse_url  # noqa: E402


class TestMutationHelpers(unittest.TestCase):
    def test_homoglyph_always_changes_the_brand(self):
        """REGRESSION: 0.65^k of the time the old code changed nothing."""
        rng = random.Random(0)
        for brand in sorted(BRANDS):
            if not any(c in HOMOGLYPH_SUBS for c in brand):
                continue
            for _ in range(200):
                mutated = _force_mutation(rng, brand)
                self.assertNotEqual(mutated, brand,
                                    f"{brand} emitted unmodified")

    def test_typo_always_changes_the_brand(self):
        """REGRESSION: 'drop' on short brands / 'swap' at the last index
        silently no-opped and emitted the brand unchanged."""
        rng = random.Random(1)
        for brand in sorted(BRANDS):
            for _ in range(200):
                mutated = _force_typo(rng, brand)
                self.assertNotEqual(mutated, brand,
                                    f"{brand} emitted unmodified")

    def test_short_brands_are_handled(self):
        """`sbi` is 3 chars — the length guards that caused the bug."""
        rng = random.Random(2)
        for _ in range(300):
            self.assertNotEqual(_force_typo(rng, "sbi"), "sbi")

    def test_helpers_are_deterministic_under_a_seed(self):
        a = [_force_typo(random.Random(9), b) for b in sorted(BRANDS)]
        b = [_force_typo(random.Random(9), b) for b in sorted(BRANDS)]
        self.assertEqual(a, b)


class TestPhishingNeverEmitsALegitimateBrand(unittest.TestCase):
    def test_generated_phishing_is_never_an_exact_brand_apex(self):
        """The core invariant: no phishing row may BE a real brand domain.

        Subdomain and compound styles legitimately contain a brand token, but
        their registered domain belongs to the attacker, so brand_exact_match
        must be 0 for every phishing URL.
        """
        rng = random.Random(3)
        offenders = []
        for _ in range(6000):
            url = make_phishing(rng, hard=rng.random() < 0.2)
            if extract_features(url)["brand_exact_match"] == 1:
                offenders.append(url)
        self.assertEqual(offenders, [], f"{len(offenders)} leaks e.g. {offenders[:3]}")

    def test_phishing_domain_label_is_never_a_bare_brand(self):
        rng = random.Random(4)
        for _ in range(4000):
            label = parse_url(make_phishing(rng)).domain_label
            self.assertNotIn(label, set(BRANDS))


class TestBenignBrandRepresentation(unittest.TestCase):
    def test_every_attacked_brand_has_benign_representation(self):
        """Each brand the phishing generator uses must also appear legitimately.

        Otherwise `brand_exact_match=1` correlates perfectly with phishing and
        brand-awareness becomes brand-phobia.
        """
        rows = generate(20000, seed=7)
        benign_labels = {
            parse_url(r["url"]).domain_label
            for r in rows if r["label"] == 0
        }
        missing = sorted(set(BRANDS) - benign_labels)
        self.assertEqual(missing, [], f"no benign example for: {missing}")

    def test_exact_brand_rows_are_predominantly_benign(self):
        rows = generate(20000, seed=7)
        benign = phishing = 0
        for r in rows:
            if extract_features(r["url"])["brand_exact_match"] == 1:
                if r["label"] == 0:
                    benign += 1
                else:
                    phishing += 1
        self.assertGreater(benign, 0)
        # Before the fix this ratio was 3:271 the other way.
        self.assertGreater(benign, phishing * 5,
                           f"benign={benign} phishing={phishing}")

    def test_residual_exact_brand_phishing_is_only_label_noise(self):
        """Any remaining exact-brand phishing row must come from the
        deliberate noise injection, never from the generator itself."""
        rows = generate(20000, seed=7)
        for r in rows:
            if r["label"] == 1 and extract_features(r["url"])["brand_exact_match"] == 1:
                self.assertIn("noisy", r["source"], f"non-noise leak: {r['url']}")

    def test_anchors_are_exempt_from_label_noise(self):
        """Noise models feed errors, but must not be able to erase the class
        coverage the anchors exist to guarantee."""
        rows = generate(20000, seed=7)
        anchors = [r for r in rows if r["source"] == "synthetic_benign_brand_anchor"]
        self.assertEqual(len(anchors), len(set(BRANDS)))
        self.assertTrue(all(r["label"] == 0 for r in anchors))

    def test_benign_brand_urls_are_not_structurally_separable(self):
        """Benign brand rows must not be uniformly short and clean.

        Making them so would swap one artificial shortcut (brand => phishing)
        for another (short => benign brand).
        """
        rng = random.Random(5)
        lengths = [len(make_benign_brand(rng, rng.choice(sorted(BRANDS)),
                                         hard=rng.random() < 0.3))
                   for _ in range(500)]
        self.assertGreater(max(lengths) - min(lengths), 40,
                           "benign brand URLs are too uniform")


class TestCorpusInvariants(unittest.TestCase):
    def test_generation_is_reproducible(self):
        self.assertEqual(generate(2000, seed=11), generate(2000, seed=11))

    def test_seeds_produce_different_corpora(self):
        self.assertNotEqual(generate(2000, seed=11), generate(2000, seed=12))

    def test_row_count_and_schema(self):
        rows = generate(5000, seed=7)
        self.assertEqual(len(rows), 5000)
        for r in rows[:50]:
            self.assertEqual(set(r), {"url", "label", "source", "first_seen"})
            self.assertIn(r["label"], (0, 1))

    def test_both_classes_are_present_in_reasonable_proportion(self):
        rows = generate(5000, seed=7)
        phish = sum(r["label"] for r in rows)
        self.assertGreater(phish, 1000)
        self.assertLess(phish, 4000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
