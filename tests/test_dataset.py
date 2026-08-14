"""
Tests for dataset assembly, splitting, and the leakage guarantees.

The headline test here is ``test_index_is_preserved_for_feature_join``. The bug
it guards against is the nastiest kind: splits that reset their index pair each
row's features with a different row's label. Training completes without error,
no exception is raised, and the model scores at chance. Nothing looks wrong
except the metric.
"""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishguard.dataset import (  # noqa: E402
    DatasetRecord,
    audit_distribution_gap,
    deduplicate,
    group_split,
    normalize_to_domain_only,
    temporal_split,
    to_frame,
)


def make_records(n: int = 400) -> list[DatasetRecord]:
    base = datetime(2026, 1, 1)
    recs = []
    for i in range(n):
        if i % 2:
            # phishing, in campaigns of 4 sharing one domain
            dom = f"evil{i // 4}.tk"
            recs.append(DatasetRecord(f"http://{dom}/login{i}.php", 1,
                                      "synth", base + timedelta(days=i % 90)))
        else:
            recs.append(DatasetRecord(f"https://site{i // 2}.com/about", 0,
                                      "synth", None))
    return recs


class TestFrameAndDedup(unittest.TestCase):
    def test_to_frame_columns(self):
        df = to_frame(make_records(20))
        for col in ("url", "label", "source", "registered_domain", "has_path"):
            self.assertIn(col, df.columns)

    def test_dedup_removes_exact_duplicates(self):
        recs = make_records(20) + make_records(20)
        df = deduplicate(to_frame(recs))
        self.assertEqual(len(df), df.url.nunique())

    def test_domain_only_normalization_strips_paths(self):
        df = normalize_to_domain_only(to_frame(make_records(40)))
        self.assertTrue((df.url.str.count("/") == 3).all())  # http://host/


class TestSplitting(unittest.TestCase):
    def setUp(self):
        self.df = deduplicate(to_frame(make_records(400)))

    def test_index_is_preserved_for_feature_join(self):
        """REGRESSION: splits must not reset their index.

        Features are computed once over the whole frame and joined back with
        ``raw_all.loc[part.index]``. A reset index silently misaligns features
        and labels; the model then trains fine and scores at chance.
        """
        for splitter in (group_split, temporal_split):
            tr, va, te = splitter(self.df)
            for part in (tr, va, te):
                self.assertTrue(
                    part.index.isin(self.df.index).all(),
                    f"{splitter.__name__} produced an index outside the source frame",
                )
                # the row really is the same row
                for idx in part.index[:5]:
                    self.assertEqual(part.loc[idx, "url"], self.df.loc[idx, "url"])

    def test_group_split_has_no_domain_overlap(self):
        tr, va, te = group_split(self.df)
        self.assertEqual(set(tr.registered_domain) & set(te.registered_domain), set())
        self.assertEqual(set(tr.registered_domain) & set(va.registered_domain), set())

    def test_group_split_covers_every_row(self):
        tr, va, te = group_split(self.df)
        self.assertEqual(len(tr) + len(va) + len(te), len(self.df))

    def test_temporal_split_trains_on_the_past(self):
        tr, va, te = temporal_split(self.df)
        tr_dates = tr.first_seen.dropna()
        te_dates = te.first_seen.dropna()
        if len(tr_dates) and len(te_dates):
            self.assertLessEqual(tr_dates.max(), te_dates.max())

    def test_temporal_split_also_enforces_group_constraint(self):
        tr, va, te = temporal_split(self.df)
        self.assertEqual(set(tr.registered_domain) & set(te.registered_domain), set())

    def test_split_is_deterministic(self):
        a, _, _ = group_split(self.df, seed=1)
        b, _, _ = group_split(self.df, seed=1)
        self.assertEqual(list(a.index), list(b.index))


class TestAudit(unittest.TestCase):
    def test_audit_flags_a_planted_giveaway_feature(self):
        n = 300
        y = np.array([0] * (n // 2) + [1] * (n // 2))
        feats = pd.DataFrame({
            "giveaway": y * 100.0 + np.random.RandomState(0).normal(0, 1, n),
            "noise": np.random.RandomState(1).normal(0, 1, n),
            "constant": np.ones(n),
        })
        audit = audit_distribution_gap(feats, y)
        self.assertEqual(audit.iloc[0]["feature"], "giveaway")
        self.assertEqual(audit.iloc[0]["verdict"], "SUSPECT-leakage")
        self.assertNotIn("constant", audit.feature.tolist())  # zero variance

    def test_audit_reports_weak_for_noise(self):
        n = 300
        y = np.array([0] * (n // 2) + [1] * (n // 2))
        feats = pd.DataFrame({"noise": np.random.RandomState(2).normal(0, 1, n)})
        self.assertEqual(audit_distribution_gap(feats, y).iloc[0]["verdict"], "weak")


class TestModelPipeline(unittest.TestCase):
    def test_encoder_is_fit_on_train_only_and_handles_unseen_tlds(self):
        from phishguard.model import TLDEncoder

        train_tlds = pd.Series(["com", "com", "org", "tk", "tk", "tk"])
        y = np.array([0, 0, 0, 1, 1, 1])
        enc = TLDEncoder().fit(train_tlds, y)

        out = enc.transform(pd.Series(["com", "zzz-never-seen"]))
        self.assertEqual(out.iloc[1]["tld_freq"], 0.0)          # unseen -> 0
        self.assertAlmostEqual(out.iloc[1]["tld_phish_rate"],
                               float(y.mean()), places=6)        # -> prior
        # smoothing keeps a small-sample TLD from claiming a rate of 1.0
        self.assertLess(enc.phish_rate["tk"], 1.0)

    def test_threshold_respects_the_fpr_ceiling(self):
        from phishguard.model import choose_threshold

        rng = np.random.RandomState(0)
        y = np.array([0] * 500 + [1] * 500)
        prob = np.concatenate([rng.beta(2, 6, 500), rng.beta(6, 2, 500)])
        t, cm = choose_threshold(y, prob, max_fpr=0.02)
        fpr = cm["fp"] / (cm["fp"] + cm["tn"])
        self.assertLessEqual(fpr, 0.02 + 1e-9)
        self.assertGreater(t, 0.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
