"""
Tests for model persistence and environment provenance.

Regression context
------------------
A model artifact built in one environment (Python 3.12 / scikit-learn 1.8) was
shipped and then loaded in another (Python 3.13 / scikit-learn 1.9). joblib
artifacts are pickles referencing internal scikit-learn module paths, which
move between releases, so the load died with::

    ModuleNotFoundError: No module named '_loss'

That message names a private module and says nothing about version skew, which
is the actual cause. These tests pin the two guarantees that replaced it:
artifacts record the environment that built them, and an unloadable artifact
raises ``ModelEnvironmentError`` with retraining instructions.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import warnings
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishguard.model import (  # noqa: E402
    ModelEnvironmentError,
    PhishGuardModel,
    TLDEncoder,
    _environment,

    encode,
    featurize,
)

URLS = [
    "https://www.google.com/search?q=x",
    "https://github.com/psf/requests",
    "http://paypal.com.secure-login.tk/webscr?cmd=_login",
    "http://192.168.1.9:8080/login.php",
    "http://arnazon-billing.top/update/index.htm",
    "https://en.wikipedia.org/wiki/Phishing",
    "http://gooogle.com/signin",
    "https://stackoverflow.com/questions/1/x",
]
LABELS = np.array([0, 0, 1, 1, 1, 0, 1, 0])


def train_tiny() -> PhishGuardModel:
    """Smallest model that exercises save/load. Not built via
    ``build_estimator``: that enables early stopping, which needs a validation
    split this 8-row fixture cannot provide. Persistence behaviour is
    identical either way, and production config stays untouched.
    """
    from sklearn.ensemble import HistGradientBoostingClassifier

    raw = featurize(pd.Series(URLS))
    enc = TLDEncoder().fit(raw["tld"], LABELS)
    X = encode(raw, enc)
    est = HistGradientBoostingClassifier(max_iter=10, early_stopping=False,
                                         random_state=0)
    est.fit(X, LABELS)
    return PhishGuardModel(
        estimator=est, encoder=enc, threshold=0.5,
        feature_order=list(X.columns), metadata={"trained_at": "test"},
    )


class TestEnvironmentCapture(unittest.TestCase):
    def test_environment_reports_the_pickle_relevant_versions(self):
        env = _environment()
        for key in ("python", "sklearn", "numpy", "joblib"):
            self.assertIn(key, env)
            self.assertTrue(env[key], f"{key} empty")


class TestRoundTrip(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "m.joblib"

    def tearDown(self):
        self.tmp.cleanup()

    def test_save_stamps_environment_into_artifact_and_sidecar(self):
        train_tiny().save(self.path)

        loaded = PhishGuardModel.load(self.path)
        self.assertIn("environment", loaded.metadata)
        self.assertEqual(loaded.metadata["environment"]["sklearn"],
                         _environment()["sklearn"])

        # The sidecar must be readable even when the artifact is not, since it
        # is the only provenance available after a failed unpickle.
        sidecar = json.loads(self.path.with_suffix(".meta.json").read_text())
        self.assertIn("environment", sidecar)

    def test_predictions_survive_the_round_trip(self):
        model = train_tiny()
        before = model.predict_proba(URLS)
        model.save(self.path)
        after = PhishGuardModel.load(self.path).predict_proba(URLS)
        np.testing.assert_allclose(before, after, rtol=1e-10)

    def test_matching_environment_loads_without_warning(self):
        train_tiny().save(self.path)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            PhishGuardModel.load(self.path)
        self.assertEqual(
            [w for w in caught if issubclass(w.category, RuntimeWarning)], [])

    def test_version_skew_warns_but_still_loads(self):
        """A loadable artifact from a different build must warn, not fail.

        Scores can shift subtly across versions even when unpickling succeeds,
        so the user is told — but the artifact still works, so refusing it
        would be worse than a warning.
        """
        import joblib

        train_tiny().save(self.path)
        payload = joblib.load(self.path)
        payload["metadata"]["environment"]["sklearn"] = "0.0.1-ancient"
        joblib.dump(payload, self.path, compress=3)

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            model = PhishGuardModel.load(self.path)
        messages = " ".join(str(w.message) for w in caught)
        self.assertIn("0.0.1-ancient", messages)
        self.assertEqual(len(model.predict_proba(URLS[:2])), 2)


class TestLoadFailures(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_file_explains_how_to_train(self):
        with self.assertRaises(FileNotFoundError) as ctx:
            PhishGuardModel.load(self.dir / "absent.joblib")
        self.assertIn("scripts/train.py", str(ctx.exception))

    def test_unresolvable_module_becomes_a_diagnostic_error(self):
        """REGRESSION: reproduces the '_loss' failure.

        A pickle referencing a scikit-learn internal that does not exist here
        stands in for a cross-version artifact. The raw failure is a bare
        ModuleNotFoundError/AttributeError naming a private module; it must be
        translated into an explanation plus retraining instructions.
        """
        path = self.dir / "alien.joblib"
        path.write_bytes(
            b"\x80\x04\x95\x1f\x00\x00\x00\x00\x00\x00\x00"
            b"\x8c\x05_loss\x94\x8c\x08AbsError\x94\x93\x94)\x81\x94."
        )
        path.with_suffix(".meta.json").write_text(json.dumps({
            "environment": {"python": "3.12.3", "sklearn": "1.8.0",
                            "numpy": "2.4.4", "joblib": "1.5.3"}
        }))

        with self.assertRaises(ModelEnvironmentError) as ctx:
            PhishGuardModel.load(path)
        msg = str(ctx.exception)
        self.assertIn("scripts/train.py", msg)       # tells you what to do
        self.assertIn("1.8.0", msg)                  # shows the build version
        self.assertIn("pickle", msg.lower())         # explains why

    def test_provenance_is_reported_even_without_a_sidecar(self):
        path = self.dir / "bare.joblib"
        path.write_bytes(b"\x80\x04\x95\x14\x00\x00\x00\x00\x00\x00\x00"
                         b"\x8c\x06nosuch\x94\x8c\x01X\x94\x93\x94)\x81\x94.")
        with self.assertRaises(ModelEnvironmentError) as ctx:
            PhishGuardModel.load(path)
        self.assertIn("unrecorded", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
