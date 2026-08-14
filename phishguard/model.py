"""
Model pipeline and evaluation.

Two decisions here matter more than the choice of algorithm.

**1. Accuracy is the wrong metric, and the spec's "≥95% accuracy" target is a
trap if taken literally.** Flagging a real bank as phishing trains users to
click through warnings, which destroys the product. Missing one phish among
thousands is survivable. So the operating point is chosen by *maximising recall
subject to a false-positive-rate ceiling* (default 1%), and the headline
numbers reported are per-class recall, FPR, and PR-AUC. Accuracy is reported
too, because the spec asks for it, but it is listed last for a reason.

**2. TLD is frequency-encoded on the training split only.** Fitting the encoder
on all data leaks test-set information into training. Unseen TLDs at inference
map to 0, which is itself meaningful: a TLD absent from a million training URLs
is unusual.

Algorithm: ``HistGradientBoostingClassifier`` — sklearn's LightGBM-style
implementation. Same family as the XGBoost the spec names, no extra dependency.
Swap in XGBoost locally by replacing ``build_estimator``; the interface holds.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    roc_auc_score,
)

from .features import CATEGORICAL_FEATURES, extract_features


# ---------------------------------------------------------------------------
# feature matrix construction
# ---------------------------------------------------------------------------


class TLDEncoder:
    """Frequency encoding for the ``tld`` column, fit on training data only."""

    def __init__(self) -> None:
        self.freq: dict[str, float] = {}
        self.phish_rate: dict[str, float] = {}
        self._fitted = False

    def fit(self, tlds: pd.Series, labels: np.ndarray, smoothing: float = 20.0):
        counts = tlds.value_counts()
        total = int(counts.sum())
        self.freq = {k: v / total for k, v in counts.items()}

        # Smoothed target encoding: rare TLDs are pulled toward the global rate
        # so a single phishing URL on a novel TLD cannot create a fake signal.
        prior = float(labels.mean())
        df = pd.DataFrame({"tld": tlds.values, "y": labels})
        agg = df.groupby("tld")["y"].agg(["sum", "count"])
        self.phish_rate = {
            str(idx): float((r["sum"] + smoothing * prior) / (r["count"] + smoothing))
            for idx, r in agg.iterrows()
        }
        self._prior = prior
        self._fitted = True
        return self

    def transform(self, tlds: pd.Series) -> pd.DataFrame:
        if not self._fitted:
            raise RuntimeError("TLDEncoder.transform called before fit")
        return pd.DataFrame(
            {
                "tld_freq": tlds.map(self.freq).fillna(0.0).to_numpy(float),
                "tld_phish_rate": tlds.map(self.phish_rate)
                .fillna(self._prior).to_numpy(float),
            },
            index=tlds.index,
        )

    def to_dict(self) -> dict:
        return {"freq": self.freq, "phish_rate": self.phish_rate,
                "prior": getattr(self, "_prior", 0.5)}

    @classmethod
    def from_dict(cls, d: dict) -> "TLDEncoder":
        enc = cls()
        enc.freq = d["freq"]
        enc.phish_rate = d["phish_rate"]
        enc._prior = d["prior"]
        enc._fitted = True
        return enc


def featurize(urls: pd.Series) -> pd.DataFrame:
    """URLs -> raw feature frame (``tld`` still a string column)."""
    return pd.DataFrame([extract_features(u) for u in urls], index=urls.index)


def encode(raw: pd.DataFrame, encoder: TLDEncoder) -> pd.DataFrame:
    """Raw feature frame -> numeric matrix ready for the estimator."""
    numeric = raw.drop(columns=list(CATEGORICAL_FEATURES), errors="ignore")
    encoded = encoder.transform(raw["tld"])
    return pd.concat([numeric, encoded], axis=1).astype(float)


# ---------------------------------------------------------------------------
# estimator + threshold
# ---------------------------------------------------------------------------


def build_estimator(seed: int = 42) -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(
        max_iter=400,
        learning_rate=0.08,
        max_depth=None,
        max_leaf_nodes=31,
        min_samples_leaf=25,
        l2_regularization=1.0,
        early_stopping=True,
        validation_fraction=0.12,
        n_iter_no_change=30,
        random_state=seed,
    )


def choose_threshold(
    y_true: np.ndarray, y_prob: np.ndarray, max_fpr: float = 0.01
) -> tuple[float, dict]:
    """Highest-recall threshold whose FPR stays under ``max_fpr``.

    This is the operating point a SOC would actually deploy. Picking 0.5 by
    default is an unexamined choice that usually sits at a much worse FPR.
    """
    order = np.unique(np.round(y_prob, 4))
    candidates = np.concatenate([order, [1.01]])
    best = (0.5, -1.0, None)

    for t in candidates:
        pred = (y_prob >= t).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        if fpr <= max_fpr and rec > best[1]:
            best = (float(t), rec, (tn, fp, fn, tp))

    if best[2] is None:  # ceiling unreachable — fall back to the lowest FPR
        t = float(candidates[-2])
        pred = (y_prob >= t).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
        best = (t, tp / max(1, tp + fn), (tn, fp, fn, tp))

    tn, fp, fn, tp = best[2]
    return best[0], {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}


def threshold_sweep(
    y_true: np.ndarray, y_prob: np.ndarray,
    fpr_targets: tuple[float, ...] = (0.001, 0.005, 0.01, 0.02, 0.05, 0.10),
) -> pd.DataFrame:
    """Recall achievable at each FPR ceiling — the deployment tradeoff curve.

    Report this table, not a single operating point. It answers the question a
    reviewer will actually ask ("what does it cost to catch more?") and it
    exposes the label-noise floor: if recall stays flat until some FPR and then
    jumps, the corpus contains mislabelled benign URLs that no threshold can
    separate, and an FPR target below that floor is unreachable by definition.
    """
    rows = []
    for target in fpr_targets:
        t, cm = choose_threshold(y_true, y_prob, max_fpr=target)
        tp, fn, fp, tn = cm["tp"], cm["fn"], cm["fp"], cm["tn"]
        rows.append(
            {
                "fpr_ceiling": target,
                "threshold": round(t, 4),
                "recall": tp / (tp + fn) if (tp + fn) else 0.0,
                "actual_fpr": fp / (fp + tn) if (fp + tn) else 0.0,
                "precision": tp / (tp + fp) if (tp + fp) else 0.0,
                "false_alarms": fp,
            }
        )
    return pd.DataFrame(rows)


@dataclass
class EvalReport:
    split: str
    n: int
    n_phishing: int
    threshold: float
    recall_phishing: float      # of real phish, how many caught
    recall_benign: float        # = 1 - FPR (specificity)
    false_positive_rate: float
    precision: float
    f1: float
    roc_auc: float
    pr_auc: float
    brier: float
    accuracy: float
    confusion: dict

    def render(self) -> str:
        c = self.confusion
        return (
            f"[{self.split}]  n={self.n:,}  phishing={self.n_phishing:,}  "
            f"threshold={self.threshold:.3f}\n"
            f"  recall (phishing caught) : {self.recall_phishing:7.2%}\n"
            f"  FPR (benign misflagged)  : {self.false_positive_rate:7.2%}"
            f"   -> {c['fp']:,} of {c['fp'] + c['tn']:,} benign URLs\n"
            f"  precision                : {self.precision:7.2%}\n"
            f"  F1                       : {self.f1:7.4f}\n"
            f"  PR-AUC                   : {self.pr_auc:7.4f}\n"
            f"  ROC-AUC                  : {self.roc_auc:7.4f}\n"
            f"  Brier (calibration)      : {self.brier:7.4f}\n"
            f"  accuracy                 : {self.accuracy:7.2%}  <- least useful\n"
            f"  confusion  TP={c['tp']:,}  FP={c['fp']:,}  "
            f"FN={c['fn']:,}  TN={c['tn']:,}"
        )


def evaluate(
    y_true: np.ndarray, y_prob: np.ndarray, threshold: float, split: str
) -> EvalReport:
    pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()

    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = 2 * prec * recall / (prec + recall) if (prec + recall) else 0.0

    return EvalReport(
        split=split,
        n=len(y_true),
        n_phishing=int(y_true.sum()),
        threshold=float(threshold),
        recall_phishing=recall,
        recall_benign=1 - fpr,
        false_positive_rate=fpr,
        precision=prec,
        f1=f1,
        roc_auc=float(roc_auc_score(y_true, y_prob)),
        pr_auc=float(average_precision_score(y_true, y_prob)),
        brier=float(brier_score_loss(y_true, y_prob)),
        accuracy=float((pred == y_true).mean()),
        confusion={"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    )


# ---------------------------------------------------------------------------
# bundle: everything needed to score a URL at inference time
# ---------------------------------------------------------------------------


class ModelEnvironmentError(RuntimeError):
    """Raised when a serialized model cannot be loaded by this environment.

    joblib artifacts are pickles: they store references to internal module
    paths inside scikit-learn, so an artifact is only reliably loadable by an
    environment close to the one that produced it. When those paths move
    between versions the failure is a bare ``ModuleNotFoundError`` naming a
    private module, which gives no hint about the real cause. This exception
    exists to replace that with an actionable message.
    """


def _environment() -> dict:
    """Capture the versions that determine pickle compatibility."""
    import platform

    import joblib
    import sklearn

    return {
        "python": platform.python_version(),
        "sklearn": sklearn.__version__,
        "numpy": np.__version__,
        "joblib": joblib.__version__,
        "platform": platform.platform(),
    }


def _describe_skew(saved: dict | None) -> str:
    if not saved:
        return ("  artifact build environment : unrecorded (built before "
                "provenance tracking was added)")
    current = _environment()
    lines = []
    for key in ("python", "sklearn", "numpy", "joblib"):
        was, now = saved.get(key, "?"), current.get(key, "?")
        flag = "   <-- differs" if was != now else ""
        lines.append(f"  {key:<8} built with {was:<12} loading with {now}{flag}")
    return "\n".join(lines)


@dataclass
class PhishGuardModel:
    estimator: Any
    encoder: TLDEncoder
    threshold: float
    feature_order: list[str]
    metadata: dict

    def predict_proba(self, urls: list[str]) -> np.ndarray:
        raw = featurize(pd.Series(urls))
        X = encode(raw, self.encoder)
        X = X.reindex(columns=self.feature_order, fill_value=0.0)
        return self.estimator.predict_proba(X)[:, 1]

    def predict(self, urls: list[str]) -> np.ndarray:
        return (self.predict_proba(urls) >= self.threshold).astype(int)

    def save(self, path: str | Path) -> None:
        import joblib

        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Stamp the build environment INTO the artifact. Without this, a load
        # failure on another machine is an unexplainable ModuleNotFoundError.
        metadata = {**self.metadata, "environment": _environment()}
        joblib.dump(
            {
                "estimator": self.estimator,
                "encoder": self.encoder.to_dict(),
                "threshold": self.threshold,
                "feature_order": self.feature_order,
                "metadata": metadata,
            },
            path,
            compress=3,
        )
        path.with_suffix(".meta.json").write_text(
            json.dumps(metadata, indent=2, default=str), encoding="utf-8"
        )

    @classmethod
    def load(cls, path: str | Path) -> "PhishGuardModel":
        import joblib

        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(
                f"no model at {path}\n"
                f"Train one:  python scripts/train.py --csv data/synthetic.csv"
            )
        try:
            d = joblib.load(path)
        except (ModuleNotFoundError, ImportError, AttributeError) as exc:
            # Read the sidecar for provenance: the artifact itself is
            # unreadable, but the JSON next to it is plain text.
            saved_env = None
            sidecar = path.with_suffix(".meta.json")
            if sidecar.exists():
                try:
                    saved_env = json.loads(sidecar.read_text()).get("environment")
                except Exception:  # noqa: BLE001
                    pass
            raise ModelEnvironmentError(
                f"cannot load {path} in this environment.\n\n"
                f"{_describe_skew(saved_env)}\n\n"
                f"  underlying error: {type(exc).__name__}: {exc}\n\n"
                f"A .joblib file is a pickle and stores references to internal\n"
                f"scikit-learn module paths, which move between releases. The\n"
                f"artifact was produced by a different environment.\n\n"
                f"Fix by retraining locally (~15s):\n"
                f"    python scripts/make_synthetic.py -n 20000 "
                f"--out data/synthetic.csv\n"
                f"    python scripts/train.py --csv data/synthetic.csv "
                f"--split group\n"
                f"    python scripts/verify_model.py"
            ) from exc

        model = cls(
            estimator=d["estimator"],
            encoder=TLDEncoder.from_dict(d["encoder"]),
            threshold=d["threshold"],
            feature_order=d["feature_order"],
            metadata=d["metadata"],
        )

        # Loaded successfully, but a version skew can still change numeric
        # output subtly. Warn rather than fail: the artifact works.
        saved_env = (d.get("metadata") or {}).get("environment")
        if saved_env:
            current = _environment()
            differing = [k for k in ("python", "sklearn", "numpy")
                         if saved_env.get(k) != current.get(k)]
            if differing:
                import warnings

                warnings.warn(
                    f"model artifact was built with a different environment "
                    f"({', '.join(differing)} differ). It loaded, but scores "
                    f"may not match training exactly. Retrain locally to be "
                    f"certain:\n{_describe_skew(saved_env)}",
                    RuntimeWarning,
                    stacklevel=2,
                )
        return model


def permutation_importance_report(
    model: PhishGuardModel, X: pd.DataFrame, y: np.ndarray, top_n: int = 15,
    seed: int = 0,
) -> pd.DataFrame:
    """Permutation importance on PR-AUC — what the model actually relies on.

    Prefer this over gini/split-count importance: it measures the drop in a
    metric you care about when a feature is destroyed, and it is not biased
    toward high-cardinality features.
    """
    rng = np.random.default_rng(seed)
    base = average_precision_score(y, model.estimator.predict_proba(X)[:, 1])
    rows = []
    for col in X.columns:
        saved = X[col].to_numpy(copy=True)
        X[col] = rng.permutation(saved)
        score = average_precision_score(y, model.estimator.predict_proba(X)[:, 1])
        X[col] = saved
        rows.append({"feature": col, "pr_auc_drop": base - score})
    return (pd.DataFrame(rows)
            .sort_values("pr_auc_drop", ascending=False)
            .head(top_n).reset_index(drop=True))
