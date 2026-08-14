"""
Dataset assembly, auditing, and splitting.

The three failure modes this module exists to prevent
-----------------------------------------------------

1. **Distribution leakage.** PhishTank ships full messy URLs; Tranco ships bare
   domains. Train on that and the model learns "has a path => phishing". It
   will score 98% and be worthless. ``audit_distribution_gap`` measures this
   directly by computing single-feature AUC: if any one feature separates the
   classes almost perfectly on its own, you have an artefact, not a signal.

2. **Campaign leakage.** A phishing kit deploys 200 URLs on one domain. Split
   those randomly and near-duplicates land on both sides; the model memorizes
   and you measure memorization. ``group_split`` splits on registered domain so
   a domain is never in both train and test.

3. **Temporal leakage.** Phishing infrastructure churns weekly. Training on
   URLs from the future and testing on the past inflates results relative to
   real deployment, where you always predict forward. ``temporal_split``
   trains on the past and tests on the future.

Use ``group_split`` at minimum. Use ``temporal_split`` when you have dates —
it is the honest one, and it is what the report should lead with.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable, Sequence

import numpy as np
import pandas as pd

from .urlutils import parse_url

LABEL_BENIGN = 0
LABEL_PHISHING = 1


@dataclass(slots=True)
class DatasetRecord:
    url: str
    label: int
    source: str
    first_seen: datetime | None = None
    meta: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# loaders for the real feeds named in the project spec
# ---------------------------------------------------------------------------


def load_phishtank(path: str | Path, limit: int | None = None) -> list[DatasetRecord]:
    """PhishTank ``verified_online.csv``.

    Columns: phish_id, url, phish_detail_url, submission_time, verified,
    verification_time, online, target
    """
    records: list[DatasetRecord] = []
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            url = (row.get("url") or "").strip()
            if not url:
                continue
            ts = None
            raw_ts = (row.get("submission_time") or "").strip()
            if raw_ts:
                try:
                    ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                except ValueError:
                    ts = None
            records.append(
                DatasetRecord(url, LABEL_PHISHING, "phishtank", ts,
                              {"target": row.get("target", "")})
            )
            if limit and len(records) >= limit:
                break
    return records


def load_urlhaus(path: str | Path, limit: int | None = None) -> list[DatasetRecord]:
    """URLhaus CSV dump. Commented header lines start with '#'."""
    records: list[DatasetRecord] = []
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        rows = (line for line in fh if not line.startswith("#"))
        for row in csv.reader(rows):
            if len(row) < 3:
                continue
            ts = None
            try:
                ts = datetime.strptime(row[1].strip(), "%Y-%m-%d %H:%M:%S")
            except (ValueError, IndexError):
                pass
            url = row[2].strip().strip('"')
            if url:
                records.append(DatasetRecord(url, LABEL_PHISHING, "urlhaus", ts))
            if limit and len(records) >= limit:
                break
    return records


def load_tranco(path: str | Path, limit: int | None = None) -> list[DatasetRecord]:
    """Tranco top-1M list: ``rank,domain`` with no scheme and no path.

    NOTE: these are BARE DOMAINS. Feeding them straight in against full
    phishing URLs is exactly the leakage described in this module's docstring.
    Either crawl real paths for them, or run in ``domain_only`` mode.
    """
    records: list[DatasetRecord] = []
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.reader(fh):
            if len(row) < 2:
                continue
            domain = row[1].strip()
            if domain:
                records.append(
                    DatasetRecord(f"http://{domain}/", LABEL_BENIGN, "tranco",
                                  None, {"rank": row[0]})
                )
            if limit and len(records) >= limit:
                break
    return records


def load_generic_csv(
    path: str | Path,
    url_col: str = "url",
    label_col: str = "label",
    source: str = "custom",
    positive_values: Sequence[str] = ("1", "phishing", "malicious", "bad", "spam"),
) -> list[DatasetRecord]:
    """Loader for Kaggle-style datasets (ISCX URL 2016 and friends)."""
    records: list[DatasetRecord] = []
    positives = {v.lower() for v in positive_values}
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            url = (row.get(url_col) or "").strip()
            if not url:
                continue
            label = LABEL_PHISHING if str(
                row.get(label_col, "")).strip().lower() in positives else LABEL_BENIGN
            records.append(DatasetRecord(url, label, source))
    return records


# ---------------------------------------------------------------------------
# assembly
# ---------------------------------------------------------------------------


def to_frame(records: Iterable[DatasetRecord]) -> pd.DataFrame:
    """Build the canonical dataframe and attach the grouping key."""
    rows = []
    for r in records:
        p = parse_url(r.url)
        rows.append(
            {
                "url": r.url,
                "label": r.label,
                "source": r.source,
                "first_seen": r.first_seen,
                "registered_domain": p.registered_domain or p.hostname or "<empty>",
                "has_path": int(len(p.path.strip("/")) > 0),
                "has_query": int(bool(p.query)),
            }
        )
    df = pd.DataFrame(rows)
    return df


def deduplicate(df: pd.DataFrame, on: str = "url") -> pd.DataFrame:
    """Exact-duplicate removal. Do this BEFORE splitting, always."""
    before = len(df)
    df = df.drop_duplicates(subset=[on]).reset_index(drop=True)
    removed = before - len(df)
    if removed:
        print(f"  deduplicate: removed {removed:,} exact duplicate URLs")
    return df


def normalize_to_domain_only(df: pd.DataFrame) -> pd.DataFrame:
    """Strip every URL down to ``scheme://registered_domain/``.

    This is the blunt fix for the Tranco-vs-PhishTank format gap: it destroys
    all path/query signal on BOTH sides, so whatever accuracy remains comes
    from the domain itself. Lower ceiling, but honest. Train this variant
    alongside the full-URL one and report both.
    """
    out = df.copy()
    out["url"] = out["registered_domain"].map(lambda d: f"http://{d}/")
    out = out.drop_duplicates(subset=["url"]).reset_index(drop=True)
    return out


# ---------------------------------------------------------------------------
# the audit — run this before you train anything
# ---------------------------------------------------------------------------


def audit_distribution_gap(
    features: pd.DataFrame, labels: np.ndarray, top_n: int = 12
) -> pd.DataFrame:
    """Rank features by how well each ALONE separates the classes.

    Interpretation:
        AUC > 0.95 on a single structural feature  -> almost certainly an
                                                      artefact of how the two
                                                      feeds were collected
        AUC 0.75 - 0.90                            -> plausible real signal
        AUC ~ 0.50                                 -> no information

    If ``url_length`` or ``has_path`` tops this table, stop and fix the dataset.
    No amount of model tuning repairs a corpus that gives the answer away.
    """
    from sklearn.metrics import roc_auc_score

    numeric = features.select_dtypes(include=[np.number])
    rows = []
    for col in numeric.columns:
        vals = numeric[col].to_numpy(dtype=float)
        if np.all(np.isnan(vals)) or np.nanstd(vals) == 0:
            continue
        vals = np.nan_to_num(vals, nan=0.0)
        try:
            auc = roc_auc_score(labels, vals)
        except ValueError:
            continue
        rows.append(
            {
                "feature": col,
                "auc": max(auc, 1 - auc),      # direction-agnostic
                "direction": "+" if auc >= 0.5 else "-",
                "mean_benign": float(np.mean(vals[labels == LABEL_BENIGN])),
                "mean_phish": float(np.mean(vals[labels == LABEL_PHISHING])),
            }
        )

    audit = pd.DataFrame(rows).sort_values("auc", ascending=False)
    audit["verdict"] = np.where(
        audit["auc"] > 0.95, "SUSPECT-leakage",
        np.where(audit["auc"] > 0.75, "strong", "weak"),
    )
    return audit.head(top_n).reset_index(drop=True)


def describe_corpus(df: pd.DataFrame) -> str:
    """Human-readable sanity summary. Print it in the report."""
    lines = [
        f"records            : {len(df):,}",
        f"  benign           : {(df.label == LABEL_BENIGN).sum():,}",
        f"  phishing         : {(df.label == LABEL_PHISHING).sum():,}",
        f"unique domains     : {df.registered_domain.nunique():,}",
        f"sources            : {', '.join(sorted(df.source.unique()))}",
    ]
    for name, sub in (("benign", df[df.label == LABEL_BENIGN]),
                      ("phish ", df[df.label == LABEL_PHISHING])):
        if len(sub):
            lines.append(
                f"{name} url_len mean={sub.url.str.len().mean():6.1f}  "
                f"has_path={sub.has_path.mean():.2f}  "
                f"has_query={sub.has_query.mean():.2f}  "
                f"urls/domain={len(sub) / max(1, sub.registered_domain.nunique()):.2f}"
            )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# splitting
# ---------------------------------------------------------------------------


def group_split(
    df: pd.DataFrame,
    test_size: float = 0.2,
    val_size: float = 0.1,
    seed: int = 42,
    group_col: str = "registered_domain",
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split so that no registered domain appears in more than one partition.

    The original DataFrame index is PRESERVED on purpose. It is the join key
    back to the feature matrix (``raw_all.loc[train.index]``); resetting it
    silently pairs each row's features with a different row's label, which
    produces a model that trains without error and scores at chance.
    """
    rng = np.random.default_rng(seed)
    groups = np.asarray(df[group_col].unique(), dtype=object)
    rng.shuffle(groups)

    n = len(groups)
    n_test = int(n * test_size)
    n_val = int(n * val_size)
    test_g = set(groups[:n_test])
    val_g = set(groups[n_test:n_test + n_val])

    is_test = df[group_col].isin(test_g)
    is_val = df[group_col].isin(val_g)
    return (
        df[~(is_test | is_val)],
        df[is_val],
        df[is_test],
    )


def temporal_split(
    df: pd.DataFrame, val_frac: float = 0.15, test_frac: float = 0.15
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Train on the past, validate on the middle, test on the future.

    Rows without a timestamp (Tranco has none) are distributed across all three
    partitions proportionally, since a stable popular domain is not time-bound.
    Falls back to ``group_split`` if too few rows carry dates.
    """
    dated = df[df.first_seen.notna()].sort_values("first_seen")
    undated = df[df.first_seen.isna()]

    if len(dated) < 50:
        print("  temporal_split: too few timestamps, falling back to group_split")
        return group_split(df)

    n = len(dated)
    i_val = int(n * (1 - val_frac - test_frac))
    i_test = int(n * (1 - test_frac))
    tr, va, te = dated.iloc[:i_val], dated.iloc[i_val:i_test], dated.iloc[i_test:]

    if len(undated):
        u = undated.sample(frac=1.0, random_state=42)
        a = int(len(u) * (1 - val_frac - test_frac))
        b = int(len(u) * (1 - test_frac))
        tr = pd.concat([tr, u.iloc[:a]])
        va = pd.concat([va, u.iloc[a:b]])
        te = pd.concat([te, u.iloc[b:]])

    # Enforce the group constraint on top of the temporal one: a domain seen in
    # training must not reappear in test, or the boundary leaks anyway.
    train_domains = set(tr.registered_domain)
    va = va[~va.registered_domain.isin(train_domains)]
    te = te[~te.registered_domain.isin(train_domains | set(va.registered_domain))]

    return (tr, va, te)
