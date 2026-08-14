"""
Train and evaluate the PhishGuard baseline.

    # offline development (synthetic corpus)
    python scripts/make_synthetic.py -n 20000 --out data/synthetic.csv
    python scripts/train.py --csv data/synthetic.csv

    # real corpus
    python scripts/train.py \
        --phishtank data/verified_online.csv \
        --urlhaus   data/urlhaus.csv \
        --tranco    data/tranco_top1m.csv \
        --split temporal --max-fpr 0.01

Order of operations is deliberate: deduplicate -> audit -> split -> fit
encoder on train only -> train -> pick threshold on VALIDATION -> report on
TEST once. The test set is touched exactly one time, at the end.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishguard.dataset import (  # noqa: E402
    audit_distribution_gap,
    deduplicate,
    describe_corpus,
    group_split,
    load_generic_csv,
    load_phishtank,
    load_tranco,
    load_urlhaus,
    normalize_to_domain_only,
    temporal_split,
    to_frame,
)
from phishguard.model import (  # noqa: E402
    PhishGuardModel,
    TLDEncoder,
    build_estimator,
    choose_threshold,
    encode,
    evaluate,
    featurize,
    permutation_importance_report,
    threshold_sweep,
)


def rule(title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")


def build_corpus(args) -> pd.DataFrame:
    records = []
    if args.csv:
        recs = load_generic_csv(args.csv)
        # preserve timestamps when the generic CSV carries them
        raw = pd.read_csv(args.csv)
        if "first_seen" in raw.columns:
            ts = pd.to_datetime(raw["first_seen"], errors="coerce")
            for r, t in zip(recs, ts):
                r.first_seen = None if pd.isna(t) else t.to_pydatetime()
        records += recs
    if args.phishtank:
        records += load_phishtank(args.phishtank, args.limit)
    if args.urlhaus:
        records += load_urlhaus(args.urlhaus, args.limit)
    if args.tranco:
        records += load_tranco(args.tranco, args.limit)

    if not records:
        raise SystemExit("no input data — pass --csv or the feed arguments")

    df = to_frame(records)
    df = deduplicate(df)
    if args.domain_only:
        df = normalize_to_domain_only(df)
        print("  normalized all URLs to domain-only form")
    return df


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", help="generic csv with url,label[,first_seen]")
    ap.add_argument("--phishtank")
    ap.add_argument("--urlhaus")
    ap.add_argument("--tranco")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--split", choices=["group", "temporal"], default="group")
    ap.add_argument("--domain-only", action="store_true",
                    help="strip paths from BOTH classes (blunt leakage fix)")
    ap.add_argument("--max-fpr", type=float, default=0.01)
    ap.add_argument("--out", default="models/phishguard.joblib")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    t0 = time.time()

    rule("1. CORPUS")
    df = build_corpus(args)
    print(describe_corpus(df))

    rule("2. FEATURE EXTRACTION")
    t = time.time()
    raw_all = featurize(df["url"])
    dt = time.time() - t
    print(f"  {len(df):,} URLs -> {raw_all.shape[1]} features "
          f"in {dt:.1f}s ({len(df) / dt:,.0f} URLs/s)")

    rule("3. LEAKAGE AUDIT  (single-feature AUC)")
    audit = audit_distribution_gap(raw_all, df["label"].to_numpy())
    print(audit.to_string(index=False, float_format=lambda v: f"{v:.4f}"))
    suspect = audit[audit.verdict == "SUSPECT-leakage"]
    if len(suspect):
        print(f"\n  !! {len(suspect)} feature(s) separate the classes almost "
              f"perfectly alone.")
        print("     On a real corpus this means the two feeds differ in FORMAT,")
        print("     not in maliciousness. Fix the data before trusting any score.")
    else:
        print("\n  no single feature dominates — no obvious format artefact")

    rule(f"4. SPLIT  ({args.split})")
    splitter = temporal_split if args.split == "temporal" else group_split
    train, val, test = splitter(df)
    for name, part in (("train", train), ("val", val), ("test", test)):
        if len(part):
            print(f"  {name:6s} n={len(part):7,}  phish={part.label.mean():.1%}  "
                  f"domains={part.registered_domain.nunique():,}")
    overlap = (set(train.registered_domain) & set(test.registered_domain))
    print(f"  train/test domain overlap: {len(overlap)}  "
          f"{'OK' if not overlap else '<-- LEAK'}")

    rule("5. TRAIN")
    # Guard against the silent-misalignment bug: if a split ever resets its
    # index, features get paired with the wrong labels, training succeeds, and
    # the model scores at chance. Fail loudly instead.
    for name, part in (("train", train), ("val", val), ("test", test)):
        assert part.index.isin(raw_all.index).all(), (
            f"{name} index is not a subset of the feature matrix index — "
            "a split reset its index and features/labels are misaligned"
        )
        assert (raw_all.loc[part.index].index == part.index).all(), \
            f"{name} index misalignment"
    print("  index alignment verified (features <-> labels)")

    encoder = TLDEncoder().fit(raw_all.loc[train.index, "tld"],
                               train["label"].to_numpy())
    X_tr = encode(raw_all.loc[train.index], encoder)
    X_va = encode(raw_all.loc[val.index], encoder)
    X_te = encode(raw_all.loc[test.index], encoder)
    y_tr = train["label"].to_numpy()
    y_va = val["label"].to_numpy()
    y_te = test["label"].to_numpy()

    est = build_estimator(args.seed)
    t = time.time()
    est.fit(X_tr, y_tr)
    print(f"  {est.__class__.__name__}: {est.n_iter_} iterations, "
          f"{time.time() - t:.1f}s")

    rule(f"6. THRESHOLD  (max recall subject to FPR <= {args.max_fpr:.1%})")
    p_va = est.predict_proba(X_va)[:, 1]
    threshold, _ = choose_threshold(y_va, p_va, max_fpr=args.max_fpr)
    print(f"  selected on VALIDATION: {threshold:.4f}  (default 0.5 would be "
          f"an unexamined choice)")

    rule("7. RESULTS")
    print(evaluate(y_va, p_va, threshold, "validation").render())
    print()
    p_te = est.predict_proba(X_te)[:, 1]
    test_report = evaluate(y_te, p_te, threshold, "TEST")
    print(test_report.render())

    rule("7b. DEPLOYMENT TRADEOFF  (test set)")
    sweep = threshold_sweep(y_te, p_te)
    print(sweep.to_string(index=False, float_format=lambda v: f"{v:.4f}"))
    print("\n  Read this as: to catch X% of phishing you must accept Y false")
    print("  alarms per benign URL. Pick the row your users can tolerate.")

    model = PhishGuardModel(
        estimator=est, encoder=encoder, threshold=threshold,
        feature_order=list(X_tr.columns),
        metadata={
            "trained_at": pd.Timestamp.now("UTC").isoformat(),
            "split_strategy": args.split,
            "domain_only": args.domain_only,
            "max_fpr_target": args.max_fpr,
            "n_train": len(train), "n_val": len(val), "n_test": len(test),
            "sources": sorted(df.source.unique().tolist()),
            "test_report": test_report.__dict__,
            "synthetic": any("synthetic" in s for s in df.source.unique()),
        },
    )

    rule("8. WHAT THE MODEL RELIES ON  (permutation importance, PR-AUC drop)")
    print(permutation_importance_report(model, X_te.copy(), y_te)
          .to_string(index=False, float_format=lambda v: f"{v:.4f}"))

    model.save(args.out)
    rule("9. SAVED")
    print(f"  {args.out}")
    if model.metadata["synthetic"]:
        print("\n  !! SYNTHETIC CORPUS — these numbers describe the generator,")
        print("     not phishing detection. Do not put them in the report.")
    print(f"\n  total {time.time() - t0:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
