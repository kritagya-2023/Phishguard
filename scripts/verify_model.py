"""
Verify a model artifact is loadable and sane in THIS environment.

Run this after training and before starting uvicorn. It exercises exactly the
path the API takes at startup, so a pass here means the server will get past
its lifespan hook.

    python scripts/verify_model.py [models/phishguard.joblib]

Exit code 0 = usable, 1 = not.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishguard.model import (  # noqa: E402
    ModelEnvironmentError,
    PhishGuardModel,
    _environment,
)

# Sanity probes: two obviously benign, two obviously malicious. This is a
# smoke test of the plumbing, not an accuracy measurement -- the shipped
# synthetic model is not expected to be right about the real web.
PROBES = [
    ("https://www.google.com/search?q=python", "benign-ish"),
    ("https://github.com/psf/requests", "benign-ish"),
    ("http://paypal.com.secure-login.verify-account.tk/webscr?cmd=_login",
     "malicious-ish"),
    ("http://192.168.1.9:8080/secure/login.php", "malicious-ish"),
]


def main() -> int:
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "models/phishguard.joblib")

    env = _environment()
    print("current environment")
    print(f"  python {env['python']} | sklearn {env['sklearn']} | "
          f"numpy {env['numpy']} | joblib {env['joblib']}")
    print()

    try:
        model = PhishGuardModel.load(path)
    except ModelEnvironmentError as exc:
        print(f"FAIL — artifact is not loadable here\n\n{exc}")
        return 1
    except FileNotFoundError as exc:
        print(f"FAIL — {exc}")
        return 1

    built = (model.metadata or {}).get("environment")
    if built:
        same = all(built.get(k) == env.get(k) for k in ("python", "sklearn", "numpy"))
        print(f"artifact built with")
        print(f"  python {built.get('python')} | sklearn {built.get('sklearn')} | "
              f"numpy {built.get('numpy')}")
        print(f"  -> {'matches this environment' if same else 'DIFFERS (see warning above)'}")
    else:
        print("artifact has no recorded build environment (predates provenance "
              "tracking) — retrain to stamp it")
    print()

    try:
        scores = model.predict_proba([u for u, _ in PROBES])
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL — model loaded but inference raised: "
              f"{type(exc).__name__}: {exc}")
        return 1

    print(f"threshold {model.threshold:.4f} | {len(model.feature_order)} features")
    print("inference smoke test")
    for (url, expectation), score in zip(PROBES, scores):
        flag = "PHISH" if score >= model.threshold else "ok   "
        print(f"  {score:6.3f}  {flag}  {url[:58]:<58} ({expectation})")

    if len(set(round(float(s), 3) for s in scores)) == 1:
        print("\nWARN — every probe scored identically; the model may be "
              "degenerate. Check the training run.")

    print("\nPASS — artifact loads and scores in this environment.")
    print("       uvicorn api.main:app --port 8000")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
