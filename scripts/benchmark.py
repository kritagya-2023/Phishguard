"""
Latency benchmark for the lexical fast path.

The spec commits to sub-500ms end-to-end inside a Chrome extension. That budget
is spent roughly as:

    network round trip to backend   ~20-80ms
    feature extraction              <- measured here
    model inference                 ~0.5-2ms  (gradient boosting, 65 features)
    JSON serialization + overhead   ~1-3ms

Feature extraction must therefore stay in the single-digit milliseconds. Run
this before and after any change to features.py; a regression here is a bug
even when the tests pass.

Usage:  python scripts/benchmark.py [iterations]
"""

from __future__ import annotations

import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishguard.features import extract_features  # noqa: E402

SAMPLE_URLS = [
    "https://www.google.com/search?q=phishing+detection+machine+learning",
    "http://paypal.com.secure-login.verify-account.tk/webscr?cmd=_login-run",
    "https://github.com/psf/requests/blob/main/src/requests/models.py#L120",
    "http://192.168.1.1:8080/admin/config/login.php?redirect=/dashboard",
    "https://xn--pypal-4ve.com/signin/verify?token=abcdef1234567890",
    "https://mail.google.com/mail/u/0/?tab=rm&ogbl#inbox/FMfcgzGxSbfDqTVQ",
    "http://secure-update-account-verification.duckdns.org/bank/confirm.html",
    "https://bit.ly/3xYzAbC",
    "https://stackoverflow.com/questions/1234567/how-do-i-parse-a-url-in-python",
    "http://arnazon-billing-support.info/update?next=http%3A%2F%2Fevil.tk%2Fx",
]


def main() -> int:
    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 2000

    # Warm up regex caches and the import path.
    for url in SAMPLE_URLS:
        extract_features(url)

    timings_us: list[float] = []
    for i in range(iterations):
        url = SAMPLE_URLS[i % len(SAMPLE_URLS)]
        t0 = time.perf_counter()
        extract_features(url)
        timings_us.append((time.perf_counter() - t0) * 1e6)

    timings_us.sort()

    def pct(p: float) -> float:
        return timings_us[min(len(timings_us) - 1, int(len(timings_us) * p))]

    mean_us = statistics.mean(timings_us)
    print(f"iterations      : {iterations}")
    print(f"mean            : {mean_us:8.1f} us   ({mean_us / 1000:.3f} ms)")
    print(f"median (p50)    : {pct(0.50):8.1f} us")
    print(f"p95             : {pct(0.95):8.1f} us")
    print(f"p99             : {pct(0.99):8.1f} us")
    print(f"max             : {timings_us[-1]:8.1f} us")
    print(f"throughput      : {1e6 / mean_us:8.0f} URLs/sec (single core)")

    budget_ms = 5.0
    p99_ms = pct(0.99) / 1000
    status = "PASS" if p99_ms < budget_ms else "FAIL"
    print(f"\n[{status}] p99 = {p99_ms:.3f} ms against a {budget_ms:.1f} ms budget")
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
