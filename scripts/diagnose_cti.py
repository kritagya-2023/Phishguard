"""
Diagnose CTI provider connectivity.

Reports the real status of every provider against live endpoints, which the
extension popup cannot show: it collapses everything into
"lookup failed; its intelligence is missing from this verdict".

    python scripts/diagnose_cti.py

Exit code 0 if every configured provider is usable, 1 otherwise. Providers that
are deliberately unconfigured report SKIPPED and do not count as failures.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishguard.cti import (  # noqa: E402
    DNSProvider,
    ProviderStatus,
    URLhausProvider,
    VirusTotalProvider,
    WhoisProvider,
)

# A benign, stable, universally-resolvable probe. Deliberately NOT a suspicious
# URL: this checks connectivity, not detection.
PROBE_URL = "https://example.com/"
PROBE_DOMAIN = "example.com"


def main() -> int:
    print("environment")
    for var in ("ABUSECH_AUTH_KEY", "URLHAUS_AUTH_KEY", "VIRUSTOTAL_API_KEY"):
        value = os.getenv(var)
        shown = f"set ({len(value)} chars)" if value else "NOT SET"
        print(f"  {var:22s} {shown}")
    print()

    try:
        import httpx  # noqa: F401
        print("  httpx                  installed")
    except ImportError:
        print("  httpx                  MISSING — pip install httpx")
    print()

    providers = [URLhausProvider(), WhoisProvider(), DNSProvider(),
                 VirusTotalProvider(api_key=os.getenv("VIRUSTOTAL_API_KEY"))]

    print(f"probing with {PROBE_URL}\n")
    failures = 0
    for provider in providers:
        result = provider.lookup(PROBE_URL, PROBE_DOMAIN)
        line = f"  {provider.name:12s} {result.status.value:14s} {result.latency_ms:7.0f}ms"
        print(line)
        if result.error:
            print(f"    error : {result.error}")
        if result.detail:
            for key, value in result.detail.items():
                print(f"    {key:6s}: {value}")
        if result.status is ProviderStatus.ERROR:
            failures += 1
        print()

    if failures:
        print(f"{failures} provider(s) failing.\n")
        print("Common causes:")
        print("  * urlhaus ERROR with http_status 401/403")
        print("      abuse.ch requires an Auth-Key. Create a free account at")
        print("      abuse.ch, then: export ABUSECH_AUTH_KEY=...")
        print("  * urlhaus SKIPPED")
        print("      no key configured — expected, not a failure. Blocklist")
        print("      lookups are simply disabled.")
        print("  * whois ERROR")
        print("      some registries rate-limit or block cloud IPs; python-whois")
        print("      parsing also varies by TLD.")
        print("  * dns ERROR")
        print("      check outbound UDP/53, or a captive portal / VPN.")
        return 1

    print("all configured providers usable.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
