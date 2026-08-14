# PhishGuard

ML-powered phishing URL detection with Cyber Threat Intelligence integration.

**Status:** Phase 6 complete — features, dataset, model, backend, extension, dashboard.

---

## Architecture

The system splits on one hard constraint: the browser extension blocks on the
verdict, but CTI lookups (WHOIS, DNS, VirusTotal) take 200–2000ms and are
rate-limited. So enrichment cannot live in the request path.

```
 Chrome Extension (MV3)
        │  URL on navigation
        ▼
 ┌──────────────────────────────────────────────┐
 │  FastAPI  /scan                              │
 │                                              │
 │  FAST PATH  (target < 50 ms) ────────────────┤──► verdict returned
 │    lexical features  (~0.3 ms, no network)   │
 │    gradient-boosted classifier (~1 ms)       │
 │    cache lookup for prior CTI                │
 │                                              │
 │  SLOW PATH  (async, cached by domain)        │
 │    DNS + WHOIS forensics                     │
 │    VirusTotal / URLhaus / PhishTank          │
 │    ──► upgrades verdict, populates report    │
 └──────────────────────────────────────────────┘
        │
        ▼
 Postgres (scan history, IoC reports)  ──►  React analyst dashboard
```

Final risk score = model probability, **overridden upward** by hard CTI hits.
A URLhaus match is malicious regardless of what the model thinks.

## Phase status

| Phase | Component | Status |
|-------|-----------|--------|
| 1 | Lexical feature extraction + tests | **done** |
| 2 | Dataset construction + baseline model + honest eval | **done** |
| 3 | FastAPI backend, two-path design, caching | **done** |
| 4 | CTI integrations (VirusTotal, URLhaus, WHOIS, DNS) | **done** |
| 5 | Chrome extension (MV3) | **done** |
| 6 | React analyst dashboard | **done** |
| 7 | Project report | next |

## Layout

```
phishguard/
  urlutils.py     URL parsing, registered-domain extraction, decoding
  lexicons.py     keywords, brands, shorteners, homoglyph map (config, not constants)
  features.py     65 lexical features across 4 families
tests/
  test_features.py   25 tests: parsing, primitives, attack signals, FP safety, robustness
scripts/
  benchmark.py    latency benchmark against the extension budget
```

## Feature families (65 total)

| Family | Count | Examples |
|--------|-------|----------|
| Structural | 24 | lengths, char counts, digit ratios, path depth |
| Host stats | 9 | Shannon entropy, consonant runs, vowel ratio, suffix shape |
| Obfuscation | 14 | encoding depth, embedded URLs, IP literals, shorteners, `@` tricks |
| Brand / typosquat | 10 | brand-in-subdomain, bounded edit distance, homoglyph folding, IDN decode |
| Keywords | 7 | auth / urgency / finance lexicon hits |
| Categorical | 1 | `tld` (encoded downstream — never a hardcoded "bad TLD" list) |

### Design decisions worth defending in the report

**No network in the extractor.** Pure string math. This is what makes the
sub-500ms budget achievable rather than aspirational.

**`brand_exact_match` vs `brand_homoglyph_match` are separate features.**
`paypal.com` is the real brand (benign signal). `paypa1.com` only matches
*after* homoglyph folding, which means it is an attack (malicious signal).
Collapsing them into one feature inverts the strongest signal in the model —
this was caught by a regression test and the test is still there.

**Punycode is decoded before folding.** `xn--pypal-4ve` is opaque as ASCII but
decodes to a Cyrillic-spoofed "paypal". Without this step every IDN homograph
attack looks like an unremarkable random domain.

**Abused hosting suffixes are treated as public suffixes.** `victim.duckdns.org`
registers as `victim`, not `duckdns` — otherwise every free-DDNS phish inherits
duckdns.org's reputation.

**Suffix resolution is dependency-independent.** The curated
`MULTI_PART_SUFFIXES` table is consulted *before* `tldextract`, not after.
`tldextract` defaults to `include_psl_private_domains=False`, which discards
the PSL PRIVATE section — so installing an optional package used to change how
URLs parse (`victim.duckdns.org` -> `duckdns.org`), with no error raised.
Feature extraction that varies with the installed package set is a correctness
bug: a model trained on one machine and served on another would silently
disagree. The extractor now also passes `include_psl_private_domains=True` for
the long-tail suffixes the curated table does not enumerate.

**TLD is learned, not hardcoded.** Shipping a "suspicious TLD" list bakes in an
assumption the data should provide.

## Running

```bash
python tests/test_features.py     # 25 tests
python scripts/benchmark.py 3000  # latency
```

Measured on the dev container: **mean 0.28 ms, p99 1.12 ms** per URL,
~3,500 URLs/sec single-core. Budget is 5 ms.

> Scaling note: `brand_analysis` loops over the brand set with bounded edit
> distance. At ~70 brands this is 0.3ms; with a Tranco-derived top-1000 brand
> list it becomes the dominant cost. Bucket brands by length before the loop
> when you make that swap.

## Dependencies

Core extractor: **stdlib only**. `tldextract` is used automatically if installed
(full Public Suffix List); otherwise a built-in suffix table covers the common
cases. Later phases need `scikit-learn`, `fastapi`, `uvicorn`, `xgboost`,
`python-whois`, `dnspython`.

---

# Phase 2 — Dataset & baseline model

## Order of operations

```
deduplicate  ->  AUDIT  ->  split  ->  fit encoder on TRAIN ONLY
             ->  train  ->  threshold on VALIDATION  ->  report on TEST once
```

The test set is touched exactly one time, at the end. The threshold is chosen
on validation, never on test.

## New modules

| File | Purpose |
|------|---------|
| `phishguard/dataset.py` | loaders (PhishTank/URLhaus/Tranco/generic), leakage audit, leakage-safe splits |
| `phishguard/model.py` | TLD encoding, estimator, FPR-driven thresholding, evaluation, persistence |
| `scripts/make_synthetic.py` | offline corpus generator (**development scaffold only**) |
| `scripts/train.py` | end-to-end training CLI |
| `tests/test_dataset.py` | 13 tests: splitting, leakage guarantees, index alignment |

## Running

```bash
# offline development
python scripts/make_synthetic.py -n 20000 --out data/synthetic.csv
python scripts/train.py --csv data/synthetic.csv --split group

# real corpus
python scripts/train.py \
    --phishtank data/verified_online.csv \
    --urlhaus   data/urlhaus.csv \
    --tranco    data/tranco_top1m.csv \
    --split temporal --max-fpr 0.01
```

## The three anti-leakage mechanisms

**1. `audit_distribution_gap` — run before training.** Computes single-feature
AUC for every feature. If `url_length` or `has_path` alone separates the classes
at AUC > 0.95, the two feeds differ in *format*, not maliciousness. No amount of
model tuning repairs that corpus. Verdicts: `SUSPECT-leakage` (>0.95),
`strong` (>0.75), `weak`.

**2. `group_split` — no domain in two partitions.** A phishing kit deploys 200
URLs on one domain. Split randomly and near-duplicates land on both sides; you
then measure memorization and call it generalization.

**3. `temporal_split` — train on the past, test on the future.** Phishing
infrastructure churns weekly. This is the honest split and the one the report
should lead with. It also enforces the group constraint on top.

For the Tranco-vs-PhishTank format gap specifically, `--domain-only` strips
paths from **both** classes. Lower ceiling, but honest. Train both variants and
report both.

## Why accuracy is not the headline metric

The spec's "≥95% accuracy" target is a trap if taken literally. Flagging a real
bank as phishing teaches users to click through warnings, which destroys the
product; missing one phish among thousands is survivable. So the operating point
is **max recall subject to an FPR ceiling** (default 1%), and the reported
numbers are per-class recall, FPR, precision, PR-AUC, and Brier calibration.
Accuracy is printed last, labelled as the least useful.

`threshold_sweep` prints the full tradeoff curve. Report the table, not one
point — it answers "what does it cost to catch more?" and it exposes the label
noise floor.

## Two bugs this phase surfaced

**Index misalignment (severe, silent).** `group_split` called
`reset_index(drop=True)`, so `train.index` became a fresh 0..n range that no
longer mapped to the feature matrix. `raw_all.loc[train.index]` then paired each
row's features with a *different* row's label. Training completed without error
and the model scored ROC-AUC **0.4976** — a coin flip — while the audit showed
individual features at AUC 0.86. That contradiction is the tell. Fixed by
preserving the index, guarded by an assertion in `train.py` and a regression
test in `tests/test_dataset.py`.

> Diagnostic worth remembering: **ROC-AUC ≈ 0.50 with informative features means
> a plumbing bug, not a hard problem.** A genuinely difficult dataset gives
> 0.6–0.7, not 0.5.

**Unreachable FPR target.** With 2% label noise, roughly 1.4% of rows labelled
benign are actually phishing-shaped. No threshold can classify those correctly,
so FPR cannot go below ~2% and a 1% ceiling forces the threshold to 0.98,
collapsing recall. Visible in the sweep as a cliff:

| FPR ceiling | threshold | recall | precision |
|---|---|---|---|
| 0.5% | 0.989 | 31.6% | 98.0% |
| 1.0% | 0.981 | 60.6% | 97.8% |
| **2.0%** | **0.225** | **97.7%** | **97.3%** |
| 5.0% | 0.066 | 97.8% | 93.5% |

The threshold collapsing from 0.98 to 0.22 between the 1% and 2% rows is the
signature of a noise floor. On a real corpus, check for this before concluding
your model is weak — the ceiling may simply be below what the labels support.

## Synthetic data warning

`scripts/make_synthetic.py` writes URLs according to rules chosen by hand. A
model trained on it learns those rules and nothing else. **Numbers from it
describe the generator, not phishing detection, and must not appear in the
report.** It exists so the full pipeline — loaders, audit, splitting, encoding,
training, evaluation, serialization — is already working when the real feeds
arrive, leaving the data as the only new variable.

Tell: real `google.com` scores 0.643 on the synthetic-trained model, because
every benign domain in the generator is invented and real ones are
out-of-distribution.

## Inference

```python
from phishguard.model import PhishGuardModel

model = PhishGuardModel.load("models/phishguard.joblib")
model.predict_proba(["http://paypal.com.secure-verify.tk/webscr?cmd=login"])
```

`PhishGuardModel` bundles estimator, encoder, threshold, and feature order, so
Phase 3 can load one artefact and score immediately with no re-fitting.

---

# Phase 3 — Backend, CTI, and the two-path architecture

## Measured result

End-to-end `/scan` with the real model, while a CTI provider deliberately
stalls for 1500ms:

```
mean 6.54 ms | p50 6.25 | p95 8.12 | p99 8.97 | max 9.62
budget 500 ms -> 76x headroom
```

The provider stall is the point of that benchmark: it proves the fast path is
genuinely non-blocking rather than merely fast when providers happen to be
quick.

## New modules

| File | Purpose |
|------|---------|
| `phishguard/cache.py` | TTL/LRU cache, negative caching, in-flight dedup, token bucket |
| `phishguard/cti.py` | provider interface, URLhaus/VirusTotal/WHOIS/DNS, fakes |
| `phishguard/scoring.py` | risk fusion, verdict bands, explainable signals |
| `phishguard/service.py` | fast path, bounded enrichment queue, scan history |
| `api/main.py` | FastAPI adapter (thin) |
| `tests/test_service.py` | 35 tests |

## Running

```bash
pip install fastapi "uvicorn[standard]" httpx python-whois dnspython

# The model is NOT shipped -- .joblib artifacts are pickles tied to the
# scikit-learn version that built them. Train your own (~30s):
python scripts/make_synthetic.py -n 20000 --out data/synthetic.csv
python scripts/train.py --csv data/synthetic.csv --split group
python scripts/verify_model.py         # confirms it loads in THIS environment

export PHISHGUARD_MODEL=models/phishguard.joblib

# CTI credentials. Providers without a key are DISABLED rather than
# registered-and-failing, so unset keys cost you intelligence, not error noise.
export ABUSECH_AUTH_KEY=...            # URLhaus blocklist (free from abuse.ch)
export VIRUSTOTAL_API_KEY=...          # optional

python scripts/diagnose_cti.py         # confirm providers are reachable
uvicorn api.main:app --reload --port 8000
```

| Endpoint | Purpose |
|---|---|
| `POST /scan` | single URL, fast path |
| `POST /scan/batch` | up to 100 URLs |
| `GET /health` | cache + queue telemetry |
| `GET /history` | dashboard feed, filterable by band |
| `GET /stats` | risk distribution + top signals |
| `GET /export` | IoC report as CSV |

## The governing principle of fusion

**CTI raises confidently; it lowers almost never.**

No feed knows about a domain registered twenty minutes ago. If "absent from
VirusTotal" could pull a score down, the system would be most confident exactly
where it is most wrong — on zero-day phishing, the threat the spec names first.
So `UNKNOWN` is inert, `CLEAN` cannot clear a URL the model rejects, and the
only downgrade path is an explicit allowlist — which a blocklist hit still
overrides, because that is precisely the compromised-legitimate-site case.

Fusion also never multiplies the model probability by a fudge factor. Phase 2
chose thresholds at a measured false-positive rate; scaling the score would
silently discard that calibration. Instead the model contributes its band
through those exact thresholds and CTI applies discrete, named overrides, each
carrying a reason string — which is also what makes the analyst report
explainable rather than a bare number.

One escalation rule combines weak facts: a *suspicious* score **plus** brand
impersonation **plus** a domain under 7 days old becomes malicious. Neither
part is conclusive alone (plenty of legitimate domains are new), but the
combination is the standard phishing profile.

## Caching, and why each piece is load-bearing

**Negative caching.** A miss costs the same as a hit. Without caching "nothing
known", every page load on an unknown domain re-queries every provider.
Negative entries get a shorter TTL, since "unknown" more often becomes "known"
than the reverse.

**In-flight dedup.** Twenty tabs opening one uncached domain would launch
twenty identical WHOIS lookups. On VirusTotal's 4-requests-per-minute free
tier, one stampede spends five minutes of budget on a single answer.

**Stale-while-revalidate.** A five-minute-old WHOIS record beats a 2000ms
stall.

**Bounded queue that drops on overflow.** The extension fires on every
navigation and the key space is attacker-controlled, so an unbounded queue is a
memory leak with a slow fuse. Enrichment is best-effort by construction: the
fast path already produced a usable verdict, so a dropped job costs a little
quality instead of failing the request. `test_dropped_enrichment_still_returns_a_verdict`
pins that guarantee.

**Cache key carries both domain and URL.** WHOIS and DNS are domain-level facts
shared across every URL on a host, but a blocklist hit is not shareable — a
compromised legitimate site serves one malicious path among thousands of clean
ones, and caching that hit domain-wide would flag the entire site.

## Testing strategy

`api/main.py` is thin on purpose. Every decision lives in `scoring.py` and
`service.py`, which take plain values and return plain values — no HTTP, no
database, no framework. That is why the code deciding whether a user sees a
warning has 35 tests despite the API layer needing a live server to exercise.

Notable tests:
- `test_fast_path_returns_without_waiting_for_cti` — provider sleeps 2s; the
  scan must still return in under 200ms. Asserts the architecture rather than
  assuming it.
- `test_stampede_produces_one_lookup` — 25 concurrent scans of one URL produce
  exactly one provider call.
- `test_unknown_cti_does_not_lower_a_high_model_score` — the zero-day case.
- `test_allowlist_downgrades_but_never_beats_a_cti_hit` — compromised site.
- `test_provider_exception_never_escapes` — outage degrades, never breaks.

## Security note on CORS

`allow_origin_regex` is restricted to `chrome-extension://` and localhost.
Widening it to `*` while allowing credentials would let any website on the
internet call the API as the logged-in analyst.

## Model artifacts are not portable

A `.joblib` is a pickle. It stores references to internal scikit-learn module
paths, and those move between releases, so an artifact built with 1.8.0 fails
under 1.9.0 with:

```
ModuleNotFoundError: No module named '_loss'
```

The `InconsistentVersionWarning` about `LabelEncoder` that precedes it is the
early symptom, not the cause — sklearn noticed the skew, continued, then hit a
module that no longer exists at that path.

Three changes make this a non-issue:

1. **`models/` is gitignored and no artifact ships.** Distributing one ships a
   hidden dependency on the builder's environment.
2. **Every artifact records its build environment** under
   `metadata.environment` (python / sklearn / numpy / joblib), written into
   both the pickle and the plaintext `.meta.json` sidecar — the sidecar stays
   readable even when the artifact will not unpickle, which is exactly when
   provenance is needed.
3. **`PhishGuardModel.load` translates the failure.** An unresolvable module
   raises `ModelEnvironmentError` showing the build-vs-load version table and
   the retraining commands, instead of a bare private-module import error. A
   skew that still loads warns rather than failing, since the artifact works
   and refusing it would be worse.

`python scripts/verify_model.py` exercises exactly the path the API takes at
startup, so a pass there means uvicorn will get past its lifespan hook.

**Do not pin scikit-learn to match a foreign artifact.** Retrain instead — it
takes ~30 seconds, and on the synthetic corpus the resulting model is
meaningless either way.

---

# Phase 5 — Chrome extension (Manifest V3)

## Loading it

```bash
uvicorn api.main:app --port 8000       # backend must be running first
```

1. Open `chrome://extensions`
2. Enable **Developer mode** (top right)
3. **Load unpacked** → select the `extension/` folder
4. Visit any site; click the PhishGuard icon to see the verdict

If your backend is not on `http://localhost:8000`, change it in the extension's
Settings page **and** add the new origin to `host_permissions` in
`manifest.json` — Chrome blocks `fetch` to origins not declared there, and the
failure is silent.

## Checks

Both commands run from the **project root** (the folder containing
`extension/`, `scripts/`, and `phishguard/`):

```bash
node --test "extension/tests/*.js"   # 27 policy tests
node scripts/check_extension.mjs     # 23 static bundle checks
```

The checker lives in `scripts/`, alongside `train.py` and `verify_model.py` —
not inside `extension/`. It resolves paths relative to its own location, so it
works from any directory. From inside `extension/` you can also use:

```bash
cd extension
npm test        # policy tests
npm run check   # bundle checks
```

`check_extension.mjs` catches what actually breaks at load time: malformed
manifest, files referenced but missing, scripts that will not parse, and —
most valuable — a `chrome.*` API called without its permission declared, which
otherwise fails silently at runtime.

## Three MV3 realities that shaped the design

**The service worker is ephemeral.** Chrome terminates it after ~30s idle and
restarts it on the next event with all module state gone. A `const cache = new
Map()` works perfectly while you click around and silently empties the moment
you pause — a caching bug that only appears after a coffee break. All state
lives in `chrome.storage.session`, and every handler re-reads it. The periodic
prune uses `chrome.alarms`, not `setInterval`, because timers do not survive
worker termination but alarms do.

**Blocking `webRequest` no longer exists.** MV3 removed the ability to hold a
request open while an async check runs, so a page cannot be stopped pending an
ML verdict. The design is a hybrid:

- `declarativeNetRequest` dynamic rules block URLs already judged malicious,
  enforced by the network stack before the request is sent.
- `webNavigation.onBeforeNavigate` scans first-sight URLs and redirects to the
  warning page.

Be honest about this in the report: **on a URL's first visit the request may
already be in flight when the verdict arrives.** The redirect happens before
the user can interact with the page, but it is not a true pre-request block.
The DNR rule makes every subsequent visit a genuine one.

**Fail open, always.** If the backend is unreachable the user keeps browsing
and the badge goes grey. A security tool that breaks the web when its server
hiccups gets uninstalled, and an uninstalled tool protects nobody.
Exponential backoff (`backoffDelay`) prevents a dead backend from making every
navigation wait the full timeout, which would turn an outage into a
browser-wide slowdown — worse than having no protection at all.

## Privacy is handled in code, not in a paragraph

Sending every URL you visit to a server is a real privacy cost, so the
extension minimises it structurally:

- **Private and internal hosts are never transmitted** — RFC1918 ranges,
  loopback, link-local, `.local`, `.internal`. Internal hostnames are often
  confidential on their own (staging servers, customer subdomains) and phishing
  does not live on `192.168.x.x`.
- **Passwords in URLs are destroyed, but the `@` survives** — the `@` is itself
  a phishing signal, so the structure is kept and only the secret removed.
- **Fragments are stripped** — they never reach a server during normal
  navigation, so sending them would leak more than the browser does.
- **Sensitive query values are redacted, keys preserved** — key names carry
  detection signal (parameter counts, auth-flavoured tokens); values carry the
  risk.
- **The popup shows exactly what was withheld.** Claiming privacy protection
  without showing evidence is worth little.

> Train/serve caveat worth stating in the report: redaction shifts URL length
> and a few character counts, so features computed in production differ slightly
> from features computed on raw URLs during training. The effect is small
> (values swap for a fixed token, structure preserved) but real. If you ever
> train on captured production telemetry, run that corpus through `sanitizeUrl`
> first so both sides see identically-shaped URLs.

## Layout

```
extension/
  manifest.json          MV3, minimal permissions
  background.js          service worker: navigation, scanning, blocking
  lib/policy.js          pure decision logic — zero chrome.* APIs
  popup/                 current-tab verdict and reasons
  warning/               blocking interstitial
  options/               backend URL, protection level, allowlist
  tests/policy.test.js   27 tests, run in plain Node
```

`policy.js` contains no Chrome APIs at all, which is why its 27 tests run in
plain Node with no browser and no mocked `chrome` object — the same split that
let the backend's fusion logic get 35 tests in Phase 3.

The warning page renders the blocked URL with `textContent`, never
`innerHTML`. That URL is attacker-controlled by definition; injecting it as
markup would let a phishing page script the very interstitial warning the user
about it.

## CTI provider configuration

`scripts/diagnose_cti.py` reports the real status of every provider against
live endpoints. The extension popup collapses everything into "lookup failed",
which is not enough to tell an expired key from a firewall.

| Provider | Credential | Without it |
|---|---|---|
| URLhaus | `ABUSECH_AUTH_KEY` (free from abuse.ch) | disabled, reports SKIPPED |
| VirusTotal | `VIRUSTOTAL_API_KEY` | disabled, reports SKIPPED |
| WHOIS | none | works |
| DNS | none | works |

**A provider with no credential is not registered.** Registering an unusable
provider produced a `CTI_ERROR_URLHAUS` signal on every single scan, which
trains an analyst to ignore CTI error signals entirely — the opposite of what
they are for. `SKIPPED` is a configuration state and adds no signal; `ERROR` is
a genuine failure and still does.

**A failed lookup never becomes CLEAN.** A blocklist that could not be
consulted has told us nothing, and the verdict must say so rather than imply
the URL was checked and cleared. `test_auth_failure_never_becomes_clean_or_lowers_a_verdict`
pins this so the error can never be "fixed" by softening what it means.

---

# Phase 6 — React analyst dashboard

## Running

```bash
uvicorn api.main:app --port 8000     # backend first
cd dashboard && npm install && npm run dev
```

Opens on `http://localhost:5173`, which the backend's CORS regex already
allows. Change the port and you must add the new origin to
`PHISHGUARD_CORS_REGEX`.

```bash
cd dashboard && npm test          # 29 analytics tests
node scripts/check_dashboard.mjs  # 57 static checks
```

## Design direction

**Instrument panel, not hacker terminal.** The extension popup is dark because
it is glanced at for two seconds; the console is read for an hour, and real
monitoring tooling is light, dense, and metrological. Cool paper and ink with
*muted lab-grade* semantics — deep signal red, ochre, forest — rather than
neon on black, which is also the most common look in generated dashboards.

Type is IBM Plex throughout: **Mono for every machine value** (URLs, scores,
latencies, timestamps) so digits align in a column and a changing number does
not reflow the layout, **Sans Condensed uppercase for labels** because
instruments label their readouts, Sans for prose.

**Signature element — the severity barcode.** Each verdict row carries a
fixed-width strip of ticks, one per signal, tallest-first by severity. Read
down the table it becomes a texture: a campaign firing the same signal set
repeatedly produces visually identical barcodes, so clusters are visible
without reading a single URL. It comes from the domain — verdicts really are
built from severity-ranked signals — rather than from a chart library.

## Two security decisions in the export path

**Indicators are defanged.** `http://evil.tk/x` renders and exports as
`hxxp://evil[.]tk/x`. IoC reports get pasted into tickets, chat, and email,
all of which auto-link URLs, and an analyst one mis-click from a live phishing
page is a real incident. The raw URL stays available behind a per-row copy
control.

**CSV formula injection is neutralised.** A cell beginning with `=`, `+`, `-`,
or `@` is executed as a formula by Excel, LibreOffice, and Sheets. Every value
in this export is attacker-controlled — the URL came from a page the attacker
built — so an IoC report is a delivery vehicle without mitigation. Both export
paths prefix such values with an apostrophe.

> This bug was present in the backend's `/export` endpoint since Phase 3 and
> was found while building the dashboard's exporter. `api/main.py` is fixed
> too; leaving one path safe and the other exploitable would have been worse
> than either.

## What is tested, and what is not

`src/lib/analytics.js` has no React and no `fetch`, so its 29 tests run in
plain Node — aggregation, filtering, sort ordering, defanging, CSV escaping,
indicator deduplication. Same split as the backend scorer and the extension
policy module.

`check_dashboard.mjs` covers what needs no `npm install`: config validity,
imports resolving to real files, CSS variables actually declared, Tailwind
tokens present in the theme, brace balance. It caught a real bug during
development — `SeverityBarcode` referenced `--sev-*` variables that did not
exist yet, which would have rendered every tick transparent.

**Not verified here:** React rendering, Recharts layout, and Tailwind
compilation, all of which need `npm install` and a browser. Run `npm run dev`
and check the console.

## Notes for the report

- Scan history lives in memory in `ScanService`, capped at 5000 entries, and is
  lost on backend restart. A database is the obvious next step; the dashboard
  reads `/history` and does not care where the rows come from.
- `/history` returns up to 1000 rows and the console requests 500. Beyond that,
  aggregation belongs server-side rather than in the browser.
