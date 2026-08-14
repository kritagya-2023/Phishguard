/**
 * Tests for the extension's decision logic.
 *
 *     node --test extension/tests/
 *
 * Runs in plain Node with no browser and no mocked `chrome` object, because
 * policy.js contains no Chrome APIs. That is the whole reason it was split out.
 */

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import {
  Action,
  backoffDelay,
  badgeFor,
  cacheKey,
  decideAction,
  isCacheUsable,
  isPrivateHost,
  pruneCache,
  sanitizeUrl,
  shouldAttemptRequest,
  shouldScan,
  topSignals,
  verdictOnError,
} from "../lib/policy.js";

describe("shouldScan", () => {
  test("scans ordinary web pages", () => {
    assert.equal(shouldScan("https://example.com/login").scan, true);
    assert.equal(shouldScan("http://example.com/").scan, true);
  });

  test("skips non-web schemes", () => {
    for (const url of [
      "chrome://extensions",
      "about:blank",
      "file:///Users/me/notes.txt",
      "data:text/html,<h1>hi",
      "javascript:alert(1)",
      "chrome-extension://abc/popup.html",
    ]) {
      assert.equal(shouldScan(url).scan, false, url);
    }
  });

  test("never transmits private or internal hosts", () => {
    // Internal hostnames are often confidential by themselves, and phishing
    // does not live on RFC1918 space.
    for (const host of [
      "localhost", "127.0.0.1", "10.0.0.5", "192.168.1.1",
      "172.16.4.4", "172.31.255.1", "169.254.1.1",
      "printer.local", "jira.internal",
    ]) {
      assert.equal(shouldScan(`http://${host}/x`).scan, false, host);
    }
  });

  test("public IPs are still scanned", () => {
    // 172.32.x is OUTSIDE the private 172.16-31 range — an off-by-one here
    // would silently stop scanning a chunk of the public internet.
    assert.equal(shouldScan("http://172.32.0.1/login").scan, true);
    assert.equal(shouldScan("http://8.8.8.8/").scan, true);
    assert.equal(isPrivateHost("172.32.0.1"), false);
  });

  test("respects the user allowlist including subdomains", () => {
    const s = { allowlist: ["mybank.com"] };
    assert.equal(shouldScan("https://mybank.com/x", s).scan, false);
    assert.equal(shouldScan("https://secure.mybank.com/x", s).scan, false);
    assert.equal(shouldScan("https://notmybank.com/x", s).scan, true);
    // must not match a suffix that isn't a domain boundary
    assert.equal(shouldScan("https://evil-mybank.com/x", s).scan, true);
  });

  test("respects pause", () => {
    assert.equal(shouldScan("https://example.com/", { paused: true }).scan, false);
  });

  test("gives a reason for every refusal", () => {
    const r = shouldScan("chrome://settings");
    assert.equal(r.scan, false);
    assert.ok(r.reason.length > 0);
  });
});

describe("sanitizeUrl", () => {
  test("destroys passwords but keeps the @ structure", () => {
    // '@' before the host is itself a phishing signal, so the shape must
    // survive even though the secret must not.
    const { url, redactions } = sanitizeUrl("http://user:hunter2@evil.com/x");
    assert.ok(!url.includes("hunter2"));
    assert.ok(url.includes("@"));
    assert.ok(redactions.includes("password"));
  });

  test("strips the fragment", () => {
    const { url } = sanitizeUrl("https://a.com/p?q=1#section-2");
    assert.ok(!url.includes("section-2"));
    assert.ok(url.includes("q=1"));
  });

  test("redacts sensitive values but preserves the keys", () => {
    // Key names carry detection signal; values carry the risk.
    const { url } = sanitizeUrl(
      "https://a.com/r?token=abc123&next=/home&email=me@x.com"
    );
    assert.ok(!url.includes("abc123"));
    assert.ok(!url.includes("me%40x.com"));
    assert.ok(url.includes("token="));
    assert.ok(url.includes("email="));
    assert.ok(url.includes("next=%2Fhome") || url.includes("next=/home"));
  });

  test("leaves ordinary URLs untouched", () => {
    const original = "https://www.google.com/search?q=phishing";
    assert.equal(sanitizeUrl(original).url, original);
    assert.deepEqual(sanitizeUrl(original).redactions, []);
  });

  test("preserves embedded-redirect payloads used for detection", () => {
    const { url } = sanitizeUrl("https://a.com/go?next=http%3A%2F%2Fevil.tk");
    assert.ok(url.includes("evil.tk"));
  });

  test("does not throw on garbage", () => {
    assert.equal(sanitizeUrl("not a url").url, "not a url");
  });
});

describe("decideAction", () => {
  test("maps bands to actions", () => {
    assert.equal(decideAction({ band: "malicious" }), Action.BLOCK);
    assert.equal(decideAction({ band: "suspicious" }), Action.WARN);
    assert.equal(decideAction({ band: "benign" }), Action.ALLOW);
  });

  test("fails open on a missing or unknown verdict", () => {
    assert.equal(decideAction(null), Action.ALLOW);
    assert.equal(decideAction({ band: "unknown", failedOpen: true }), Action.ALLOW);
  });

  test("blocking is overridable", () => {
    // An analyst inspecting phishing must be able to reach the page. A tool
    // that cannot be overridden gets uninstalled instead of tolerated.
    assert.equal(
      decideAction({ band: "malicious" }, { blockOnMalicious: false }),
      Action.WARN
    );
    assert.equal(
      decideAction({ band: "suspicious" }, { warnOnSuspicious: false }),
      Action.ALLOW
    );
  });
});

describe("badge and signals", () => {
  test("badge reflects the band", () => {
    assert.equal(badgeFor({ band: "malicious" }).text, "!");
    assert.equal(badgeFor({ band: "suspicious" }).text, "?");
    assert.equal(badgeFor({ band: "benign" }).text, "");
    assert.ok(badgeFor(null).title.includes("PhishGuard"));
  });

  test("top signals come back severity-ordered", () => {
    const verdict = {
      signals: [
        { code: "C", severity: "low" },
        { code: "A", severity: "critical" },
        { code: "B", severity: "high" },
        { code: "D", severity: "info" },
      ],
    };
    assert.deepEqual(topSignals(verdict, 3).map((s) => s.code), ["A", "B", "C"]);
  });

  test("tolerates a verdict with no signals", () => {
    assert.deepEqual(topSignals({}), []);
    assert.deepEqual(topSignals(null), []);
  });
});

describe("cache", () => {
  test("key ignores the fragment", () => {
    assert.equal(cacheKey("https://a.com/p#one"), cacheKey("https://a.com/p#two"));
  });

  test("distinguishes paths on one host", () => {
    assert.notEqual(cacheKey("https://a.com/good"), cacheKey("https://a.com/bad"));
  });

  test("fresh complete verdicts are reusable", () => {
    const entry = { at: 1000, verdict: { band: "benign", cti_status: "complete" } };
    assert.equal(isCacheUsable(entry, 1500, 5000), true);
    assert.equal(isCacheUsable(entry, 9000, 5000), false);
  });

  test("pending verdicts are never cached as final", () => {
    // The backend returns `pending` while enrichment is in flight. Freezing
    // that provisional answer would discard the CTI upgrade it exists to get.
    const entry = { at: 1000, verdict: { band: "benign", cti_status: "pending" } };
    assert.equal(isCacheUsable(entry, 1001, 60000), false);
  });

  test("prune drops expired entries and caps size", () => {
    const cache = {};
    for (let i = 0; i < 100; i++) cache[`u${i}`] = { at: i * 10, verdict: {} };
    const pruned = pruneCache(cache, 1000, 500, 10);
    assert.equal(Object.keys(pruned).length, 10);
    assert.ok(Object.values(pruned).every((e) => 1000 - e.at < 500));
  });
});

describe("backend health", () => {
  test("backoff grows then caps", () => {
    assert.equal(backoffDelay(0), 0);
    assert.equal(backoffDelay(1), 1000);
    assert.equal(backoffDelay(2), 2000);
    assert.equal(backoffDelay(3), 4000);
    assert.equal(backoffDelay(50), 60000);
  });

  test("requests are suppressed during backoff", () => {
    const health = { failures: 3, lastFailureAt: 10_000 };  // 4s wait
    assert.equal(shouldAttemptRequest(health, 11_000), false);
    assert.equal(shouldAttemptRequest(health, 15_000), true);
    assert.equal(shouldAttemptRequest({ failures: 0 }, 0), true);
  });

  test("errors fail open", () => {
    // A dead backend must not break browsing.
    const v = verdictOnError(new Error("fetch failed"));
    assert.equal(v.failedOpen, true);
    assert.equal(decideAction(v), Action.ALLOW);
    assert.ok(v.error.includes("fetch failed"));
  });
});
