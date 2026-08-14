/**
 * PhishGuard service worker.
 *
 * Three Manifest V3 realities drive everything below.
 *
 * 1. THE SERVICE WORKER IS EPHEMERAL.
 *    Chrome terminates it after roughly 30 seconds of inactivity and restarts
 *    it on the next event, with all module-level state gone. A `const cache =
 *    new Map()` here works perfectly while you are clicking around and then
 *    silently empties the moment you pause — the classic MV3 bug that looks
 *    like a caching bug. All state therefore lives in `chrome.storage.session`,
 *    and every handler re-reads it rather than trusting a variable.
 *
 * 2. BLOCKING webRequest NO LONGER EXISTS.
 *    MV3 removed the ability to hold a request open while an async check runs,
 *    so a page cannot be stopped pending an ML verdict. The workaround is a
 *    hybrid:
 *      - `declarativeNetRequest` dynamic rules block URLs ALREADY known bad;
 *        these are enforced by the browser before the request leaves.
 *      - `webNavigation.onBeforeNavigate` scans first-sight URLs and redirects
 *        to the warning page if the verdict is bad.
 *    Be honest about the consequence in the report: on a URL's FIRST visit the
 *    request may already be in flight when the verdict arrives. The redirect
 *    happens before the user can interact, but it is not a true pre-request
 *    block. The DNR rule makes every subsequent visit a genuine block.
 *
 * 3. FAIL OPEN, ALWAYS.
 *    If the backend is unreachable the user keeps browsing and the badge goes
 *    grey. A security tool that breaks the web when its server hiccups gets
 *    uninstalled, and an uninstalled tool protects nobody.
 */

import {
  Action,
  badgeFor,
  cacheKey,
  decideAction,
  isCacheUsable,
  pruneCache,
  sanitizeUrl,
  shouldAttemptRequest,
  shouldScan,
  verdictOnError,
} from "./lib/policy.js";

const DEFAULTS = {
  backendUrl: "http://localhost:8000",
  blockOnMalicious: true,
  warnOnSuspicious: true,
  paused: false,
  allowlist: [],
  timeoutMs: 3000,
  cacheTtlMs: 10 * 60 * 1000,
  maxCacheEntries: 500,
};

const DNR_RULE_OFFSET = 1000;

// ---------------------------------------------------------------------------
// state helpers — never cache these in module scope (see note 1)
// ---------------------------------------------------------------------------

async function getSettings() {
  const stored = await chrome.storage.local.get("settings");
  return { ...DEFAULTS, ...(stored.settings || {}) };
}

async function getSession(key, fallback) {
  const got = await chrome.storage.session.get(key);
  return got[key] ?? fallback;
}

async function setSession(key, value) {
  await chrome.storage.session.set({ [key]: value });
}

// ---------------------------------------------------------------------------
// backend
// ---------------------------------------------------------------------------

async function callBackend(url, settings) {
  const controller = new AbortController();
  // A hung backend must not stall navigation. AbortController is the only
  // thing standing between a slow server and an unusable browser.
  const timer = setTimeout(() => controller.abort(), settings.timeoutMs);
  try {
    const response = await fetch(`${settings.backendUrl}/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`backend returned ${response.status}`);
    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

async function recordHealth(ok) {
  const health = await getSession("health", { failures: 0, lastFailureAt: 0 });
  const next = ok
    ? { failures: 0, lastFailureAt: 0, lastOkAt: Date.now() }
    : { ...health, failures: health.failures + 1, lastFailureAt: Date.now() };
  await setSession("health", next);
  return next;
}

/** Scan with caching, backoff, and fail-open error handling. */
async function scanUrl(rawUrl, settings) {
  const key = cacheKey(rawUrl);
  const cache = await getSession("cache", {});
  const now = Date.now();

  if (isCacheUsable(cache[key], now, settings.cacheTtlMs)) {
    return { verdict: cache[key].verdict, cached: true };
  }

  const health = await getSession("health", { failures: 0, lastFailureAt: 0 });
  if (!shouldAttemptRequest(health, now)) {
    // Still backing off. Doomed requests would each wait the full timeout,
    // turning a dead backend into a browser-wide slowdown.
    return { verdict: verdictOnError("backend unavailable (backing off)"),
             cached: false };
  }

  const { url: safeUrl, redactions } = sanitizeUrl(rawUrl);
  try {
    const verdict = await callBackend(safeUrl, settings);
    verdict.redactions = redactions;
    await recordHealth(true);

    const updated = pruneCache(
      { ...cache, [key]: { at: now, verdict } },
      now, settings.cacheTtlMs, settings.maxCacheEntries
    );
    await setSession("cache", updated);
    return { verdict, cached: false };
  } catch (error) {
    await recordHealth(false);
    return { verdict: verdictOnError(error), cached: false };
  }
}

// ---------------------------------------------------------------------------
// enforcement
// ---------------------------------------------------------------------------

/**
 * Register a browser-level block for a URL already judged malicious.
 *
 * This is what turns "redirect after the fact" into a real block on every
 * later visit: DNR rules are evaluated by the network stack before the request
 * is sent, with no service worker involvement at all.
 */
async function addBlockRule(url) {
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    if (existing.some((r) => r.condition.urlFilter === url)) return;

    const id = DNR_RULE_OFFSET + (existing.length % 4000) + 1;
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [id],
      addRules: [{
        id,
        priority: 1,
        action: {
          type: "redirect",
          redirect: {
            regexSubstitution: chrome.runtime.getURL("warning/warning.html")
              + "?url=" + encodeURIComponent(url),
          },
        },
        condition: { urlFilter: url, resourceTypes: ["main_frame"] },
      }],
    });
  } catch (e) {
    console.warn("PhishGuard: could not add block rule", e);
  }
}

async function setBadge(tabId, verdict) {
  const badge = badgeFor(verdict);
  try {
    await chrome.action.setBadgeText({ tabId, text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
    await chrome.action.setTitle({ tabId, title: badge.title });
  } catch {
    // Tab closed mid-flight — harmless.
  }
}

async function rememberTabVerdict(tabId, url, verdict, skipped) {
  const verdicts = await getSession("tabVerdicts", {});
  verdicts[tabId] = { url, verdict, skipped, at: Date.now() };
  await setSession("tabVerdicts", verdicts);
}

// ---------------------------------------------------------------------------
// navigation handling
// ---------------------------------------------------------------------------

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  // frameId 0 is the top-level document. Subframes are ignored: the user is
  // not "visiting" an iframe, and scanning every ad frame would multiply
  // backend load for little benefit.
  if (details.frameId !== 0) return;

  const settings = await getSettings();
  const gate = shouldScan(details.url, settings);
  if (!gate.scan) {
    await rememberTabVerdict(details.tabId, details.url, null, gate.reason);
    await setBadge(details.tabId, null);
    return;
  }

  const { verdict } = await scanUrl(details.url, settings);
  await rememberTabVerdict(details.tabId, details.url, verdict, null);
  await setBadge(details.tabId, verdict);

  const action = decideAction(verdict, settings);
  if (action === Action.BLOCK) {
    await addBlockRule(details.url);
    const target = chrome.runtime.getURL("warning/warning.html")
      + "?url=" + encodeURIComponent(details.url)
      + "&verdict=" + encodeURIComponent(JSON.stringify(verdict));
    try {
      await chrome.tabs.update(details.tabId, { url: target });
    } catch {
      // Tab vanished mid-navigation.
    }
  }
});

// Re-badge on SPA route changes, which fire no fresh navigation event.
chrome.webNavigation.onHistoryStateUpdated.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const settings = await getSettings();
  if (!shouldScan(details.url, settings).scan) return;
  const { verdict } = await scanUrl(details.url, settings);
  await rememberTabVerdict(details.tabId, details.url, verdict, null);
  await setBadge(details.tabId, verdict);
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const verdicts = await getSession("tabVerdicts", {});
  delete verdicts[tabId];
  await setSession("tabVerdicts", verdicts);
});

// ---------------------------------------------------------------------------
// popup / options messaging
// ---------------------------------------------------------------------------

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    switch (message.type) {
      case "GET_TAB_STATE": {
        const verdicts = await getSession("tabVerdicts", {});
        const health = await getSession("health", { failures: 0 });
        sendResponse({
          state: verdicts[message.tabId] || null,
          health,
          settings: await getSettings(),
        });
        break;
      }
      case "RESCAN": {
        const settings = await getSettings();
        const cache = await getSession("cache", {});
        delete cache[cacheKey(message.url)];
        await setSession("cache", cache);
        const { verdict } = await scanUrl(message.url, settings);
        await rememberTabVerdict(message.tabId, message.url, verdict, null);
        await setBadge(message.tabId, verdict);
        sendResponse({ verdict });
        break;
      }
      case "ALLOW_ONCE": {
        // Remove the DNR rule so the user can proceed past a block.
        try {
          const rules = await chrome.declarativeNetRequest.getDynamicRules();
          const match = rules.find((r) => r.condition.urlFilter === message.url);
          if (match) {
            await chrome.declarativeNetRequest.updateDynamicRules({
              removeRuleIds: [match.id],
            });
          }
        } catch (e) {
          console.warn("PhishGuard: could not remove rule", e);
        }
        sendResponse({ ok: true });
        break;
      }
      case "SAVE_SETTINGS": {
        await chrome.storage.local.set({ settings: message.settings });
        sendResponse({ ok: true });
        break;
      }
      case "CLEAR_CACHE": {
        await chrome.storage.session.remove("cache");
        sendResponse({ ok: true });
        break;
      }
      default:
        sendResponse({ error: "unknown message type" });
    }
  })();
  return true; // keeps the async sendResponse channel open
});

// Periodic cache prune. An alarm is used rather than setInterval because
// timers do not survive service-worker termination, but alarms do.
chrome.alarms.create("prune", { periodInMinutes: 5 });
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== "prune") return;
  const settings = await getSettings();
  const cache = await getSession("cache", {});
  await setSession("cache",
    pruneCache(cache, Date.now(), settings.cacheTtlMs, settings.maxCacheEntries));
});
