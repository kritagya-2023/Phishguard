import { topSignals } from "../lib/policy.js";

const params = new URLSearchParams(location.search);
const blockedUrl = params.get("url") || "";

// textContent, never innerHTML. The blocked URL is attacker-controlled by
// definition; injecting it as markup would let a phishing page script the very
// interstitial that is warning the user about it.
document.getElementById("url").textContent = blockedUrl;

let verdict = null;
try {
  verdict = JSON.parse(params.get("verdict") || "null");
} catch {
  verdict = null;
}

const reasons = document.getElementById("reasons");
const signals = topSignals(verdict, 5);
if (signals.length) {
  reasons.innerHTML = "";
  for (const signal of signals) {
    const li = document.createElement("li");
    li.textContent = signal.message;
    reasons.appendChild(li);
  }
}

document.getElementById("back").addEventListener("click", () => {
  // history.back() would land on the blocked page again if it was the entry
  // point for this tab, so fall back to the new-tab page.
  if (history.length > 1) history.back();
  else chrome.tabs.getCurrent((tab) => chrome.tabs.update(tab.id, { url: "about:blank" }));
});

document.getElementById("proceed").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "ALLOW_ONCE", url: blockedUrl });
  location.href = blockedUrl;
});
