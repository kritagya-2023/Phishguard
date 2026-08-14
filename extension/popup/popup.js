import { topSignals } from "../lib/policy.js";

const $ = (id) => document.getElementById(id);

const LABELS = {
  malicious: "Dangerous site",
  suspicious: "Suspicious site",
  benign: "No threats found",
  unknown: "Not checked",
};

let currentTab = null;

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

function render(state, health) {
  const verdict = state && state.verdict;

  if (state && state.skipped) {
    $("verdict").textContent = "Not checked";
    $("host").textContent = state.skipped;
    $("dot").className = "dot";
    return;
  }

  if (!verdict) {
    $("verdict").textContent = "No data for this tab";
    $("host").textContent = "Reload the page to scan it.";
    return;
  }

  const band = verdict.band || "unknown";
  $("dot").className = `dot ${band}`;
  $("verdict").textContent = LABELS[band] || band;

  try {
    $("host").textContent = new URL(state.url).hostname;
  } catch {
    $("host").textContent = state.url || "";
  }

  if (verdict.failedOpen) {
    $("score").textContent = "Backend unavailable — this page was not assessed.";
  } else if (typeof verdict.model_score === "number") {
    $("score").textContent =
      `Model confidence ${(verdict.model_score * 100).toFixed(1)}%`;
  }

  $("cti").textContent =
    verdict.cti_status === "complete" ? "intel: complete"
    : verdict.cti_status === "pending" ? "intel: pending…"
    : "";

  const container = $("signals");
  container.innerHTML = "";
  for (const signal of topSignals(verdict, 4)) {
    const el = document.createElement("div");
    el.className = `signal ${signal.severity}`;
    el.innerHTML =
      `<div class="signal-code">${signal.code}</div><div></div>`;
    el.lastChild.textContent = signal.message;
    container.appendChild(el);
  }

  // Show the user exactly what was withheld from the backend. Claiming
  // privacy protection without evidence is worth very little.
  if (verdict.redactions && verdict.redactions.length) {
    $("redactions").textContent =
      "Removed before sending: " + verdict.redactions.join(", ");
  }

  $("offline").classList.toggle("hidden", !(health && health.failures > 0));
}

async function load() {
  currentTab = await activeTab();
  if (!currentTab) return;
  const response = await chrome.runtime.sendMessage({
    type: "GET_TAB_STATE", tabId: currentTab.id,
  });
  render(response.state, response.health);
}

$("rescan").addEventListener("click", async () => {
  if (!currentTab) return;
  $("verdict").textContent = "Re-scanning…";
  await chrome.runtime.sendMessage({
    type: "RESCAN", tabId: currentTab.id, url: currentTab.url,
  });
  await load();
});

$("allow").addEventListener("click", async () => {
  if (!currentTab) return;
  const { settings } = await chrome.runtime.sendMessage({
    type: "GET_TAB_STATE", tabId: currentTab.id,
  });
  const host = new URL(currentTab.url).hostname;
  if (!settings.allowlist.includes(host)) settings.allowlist.push(host);
  await chrome.runtime.sendMessage({ type: "SAVE_SETTINGS", settings });
  $("host").textContent = `${host} added to your allowlist`;
});

$("options").addEventListener("click", () => chrome.runtime.openOptionsPage());

load();
