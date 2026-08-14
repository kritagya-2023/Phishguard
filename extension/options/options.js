const FIELDS = ["backendUrl", "timeoutMs"];
const TOGGLES = ["blockOnMalicious", "warnOnSuspicious", "paused"];

const DEFAULTS = {
  backendUrl: "http://localhost:8000",
  timeoutMs: 3000,
  blockOnMalicious: true,
  warnOnSuspicious: true,
  paused: false,
  allowlist: [],
};

async function load() {
  const { settings = {} } = await chrome.storage.local.get("settings");
  const merged = { ...DEFAULTS, ...settings };
  for (const id of FIELDS) document.getElementById(id).value = merged[id];
  for (const id of TOGGLES) document.getElementById(id).checked = !!merged[id];
  document.getElementById("allowlist").value = (merged.allowlist || []).join("\n");
}

document.getElementById("save").addEventListener("click", async () => {
  const { settings = {} } = await chrome.storage.local.get("settings");
  const next = { ...DEFAULTS, ...settings };

  // Trailing slashes would produce "http://host//scan" on concatenation.
  next.backendUrl = document.getElementById("backendUrl").value.trim()
    .replace(/\/+$/, "");

  const timeout = parseInt(document.getElementById("timeoutMs").value, 10);
  next.timeoutMs = Number.isFinite(timeout) && timeout > 0 ? timeout : 3000;

  for (const id of TOGGLES) next[id] = document.getElementById(id).checked;

  next.allowlist = document.getElementById("allowlist").value
    .split("\n").map((s) => s.trim().toLowerCase()).filter(Boolean);

  await chrome.storage.local.set({ settings: next });

  const saved = document.getElementById("saved");
  saved.textContent = "Saved";
  setTimeout(() => (saved.textContent = ""), 1800);
});

load();
