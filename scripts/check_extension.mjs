/**
 * Static validation of the extension bundle.
 *
 * This file lives in scripts/, NOT in extension/. It resolves the extension
 * directory relative to its own location, so it runs correctly from anywhere:
 *
 *     node scripts/check_extension.mjs        # from the project root
 *     cd extension && npm run check           # from the extension folder
 *
 * Chrome cannot be run here, so this checks the failures that actually happen
 * at load time: malformed manifest, files referenced but missing, scripts
 * that will not parse, and permissions declared but unused (or used but not
 * declared, which is the one that produces a silent runtime error).
 */

import { readFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { join, dirname, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "extension");
let failures = 0;
let checks = 0;

function check(label, condition, detail = "") {
  checks++;
  if (condition) {
    console.log(`  ok    ${label}`);
  } else {
    failures++;
    console.log(`  FAIL  ${label}${detail ? "  -- " + detail : ""}`);
  }
}

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "tests") continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

console.log("manifest");
const manifestPath = join(ROOT, "manifest.json");
let manifest = null;
check("manifest.json exists", existsSync(manifestPath));
try {
  manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  check("manifest.json is valid JSON", true);
} catch (e) {
  check("manifest.json is valid JSON", false, e.message);
}

if (manifest) {
  check("manifest_version is 3", manifest.manifest_version === 3);
  check("has name and version", !!manifest.name && !!manifest.version);
  check("service worker declared as module",
    manifest.background?.type === "module",
    "ES imports in background.js require type:module");

  // Every path the manifest points at must exist, or Chrome refuses to load.
  const referenced = [
    manifest.background?.service_worker,
    manifest.action?.default_popup,
    manifest.options_page,
    ...(manifest.web_accessible_resources ?? []).flatMap((r) => r.resources ?? []),
  ].filter(Boolean);

  console.log("\nreferenced files");
  for (const rel of referenced) {
    check(rel, existsSync(join(ROOT, rel)), "referenced by manifest");
  }

  console.log("\npermissions");
  const sources = walk(ROOT)
    .filter((f) => f.endsWith(".js"))
    .map((f) => readFileSync(f, "utf8"))
    .join("\n");

  // API used but not declared -> silent runtime failure, the worst kind.
  const NEEDED = {
    webNavigation: /chrome\.webNavigation\./,
    storage: /chrome\.storage\./,
    tabs: /chrome\.tabs\./,
    declarativeNetRequest: /chrome\.declarativeNetRequest\./,
    alarms: /chrome\.alarms\./,
  };
  const declared = new Set(manifest.permissions ?? []);
  for (const [perm, pattern] of Object.entries(NEEDED)) {
    if (pattern.test(sources)) {
      check(`${perm} used and declared`, declared.has(perm),
        "API is called but permission is missing");
    }
  }
  for (const perm of declared) {
    if (NEEDED[perm] && !NEEDED[perm].test(sources)) {
      console.log(`  warn  ${perm} declared but never used -- drop it`);
    }
  }

  check("host_permissions declared",
    Array.isArray(manifest.host_permissions) && manifest.host_permissions.length > 0,
    "fetch to the backend will be blocked without it");
}

console.log("\nscript syntax");
const scripts = walk(ROOT).filter((f) => f.endsWith(".js"));
for (const file of scripts) {
  const rel = relative(ROOT, file);
  try {
    // Parses the module and resolves its static imports.
    await import(pathToFileURL(file).href);
    check(rel, true);
  } catch (e) {
    // Chrome-only globals are expected to be missing under Node; a genuine
    // syntax or bad-import error is not.
    const benign = /chrome is not defined|document is not defined|location is not defined/;
    check(rel, benign.test(e.message), e.message.split("\n")[0]);
  }
}

console.log("\nhtml script references");
for (const file of walk(ROOT).filter((f) => f.endsWith(".html"))) {
  const html = readFileSync(file, "utf8");
  for (const m of html.matchAll(/<script[^>]+src="([^"]+)"/g)) {
    const target = join(dirname(file), m[1]);
    check(`${relative(ROOT, file)} -> ${m[1]}`, existsSync(target), "missing");
  }
  for (const m of html.matchAll(/<script[^>]+src="[^"]+"[^>]*>/g)) {
    if (!/type="module"/.test(m[0])) {
      console.log(`  warn  ${relative(ROOT, file)} script tag lacks type="module"`);
    }
  }
}

console.log(`\n${checks - failures}/${checks} checks passed`);
process.exit(failures ? 1 : 0);
