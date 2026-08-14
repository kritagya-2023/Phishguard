/**
 * Static validation of the dashboard source.
 *
 *     node scripts/check_dashboard.mjs
 *
 * The dev server needs `npm install`, so this checks what can be verified
 * without one: config validity, imports that resolve to real files, CSS
 * variables that are actually defined, Tailwind tokens that exist in the
 * theme, and balanced JSX braces. It catches the class of typo that otherwise
 * only appears as a blank page after `npm run dev`.
 */

import { readFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "dashboard");
let failures = 0;
let checks = 0;

function check(label, ok, detail = "") {
  checks++;
  if (ok) console.log(`  ok    ${label}`);
  else {
    failures++;
    console.log(`  FAIL  ${label}${detail ? "  -- " + detail : ""}`);
  }
}

function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "dist") continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

console.log("config");
for (const file of ["package.json", "vite.config.js", "tailwind.config.js",
                    "postcss.config.js", "index.html", "src/main.jsx",
                    "src/App.jsx", "src/index.css"]) {
  check(file, existsSync(join(ROOT, file)));
}

let pkg = null;
try {
  pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  check("package.json parses", true);
  check("type is module", pkg.type === "module",
    "ESM imports need it, and node --test relies on it");
  for (const dep of ["react", "react-dom", "recharts"]) {
    check(`dependency ${dep}`, !!pkg.dependencies?.[dep]);
  }
  for (const dep of ["vite", "tailwindcss", "@vitejs/plugin-react"]) {
    check(`devDependency ${dep}`, !!pkg.devDependencies?.[dep]);
  }
} catch (e) {
  check("package.json parses", false, e.message);
}

const sources = walk(join(ROOT, "src")).filter((f) => /\.(jsx?|css)$/.test(f));

console.log("\nimports resolve");
for (const file of sources.filter((f) => /\.jsx?$/.test(f))) {
  const code = readFileSync(file, "utf8");
  for (const m of code.matchAll(/from\s+["'](\.[^"']+)["']/g)) {
    const target = resolve(dirname(file), m[1]);
    const found = existsSync(target) || existsSync(target + ".js") ||
                  existsSync(target + ".jsx");
    check(`${relative(ROOT, file)} -> ${m[1]}`, found, "file not found");
  }
}

console.log("\nentry wiring");
const html = readFileSync(join(ROOT, "index.html"), "utf8");
check("index.html mounts #root", html.includes('id="root"'));
check("index.html loads main.jsx", html.includes("/src/main.jsx"));
const main = readFileSync(join(ROOT, "src/main.jsx"), "utf8");
check("main.jsx imports index.css", main.includes("index.css"),
  "Tailwind never loads without it");

console.log("\ncss variables");
const css = readFileSync(join(ROOT, "src/index.css"), "utf8");
const defined = new Set([...css.matchAll(/--([\w-]+)\s*:/g)].map((m) => m[1]));
const used = new Set();
for (const file of sources.filter((f) => /\.jsx$/.test(f))) {
  const code = readFileSync(file, "utf8");
  // Template-literal lookups like `var(--sev-${severity})` are expanded
  // against the known severity names rather than skipped.
  for (const m of code.matchAll(/var\(--([\w-]*)\$\{([\w.]+)\}\)/g)) {
    for (const level of ["critical", "high", "medium", "low", "info"]) {
      used.add(`${m[1]}${level}`);
    }
  }
  for (const m of code.matchAll(/var\(--([\w-]+)\)/g)) used.add(m[1]);
}
for (const name of [...used].sort()) {
  check(`--${name} defined`, defined.has(name), "referenced but never declared");
}

console.log("\ntailwind tokens");
const tw = readFileSync(join(ROOT, "tailwind.config.js"), "utf8");
const allJsx = sources.filter((f) => /\.jsx$/.test(f))
  .map((f) => readFileSync(f, "utf8")).join("\n");
for (const token of ["paper", "panel", "ink", "steel", "rule", "instrument"]) {
  if (new RegExp(`(bg|text|border)-${token}\\b`).test(allJsx)) {
    check(`color '${token}' in theme`, new RegExp(`${token}:`).test(tw));
  }
}
for (const family of ["mono", "label"]) {
  if (new RegExp(`font-${family}\\b`).test(allJsx)) {
    check(`font '${family}' in theme`, new RegExp(`${family}:`).test(tw));
  }
}
check("content globs cover src", /src\/\*\*/.test(tw),
  "Tailwind purges every class without it");

console.log("\nbrace balance");
for (const file of sources.filter((f) => /\.jsx?$/.test(f))) {
  const code = readFileSync(file, "utf8");
  const counts = (ch) => (code.match(new RegExp(`\\${ch}`, "g")) || []).length;
  check(`${relative(ROOT, file)} braces`, counts("{") === counts("}"),
    `{ ${counts("{")} vs } ${counts("}")}`);
  check(`${relative(ROOT, file)} parens`, counts("(") === counts(")"),
    `( ${counts("(")} vs ) ${counts(")")}`);
}

console.log(`\n${checks - failures}/${checks} checks passed`);
process.exit(failures ? 1 : 0);
