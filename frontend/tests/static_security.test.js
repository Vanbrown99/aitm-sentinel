import test from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

async function walk(dir, out = []) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    if (entry.name === "tests" || entry.name === "node_modules") continue;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) await walk(path, out);
    else out.push(path);
  }
  return out;
}

const files = await walk(root);
const scripts = files.filter((f) => f.endsWith(".js"));
const html = files.filter((f) => f.endsWith(".html"));
const css = files.filter((f) => f.endsWith(".css"));

test("there is something to scan", () => {
  assert.ok(scripts.length >= 20, `only ${scripts.length} scripts found`);
  assert.equal(html.length, 1);
});

test("no raw-HTML, dynamic-code or dangerous sinks anywhere in the dashboard source", async () => {
  const forbidden = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setTimeout(\"", "setInterval(\"", "javascript:", "localStorage", "document.cookie", "postMessage("];
  for (const file of scripts) {
    const code = await readFile(file, "utf8");
    for (const sink of forbidden) assert.ok(!code.includes(sink), `${file} contains ${sink}`);
  }
});

test("index.html: no inline scripts, styles or handlers; exactly one third-party script, pinned with SRI", async () => {
  const text = await readFile(html[0], "utf8");
  assert.ok(!/<script(?![^>]*\bsrc=)/i.test(text), "inline script");
  assert.ok(!/<style/i.test(text), "inline style block");
  assert.ok(!/\sstyle\s*=/i.test(text), "inline style attribute");
  assert.ok(!/\son[a-z]+\s*=/i.test(text), "inline event handler");
  const external = [...text.matchAll(/<script[^>]*\bsrc="(https?:[^"]+)"[^>]*>/gi)];
  assert.equal(external.length, 1);
  const tag = external[0][0];
  assert.match(external[0][1], /^https:\/\/cdn\.jsdelivr\.net\/npm\/chart\.js@\d+\.\d+\.\d+\/dist\/chart\.umd\.min\.js$/, "version must be pinned exactly");
  assert.match(tag, /integrity="sha384-[A-Za-z0-9+/=]{64}"/);
  assert.match(tag, /crossorigin="anonymous"/);
  assert.ok(!/<link[^>]+href="https?:/i.test(text), "no external stylesheets");
});

test("css loads nothing from other origins and has no scriptable constructs", async () => {
  for (const file of css) {
    const text = await readFile(file, "utf8");
    assert.ok(!/url\(\s*['"]?(https?:|\/\/)/i.test(text) && !/@import/i.test(text) && !/expression\(/i.test(text), file);
  }
});

test("every relative import resolves to an existing file", async () => {
  for (const file of scripts) {
    const code = await readFile(file, "utf8");
    for (const m of code.matchAll(/(?:from|import)\s*\(?\s*["'](\.{1,2}\/[^"']+)["']/g)) {
      assert.ok(existsSync(resolve(dirname(file), m[1])), `${file} imports missing ${m[1]}`);
    }
  }
});

test("every page promised by the route table exists and exports a default function", async () => {
  const main = await readFile(join(root, "js", "main.js"), "utf8");
  const paths = [...main.matchAll(/import\("\.\/pages\/([a-z]+)\.js"\)/g)].map((m) => m[1]);
  assert.ok(new Set(paths).size >= 12);
  for (const name of new Set([...paths, "login"])) {
    const module = await import(`../js/pages/${name}.js`);
    assert.equal(typeof module.default, "function", name);
  }
});
