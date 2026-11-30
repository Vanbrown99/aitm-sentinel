import test from "node:test";
import assert from "node:assert/strict";
import { createFakeDocument, FakeElement } from "./fakeDom.js";
import { clear, emptyState, h, levelBadge, render, setDocument, simBadge, stat, svg, table } from "../js/lib/dom.js";

setDocument(createFakeDocument());
const EVIL = "<img src=x onerror=alert(1)>";

test("strings become text nodes, never markup", () => {
  const el = h("div", { class: "card" }, EVIL, h("b", {}, EVIL));
  assert.equal(el.textContent, EVIL + EVIL);
  assert.ok([...el.walk()].every((n) => ["div", "b"].includes(n.tag) || n.nodeName === "#text"), "no element was created from the string");
});

test("the text prop uses textContent", () => {
  assert.equal(h("p", { text: EVIL }).textContent, EVIL);
});

test("dangerous attributes are ignored: style, inline handlers as strings, unknown names, javascript: links", () => {
  const el = h("a", { style: "x", onclick: "alert(1)", srcdoc: "x", formaction: "x", href: "javascript:alert(1)", id: "ok" });
  assert.deepEqual(el.attributes, { id: "ok" });
  assert.deepEqual(el.listeners, {});
  assert.equal(h("a", { href: "#/alerts" }).attributes.href, "#/alerts");
  assert.equal(h("a", { href: " JavaScript:alert(1)" }).attributes.href, undefined);
  assert.equal(h("a", { href: "data:text/html,x" }).attributes.href, undefined);
});

test("function handlers are attached; booleans and null are skipped; arrays flatten", () => {
  let clicked = 0;
  const el = h("button", { onclick: () => clicked++, disabled: false, title: null }, [["a", null], false, 3]);
  el.dispatch("click");
  assert.equal(clicked, 1);
  assert.equal(el.textContent, "a3");
  assert.equal(h("input", { checked: true }).checked, true);
});

test("svg builder allow-lists attributes", () => {
  const el = svg("circle", { cx: 5, r: 3, onclick: "x", style: "x", fill: "red", "aria-label": "node" });
  assert.deepEqual(el.attributes, { cx: "5", r: "3", fill: "red", "aria-label": "node" });
  assert.equal(el.namespace, "http://www.w3.org/2000/svg");
});

test("render and clear replace children", () => {
  const root = h("div", {}, "old");
  render(root, h("p", {}, "new"));
  assert.equal(root.textContent, "new");
  assert.equal(clear(root).children.length, 0);
});

test("widgets escape hostile data", () => {
  const rows = [{ host: EVIL, n: 1 }];
  const t = table([{ label: "Host", key: "host" }, { label: "N", render: (r) => r.n }], rows, { onRow: () => {} });
  assert.ok(t.textContent.includes(EVIL));
  assert.ok(![...t.walk()].some((n) => n.tag === "img"));
  assert.equal(levelBadge("high").textContent, "HIGH");
  assert.equal(levelBadge(null).textContent, "–");
  assert.equal(simBadge(true).textContent, "SIMULATED");
  assert.equal(simBadge(false).textContent, "REAL");
  assert.ok(emptyState("T", "hint").textContent.includes("hint"));
  assert.ok(stat("A", 5, "n").textContent.includes("5"));
});

test("clickable table rows respond to click and Enter", () => {
  const seen = [];
  const t = table([{ label: "x", key: "x" }], [{ x: 1 }, { x: 2 }], { onRow: (r) => seen.push(r.x) });
  const rows = t.findAll((n) => n.tag === "tr" && n.listeners.click);
  rows[0].dispatch("click");
  rows[1].dispatch("keydown", { key: "Enter" });
  rows[1].dispatch("keydown", { key: "a" });
  assert.deepEqual(seen, [1, 2]);
  assert.ok(rows.every((r) => r instanceof FakeElement && r.attributes.tabindex === "0"));
});
