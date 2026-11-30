import test from "node:test";
import assert from "node:assert/strict";
import { hostOf, isIpHost, registrableDomain, toOrigin } from "../src/lib/origin.js";
import { MAX_HOPS, newChain, onBeforeNavigate, onCommitted, snapshot } from "../src/lib/chain.js";

test("toOrigin drops path, query, fragment, credentials and default port", () => {
  assert.equal(toOrigin("https://Login.Example.com/oauth?code=SECRET&token=abc#frag"), "https://login.example.com");
  assert.equal(toOrigin("https://user:pass@example.com:443/x"), "https://example.com");
  assert.equal(toOrigin("http://example.com:8080/x"), "http://example.com:8080");
  assert.equal(toOrigin("https://[::1]:8443/x"), "https://[::1]:8443");
});

test("toOrigin converts unicode hosts to punycode", () => {
  assert.equal(toOrigin("https://microsоft.com/"), "https://xn--microsft-sbh.com"); // Cyrillic о; value produced by Node's IDNA
});

test("toOrigin rejects everything that is not http(s)", () => {
  for (const url of ["chrome://settings", "file:///C:/x", "data:text/html,hi", "javascript:alert(1)", "about:blank", "not a url", "", "chrome-extension://abc/warning.html"]) {
    assert.equal(toOrigin(url), null, url);
  }
});

test("registrableDomain and helpers", () => {
  assert.equal(registrableDomain("login.evil.example.com"), "example.com");
  assert.equal(registrableDomain("a.b.example.co.uk"), "example.co.uk");
  assert.equal(registrableDomain("192.168.0.1"), "192.168.0.1");
  assert.equal(hostOf("https://a.example.com:8443"), "a.example.com");
  assert.ok(isIpHost("10.0.0.1") && isIpHost("[::1]") && !isIpHost("example.com"));
});

test("a normal navigation starts a fresh chain", () => {
  let chain = onCommitted(newChain(), { url: "https://a.example/page", transitionQualifiers: [] });
  chain = onCommitted(chain, { url: "https://b.example/", transitionQualifiers: [] });
  assert.deepEqual(snapshot(chain), { pageOrigin: "https://b.example", hops: [] });
});

test("server redirect: the requested origin becomes a hop", () => {
  let chain = onBeforeNavigate(newChain(), { url: "https://short.example/abc?x=1" });
  chain = onCommitted(chain, { url: "https://login.target.example/signin", transitionQualifiers: ["server_redirect"] });
  assert.deepEqual(snapshot(chain), {
    pageOrigin: "https://login.target.example",
    hops: [{ origin: "https://short.example", kind: "http" }],
  });
});

test("client redirects accumulate across commits, in order", () => {
  let chain = onCommitted(newChain(), { url: "https://a.example/", transitionQualifiers: [] });
  chain = onCommitted(onBeforeNavigate(chain, { url: "https://b.example/" }), { url: "https://b.example/", transitionQualifiers: ["client_redirect"] });
  chain = onCommitted(onBeforeNavigate(chain, { url: "https://c.example/" }), { url: "https://c.example/", transitionQualifiers: ["client_redirect"] });
  const snap = snapshot(chain);
  assert.equal(snap.pageOrigin, "https://c.example");
  assert.deepEqual(snap.hops, [{ origin: "https://a.example", kind: "javascript" }, { origin: "https://b.example", kind: "javascript" }]);
});

test("a user-initiated navigation after a redirect chain resets it", () => {
  let chain = onBeforeNavigate(newChain(), { url: "https://short.example/" });
  chain = onCommitted(chain, { url: "https://t.example/", transitionQualifiers: ["server_redirect"] });
  chain = onCommitted(chain, { url: "https://fresh.example/", transitionQualifiers: [] });
  assert.deepEqual(snapshot(chain).hops, []);
});

test("same-origin redirects (e.g. path changes) add no hop; chain is capped", () => {
  let chain = onBeforeNavigate(newChain(), { url: "https://same.example/a" });
  chain = onCommitted(chain, { url: "https://same.example/b", transitionQualifiers: ["server_redirect"] });
  assert.deepEqual(snapshot(chain).hops, []);

  chain = onCommitted(newChain(), { url: "https://start.example/", transitionQualifiers: [] });
  for (let i = 0; i < 40; i++) {
    const url = `https://h${i}.example/`;
    chain = onCommitted(onBeforeNavigate(chain, { url }), { url, transitionQualifiers: ["client_redirect"] });
  }
  assert.equal(snapshot(chain).hops.length, MAX_HOPS);
});

test("non-http commits (e.g. the warning page) reset the chain", () => {
  const chain = onCommitted(newChain(), { url: "chrome-extension://abc/src/warning.html", transitionQualifiers: [] });
  assert.equal(snapshot(chain).pageOrigin, null);
});

test("snapshot returns copies, not references to the state", () => {
  const chain = { current: "https://a.example", hops: [{ origin: "https://h.example", kind: "http" }], pendingStart: null };
  snapshot(chain).hops[0].origin = "tampered";
  assert.equal(chain.hops[0].origin, "https://h.example");
});
