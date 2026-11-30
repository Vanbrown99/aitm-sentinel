import test from "node:test";
import assert from "node:assert/strict";
import { analyzeLocal, levenshtein, skeleton } from "../src/lib/localCheck.js";

const check = (pageOrigin, hops = []) => analyzeLocal({ pageOrigin, hops });

test("official sign-in pages are not flagged", () => {
  for (const origin of ["https://login.microsoftonline.com", "https://accounts.google.com", "https://github.com", "https://www.paypal.com"]) {
    assert.equal(check(origin).suspicious, false, origin);
  }
});

test("ordinary sites are not flagged (false-positive guards)", () => {
  for (const origin of ["https://pineapple.com", "https://www.wikipedia.org", "https://applebees.com", "https://stackoverflow.com", "https://example.org"]) {
    assert.equal(check(origin).suspicious, false, origin);
  }
});

test("look-alike, typosquat, keyword and brand-in-subdomain domains are flagged", () => {
  for (const origin of [
    "https://rnicrosoft.com", "https://paypa1.com", "https://paypall.com", "https://githhub.com",
    "https://microsoft-login.example", "https://login.microsoftonline.com.evil-host.example",
  ]) {
    assert.equal(check(origin).suspicious, true, origin);
  }
});

test("bare IPs, punycode, long cross-domain chains and http logins are flagged", () => {
  assert.ok(check("http://203.0.113.9").reasons.some((r) => r.includes("IP address")));
  assert.ok(check("https://xn--microsft-sbh.com").reasons.some((r) => r.includes("punycode")));
  const hops = [{ origin: "https://a.example", kind: "http" }, { origin: "https://b.example", kind: "javascript" }];
  assert.ok(check("https://c.example", hops).reasons.some((r) => r.includes("3 different domains")));
  assert.ok(check("http://secure-login.corp-example.net").reasons.some((r) => r.includes("unencrypted")));
  assert.equal(check("http://localhost:8000").suspicious, false);
});

test("helpers", () => {
  assert.equal(levenshtein("kitten", "sitting"), 3);
  assert.equal(skeleton("paypa1"), skeleton("paypal"));
  assert.equal(skeleton("rnicrosoft"), skeleton("microsoft"));
  assert.equal(skeleton("micrоsoft"), skeleton("microsoft")); // Cyrillic о
});
