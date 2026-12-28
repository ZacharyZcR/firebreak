import { test } from "node:test";
import assert from "node:assert/strict";
import {
  initialBind,
  listenerHost,
  modeView,
  webTarget,
} from "../src/community/mode.ts";

function snapshot(mode, plan) {
  return { edge: { policy: { site: mode ? "example.test" : "", mode } }, plan };
}

test("first visit has no implicit gateway, setup links only select a view", () => {
  const s = snapshot("");
  assert.deepEqual(modeView(s, "site"), {
    live: undefined,
    selected: undefined,
  });
  for (const tab of ["waf", "manual", "nginx"]) {
    assert.deepEqual(modeView(s, "site/" + tab), {
      live: undefined,
      selected: "waf",
    });
  }
  assert.deepEqual(modeView(s, "site/honeypot"), {
    live: undefined,
    selected: "honeypot",
  });
});

test("previewing the other mode keeps the running marker and routes intact", () => {
  for (const live of ["waf", "honeypot"]) {
    const s = snapshot(live);
    const other = live === "waf" ? "honeypot" : "waf";
    assert.deepEqual(modeView(s, "site/" + other), { live, selected: other });
    for (const route of ["site", "site/modes", "trap/deploy", "analysis"]) {
      assert.deepEqual(modeView(s, route), { live, selected: live });
    }
  }
});

test("only active Nginx plans count as running protection", () => {
  for (const state of ["prepared", "checked", "recovery_required", "active"]) {
    const s = snapshot("", { state });
    assert.equal(
      modeView(s, "site").live,
      state === "active" ? "waf" : undefined,
    );
    assert.equal(modeView(s, "site/honeypot").selected, "honeypot");
  }
});

test("unconfigured honeypot uses an explicit host, never a wildcard", () => {
  for (const [listen, host] of [
    ["0.0.0.0:8080", "127.0.0.1"],
    [":8080", "127.0.0.1"],
    ["[::]:8080", "::1"],
    ["[2001:db8::1]:8080", "2001:db8::1"],
    ["192.0.2.20:8080", "192.0.2.20"],
  ])
    assert.equal(listenerHost(listen), host);
});

test("Web URLs point to the listener, never the WAF site or the wildcard", () => {
  assert.equal(webTarget("127.0.0.1:5484").url, "http://127.0.0.1:5484/");
  assert.equal(webTarget("[::]:8080").url, "http://[::1]:8080/");
  assert.equal(webTarget("0.0.0.0:80").url, "http://127.0.0.1/");
  assert.equal(webTarget("192.0.2.4:9010").url, "http://192.0.2.4:9010/");
  assert.equal(webTarget("127.0.0.1:8080", true).direct, false);
});
test("new traps default to IPv4 wildcard while running traps keep their scope", () => {
  const s = { ...snapshot("honeypot"), listen: "127.0.0.1:5000" };
  assert.equal(initialBind(s), "127.0.0.1");
  assert.equal(initialBind({ ...s, listen: "[::1]:8000" }), "");
  assert.equal(initialBind({ ...s, listen: "0.0.0.0:5000" }), "0.0.0.0");
  assert.equal(initialBind({ ...s, ...snapshot("") }), "0.0.0.0");
  assert.equal(initialBind({ ...s, ...snapshot("waf"), localProxy: true }), "");
});
