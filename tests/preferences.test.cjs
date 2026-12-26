const { test } = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");
const prefs = vm.createContext({});
vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "preferences.js"), "utf8"), prefs);

test("each warning switch inherits the previous preference until explicitly changed", () => {
  for (const legacy of [true, false]) {
    const original = prefs.warningPreferences({alerts:legacy});
    assert.equal(original.pageWarnings, legacy);
    assert.equal(original.linkWarnings, legacy);
    assert.equal(original.hoverHints, legacy);
    const split = prefs.warningPreferences({alerts:legacy, linkWarnings:!legacy, hoverHints:!legacy});
    assert.equal(split.pageWarnings, legacy);
    assert.equal(split.linkWarnings, !legacy);
    assert.equal(split.hoverHints, !legacy);
  }
});

test("mute settings normalize host spelling and distinguish sibling hosts", () => {
  assert.equal(prefs.muteKey("Login.Example.Org."), prefs.muteKey("login.example.org"));
  assert.notEqual(prefs.muteKey("login.example.org"), prefs.muteKey("shop.example.org"));
});

test("normalizeStats defaults invalid or missing fields cleanly", () => {
  assert.deepEqual({ ...prefs.normalizeStats(null, "2026-12-25") }, {
    highRiskWarnings: 0,
    clicksPaused: 0,
    overlaysHidden: 0,
    since: "2026-12-25"
  });
  assert.deepEqual({ ...prefs.normalizeStats({
    highRiskWarnings: 3,
    clicksPaused: -2,
    overlaysHidden: "bad",
    since: "2026-11-01"
  }, "2026-12-25") }, {
    highRiskWarnings: 3,
    clicksPaused: 0,
    overlaysHidden: 0,
    since: "2026-11-01"
  });
  assert.equal(prefs.normalizeStats({ since: "not-a-date" }, "2026-12-25").since, "2026-12-25");
});

test("trustKey normalizes hostnames and buildSettingsExport/validateSettingsImport round-trip safely", () => {
  assert.equal(prefs.trustKey("SSO.Example.ORG."), "trustSite:sso.example.org");
  const exported = prefs.buildSettingsExport({
    theme: "dark",
    pageWarnings: false,
    linkWarnings: true,
    hoverHints: false,
    "muteWarnings:Shop.Example.": true,
    "trustSite:portal.example": true,
    stats: { highRiskWarnings: 99 }
  }, ["popup_hosts"]);
  assert.equal(exported.app, "Seryn");
  assert.equal(exported.schema, 1);
  assert.equal(exported.hoverHints, false);
  assert.equal(exported.popup_hosts, true);
  assert.equal(exported.extra_popup, false);
  assert.equal("stats" in exported, false);
  assert.deepEqual([...exported.mutedHosts], ["shop.example"]);
  assert.deepEqual([...exported.trustedHosts], ["portal.example"]);

  const validated = prefs.validateSettingsImport({
    ...exported,
    evilKey: "ignored",
    trustedHosts: ["SSO.Company.Example.", "not a valid host!", "https://url.example/path"]
  });
  assert.equal(validated.error, undefined);
  assert.equal(validated.settings.theme, "dark");
  assert.equal(validated.settings.hoverHints, false);
  assert.deepEqual([...validated.settings.trustedHosts], ["sso.company.example"]);
  assert.equal("evilKey" in validated.settings, false);

  const badHover = prefs.validateSettingsImport({ ...exported, hoverHints: "yes" });
  assert.equal("hoverHints" in badHover.settings, false);

  assert.ok(prefs.validateSettingsImport([]).error);
  assert.ok(prefs.validateSettingsImport({ app: "Other" }).error);
  assert.ok(prefs.validateSettingsImport({ schema: 99 }).error);
});
