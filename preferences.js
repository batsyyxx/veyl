// Both new controls inherit the old combined preference until individually set.
function warningPreferences(values) {
  const fallback = values.alerts ?? true;
  return {
    pageWarnings: values.pageWarnings ?? fallback,
    linkWarnings: values.linkWarnings ?? fallback,
    hoverHints: values.hoverHints ?? fallback
  };
}

function normalizeHost(host) {
  if (typeof host !== "string") return null;
  const clean = host.trim().toLowerCase().replace(/\.$/, "");
  if (!clean || clean.length > 253) return null;
  if (/^localhost$/i.test(clean) || /^\[[0-9a-f:]+\]$/.test(clean)) return clean;
  if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(clean)) return clean;
  return null;
}

function muteKey(host) {
  return "muteWarnings:" + host.toLowerCase().replace(/\.$/, "");
}

function trustKey(host) {
  return "trustSite:" + host.toLowerCase().replace(/\.$/, "");
}

const STAT_KEYS = ["highRiskWarnings", "clicksPaused", "overlaysHidden"];

function normalizeStats(raw, today = new Date().toISOString().slice(0, 10)) {
  const src = raw && typeof raw === "object" ? raw : {};
  return {
    highRiskWarnings: Number.isInteger(src.highRiskWarnings) && src.highRiskWarnings >= 0 ? src.highRiskWarnings : 0,
    clicksPaused: Number.isInteger(src.clicksPaused) && src.clicksPaused >= 0 ? src.clicksPaused : 0,
    overlaysHidden: Number.isInteger(src.overlaysHidden) && src.overlaysHidden >= 0 ? src.overlaysHidden : 0,
    since: typeof src.since === "string" && /^\d{4}-\d{2}-\d{2}$/.test(src.since) ? src.since : today
  };
}

function buildSettingsExport(storageValues, enabledRulesets = []) {
  const prefs = warningPreferences(storageValues || {});
  const theme = ["system", "light", "dark"].includes(storageValues?.theme) ? storageValues.theme : "system";
  const mutedHosts = Object.keys(storageValues || {})
    .filter(k => k.startsWith("muteWarnings:") && storageValues[k] === true)
    .map(k => normalizeHost(k.slice("muteWarnings:".length)))
    .filter(Boolean)
    .sort();
  const trustedHosts = Object.keys(storageValues || {})
    .filter(k => k.startsWith("trustSite:") && storageValues[k] === true)
    .map(k => normalizeHost(k.slice("trustSite:".length)))
    .filter(Boolean)
    .sort();
  return {
    app: "Seryn",
    schema: 1,
    theme,
    pageWarnings: prefs.pageWarnings,
    linkWarnings: prefs.linkWarnings,
    hoverHints: prefs.hoverHints,
    popup_hosts: typeof storageValues?.popup_hosts === "boolean"
      ? storageValues.popup_hosts
      : enabledRulesets.includes("popup_hosts"),
    extra_popup: typeof storageValues?.extra_popup === "boolean"
      ? storageValues.extra_popup
      : enabledRulesets.includes("extra_popup"),
    mutedHosts,
    trustedHosts
  };
}

function validateSettingsImport(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { error: "Settings file must contain a JSON object." };
  }
  if (raw.app !== undefined && raw.app !== "Seryn") {
    return { error: "This file is not a Seryn settings export." };
  }
  if (raw.schema !== undefined && raw.schema !== 1) {
    return { error: "Unsupported settings schema version." };
  }
  const cleanHosts = arr => {
    if (!Array.isArray(arr)) return [];
    const seen = new Set();
    for (const item of arr.slice(0, 500)) {
      const h = normalizeHost(item);
      if (h) seen.add(h);
    }
    return [...seen].sort();
  };
  const out = {};
  if (["system", "light", "dark"].includes(raw.theme)) out.theme = raw.theme;
  if (typeof raw.pageWarnings === "boolean") out.pageWarnings = raw.pageWarnings;
  if (typeof raw.linkWarnings === "boolean") out.linkWarnings = raw.linkWarnings;
  if (typeof raw.hoverHints === "boolean") out.hoverHints = raw.hoverHints;
  if (typeof raw.popup_hosts === "boolean") out.popup_hosts = raw.popup_hosts;
  if (typeof raw.extra_popup === "boolean") out.extra_popup = raw.extra_popup;
  out.mutedHosts = cleanHosts(raw.mutedHosts);
  out.trustedHosts = cleanHosts(raw.trustedHosts);
  return { settings: out };
}
