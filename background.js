import "./heuristics.js";

const menu = "inspect-address";
const networkLists = ["popup_hosts", "extra_popup"];
const statKeys = new Set(["highRiskWarnings", "clicksPaused", "overlaysHidden"]);
const frameReports = new Map(); // tabId -> Map<frameId, { tabUrl, host, findings }>
const tabTopUrls = new Map(); // tabId -> last known top-level URL
const tabNavEpoch = new Map(); // tabId -> monotonic navigation counter
let networkWrite = Promise.resolve();
let statWrite = Promise.resolve();

function recordStat(key) {
  const next = statWrite.then(async () => {
    const today = new Date().toISOString().slice(0, 10);
    const { stats } = await chrome.storage.local.get("stats");
    const current = stats && typeof stats === "object" ? stats : {};
    const updated = {
      highRiskWarnings: Number.isInteger(current.highRiskWarnings) && current.highRiskWarnings >= 0 ? current.highRiskWarnings : 0,
      clicksPaused: Number.isInteger(current.clicksPaused) && current.clicksPaused >= 0 ? current.clicksPaused : 0,
      overlaysHidden: Number.isInteger(current.overlaysHidden) && current.overlaysHidden >= 0 ? current.overlaysHidden : 0,
      since: typeof current.since === "string" && /^\d{4}-\d{2}-\d{2}$/.test(current.since) ? current.since : today
    };
    updated[key] += 1;
    await chrome.storage.local.set({ stats: updated });
    return updated;
  });
  statWrite = next.catch(() => {});
  return next;
}

function serializeNetworkChange(change) {
  const next = networkWrite.then(change);
  networkWrite = next.catch(() => {});
  return next;
}

// Chrome resets static rulesets to manifest defaults on extension updates.
function restoreNetworkLists() {
  return serializeNetworkChange(async () => {
    const [prefs, enabled] = await Promise.all([
      chrome.storage.local.get(networkLists),
      chrome.declarativeNetRequest.getEnabledRulesets()
    ]);
    const enableRulesetIds = networkLists.filter(id => prefs[id] === true && !enabled.includes(id));
    const disableRulesetIds = networkLists.filter(id => prefs[id] === false && enabled.includes(id));
    if (enableRulesetIds.length || disableRulesetIds.length) {
      await chrome.declarativeNetRequest.updateEnabledRulesets({ enableRulesetIds, disableRulesetIds });
    }
  });
}

chrome.runtime.onStartup.addListener(() => {
  restoreNetworkLists().catch(() => {});
});

chrome.runtime.onInstalled.addListener(() => {
  restoreNetworkLists().catch(() => {});
  chrome.contextMenus.removeAll(() => {
    void chrome.runtime.lastError;
    chrome.contextMenus.create({
      id: menu,
      title: "Inspect link in Seryn",
      contexts: ["link"],
      targetUrlPatterns: ["http://*/*", "https://*/*"]
    }, () => { void chrome.runtime.lastError; });
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== menu || !tab?.id || typeof info.linkUrl !== "string") return;
  let originalUrl, destination;
  try {
    originalUrl = new URL(info.linkUrl);
    destination = linkDestination(info.linkUrl);
  } catch {
    return;
  }
  const { target, wrapper } = destination;
  const result = inspectAddress(target.href);
  if (!result) return;
  if (target.href !== originalUrl.href) result.wrapper = wrapper;
  const key = "link-" + tab.id;
  try {
    await chrome.storage.session.set({ [key]: { result, time: Date.now() } });
  } catch {
    return;
  }
  try {
    await chrome.action.openPopup({ windowId: tab.windowId });
  } catch {
    /* Accessible from the toolbar as well. */
  }
});

chrome.tabs.onRemoved.addListener(id => {
  frameReports.delete(id);
  tabTopUrls.delete(id);
  tabNavEpoch.delete(id);
  chrome.storage.session.remove("link-" + id).catch(() => {});
  chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [id] }).catch(() => {});
});

chrome.tabs.onUpdated.addListener((id, change) => {
  if (change.url) {
    const prev = tabTopUrls.get(id);
    tabTopUrls.set(id, change.url);
    if (prev && prev !== change.url) {
      frameReports.delete(id);
      tabNavEpoch.set(id, (tabNavEpoch.get(id) || 0) + 1);
    }
  }
  if (change.status === "loading") {
    frameReports.delete(id);
    tabNavEpoch.set(id, (tabNavEpoch.get(id) || 0) + 1);
  }
});

async function evaluateFrameSignal(msg) {
  const host = typeof msg.host === "string" ? msg.host.toLowerCase().replace(/\.$/, "") : "";
  if (!host || host.length > 255) return null;
  const findings = [];
  if (msg.insecurePage) {
    findings.push({
      id: "frame-password-http",
      area: "Page",
      level: 2,
      detail: "An embedded frame (" + host + ") requests sign-in details over unencrypted HTTP."
    });
  }
  if (msg.insecureAction) {
    findings.push({
      id: "frame-password-target-http",
      area: "Page",
      level: 2,
      detail: "An embedded sign-in form (" + host + ") submits credentials over unencrypted HTTP."
    });
  }
  if (msg.getCredential) {
    findings.push({
      id: "frame-password-in-url",
      area: "Page",
      level: 2,
      detail: "An embedded sign-in form (" + host + ") uses GET and can expose credentials in the URL."
    });
  }
  if (msg.impersonatedBrand) {
    findings.push({
      id: "frame-brand-password",
      area: "Page",
      level: 2,
      detail: "An embedded frame (" + host + ") asks for " + msg.impersonatedBrand + " credentials outside its recognized domains."
    });
  }
  const embedded = embeddedBrandDomain(host);
  if (embedded) {
    findings.push({
      id: "frame-brand-in-host",
      area: "Page",
      level: msg.hasPassword ? 2 : 1,
      detail: "An embedded sign-in frame uses " + host + ", outside " + embedded + "."
    });
  }
  const lookalike = lookalikeBrand(host);
  if (lookalike) {
    findings.push({
      id: "frame-lookalike-host",
      area: "Page",
      level: lookalike.kind === "homograph" || msg.hasPassword ? 2 : 1,
      detail: "An embedded sign-in frame (" + host + ") closely resembles " + lookalike.target + "."
    });
  }
  const rep = await reputation([host]).catch(() => null);
  if (rep?.matches?.length) {
    findings.push({
      id: "frame-listed-host",
      area: "Reputation",
      level: 2,
      detail: "An embedded sign-in frame (" + host + ") matches HaGeZi’s Fake domain list."
    });
  }
  return findings.length ? { host, findings } : null;
}

chrome.runtime.onMessage.addListener((message, sender) => {
  if (sender.id !== chrome.runtime.id || !sender.tab?.id || !sender.frameId || sender.frameId === 0) return;
  const tabId = sender.tab.id;
  const frameId = sender.frameId;
  const originTabUrl = sender.tab.url || "";
  if (originTabUrl) tabTopUrls.set(tabId, originTabUrl);
  if (message?.type === "frame-clear") {
    const map = frameReports.get(tabId);
    if (map) {
      map.delete(frameId);
      if (!map.size) frameReports.delete(tabId);
    }
    return;
  }
  if (message?.type !== "frame-signal") return;
  const epoch = tabNavEpoch.get(tabId) || 0;
  evaluateFrameSignal(message).then(async report => {
    if ((tabNavEpoch.get(tabId) || 0) !== epoch) return;
    const latestUrl = tabTopUrls.get(tabId);
    if (originTabUrl && latestUrl && latestUrl !== originTabUrl) return;
    if (!report) {
      const map = frameReports.get(tabId);
      if (map) {
        map.delete(frameId);
        if (!map.size) frameReports.delete(tabId);
      }
      return;
    }
    let map = frameReports.get(tabId);
    if (!map) {
      map = new Map();
      frameReports.set(tabId, map);
    }
    map.set(frameId, { ...report, tabUrl: originTabUrl });
    if (report.findings.some(f => f.level === 2)) {
      const tabHost = (() => {
        try { return new URL(originTabUrl).hostname.toLowerCase().replace(/\.$/, ""); }
        catch { return ""; }
      })();
      const muteKeyName = tabHost ? "muteWarnings:" + tabHost : "";
      const trustKeyName = tabHost ? "trustSite:" + tabHost : "";
      const keys = ["alerts", "pageWarnings"];
      if (muteKeyName) keys.push(muteKeyName, trustKeyName);
      const prefs = await chrome.storage.local.get(keys).catch(() => ({}));
      const warningsOn = prefs.pageWarnings ?? prefs.alerts ?? true;
      const muted = muteKeyName && prefs[muteKeyName] === true;
      const trusted = trustKeyName && prefs[trustKeyName] === true;
      if (warningsOn && !muted && !trusted) {
        chrome.action.setBadgeBackgroundColor({ tabId, color: "#b42318" }).catch(() => {});
        chrome.action.setBadgeText({ tabId, text: "!" }).catch(() => {});
      }
    }
  }).catch(() => {});
});

chrome.runtime.onMessage.addListener((message, sender) => {
  if (message?.type !== "badge" || sender.id !== chrome.runtime.id || sender.frameId !== 0 || !sender.tab?.id) return;
  const tabId = sender.tab.id;
  chrome.action.setBadgeBackgroundColor({ tabId, color: "#b42318" }).catch(() => {});
  chrome.action.setBadgeText({ tabId, text: message.risky ? "!" : "" }).catch(() => {});
});

chrome.runtime.onMessage.addListener((message, sender) => {
  if (message?.type !== "stat" || sender.id !== chrome.runtime.id || !statKeys.has(message.key)) return;
  recordStat(message.key).catch(() => {});
});

let fakeDomains;
async function reputation(hosts) {
  if (!fakeDomains) {
    fakeDomains = fetch(chrome.runtime.getURL("data/fake-onlydomains.txt"))
      .then(response => {
        if (!response.ok) throw new Error("Domain data unavailable");
        return response.text();
      })
      .then(text => {
        const domains = new Set(text.split(/\r?\n/).filter(line => line && !line.startsWith("#")));
        if (!domains.size) throw new Error("Empty reputation list");
        return { domains, updated: text.match(/^# Last modified: (.+)$/m)?.[1]?.trim() };
      })
      .catch(error => {
        fakeDomains = undefined;
        throw error;
      });
  }
  const { domains, updated } = await fakeDomains;
  const matches = hosts.filter(host => {
    let candidate = host.toLowerCase().replace(/\.$/, "");
    while (candidate.includes(".")) {
      if (domains.has(candidate)) return true;
      candidate = candidate.slice(candidate.indexOf(".") + 1);
    }
    return false;
  });
  return { matches, updated, domainCount: domains.size };
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (message?.type !== "reputation" || sender.id !== chrome.runtime.id) return;
  if (!Array.isArray(message.hosts) || message.hosts.length > 65 ||
      !message.hosts.every(host => typeof host === "string" && host.length > 0 && host.length <= 255)) return;
  reputation(message.hosts).then(reply, () => reply({ error: true }));
  return true;
});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.url !== chrome.runtime.getURL("popup.html")) return;
  if (msg?.type === "frame-findings" && Number.isInteger(msg.tabId)) {
    const map = frameReports.get(msg.tabId);
    const activeUrl = typeof msg.tabUrl === "string" ? msg.tabUrl : "";
    const entries = map ? Array.from(map.values()).filter(e => !activeUrl || !e.tabUrl || e.tabUrl === activeUrl) : [];
    const findings = entries.flatMap(entry => entry.findings);
    reply({ findings, frameCount: entries.length });
    return;
  }
  if (msg?.type === "network-lists") {
    restoreNetworkLists()
      .then(() => chrome.declarativeNetRequest.getEnabledRulesets())
      .then(reply, () => reply(null));
    return true;
  }
  if (msg?.type !== "set-network-list" || !networkLists.includes(msg.ruleset) ||
      typeof msg.enabled !== "boolean") return;
  serializeNetworkChange(async () => {
    const { ruleset, enabled } = msg;
    const dnr = chrome.declarativeNetRequest;
    const previous = (await dnr.getEnabledRulesets()).includes(ruleset);
    const apply = value => dnr.updateEnabledRulesets(
      value ? { enableRulesetIds: [ruleset] } : { disableRulesetIds: [ruleset] }
    );
    await apply(enabled);
    try {
      await chrome.storage.local.set({ [ruleset]: enabled });
    } catch (error) {
      await apply(previous);
      throw error;
    }
  }).then(() => reply({ saved: true }), () => reply({ saved: false }));
  return true;
});
