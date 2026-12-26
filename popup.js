const $ = id => document.getElementById(id);
let tab, link, ticket = 0;
let evidenceSignature;
let exitDocument;
let blockHistory;
let currentReport;
let currentShareSummary = "";
const networkControls = { "blocker": "popup_hosts", "extra-blocker": "extra_popup" };
const pauseRule = tabId => ({
  id: tabId,
  priority: 100,
  action: { type: "allow" },
  condition: { tabIds: [tabId], resourceTypes: ["script", "sub_frame", "main_frame"] }
});

const areas = ["Address", "Page", "Pop-ups", "Reputation"];
const labels = ["Link address", "Page signals", "Deceptive pop-ups", "Domain reputation"];
const categoryIcons = [
  // Link address
  '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.5.5l2.5-2.5a5 5 0 0 0-7-7l-1.5 1.5"/><path d="M14 11a5 5 0 0 0-7.5-.5L4 13a5 5 0 0 0 7 7l1.5-1.5"/></svg>',
  // Page signals
  '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.5-3 8.4-7 10-4-1.6-7-5.5-7-10V6l7-3z"/></svg>',
  // Deceptive pop-ups
  '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 9h18M9 14l4 4m0-4l-4 4"/></svg>',
  // Domain reputation
  '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/></svg>'
];

const verdictIcons = {
  0: '<path d="M12 3l7 3v5c0 4.5-3 8.4-7 10-4-1.6-7-5.5-7-10V6l7-3z"/><path d="M9 12l2 2 4-4"/>',
  1: '<path d="M12 3L2 20h20L12 3z"/><path d="M12 9v5M12 17h.01"/>',
  2: '<path d="M12 3l7 3v5c0 4.5-3 8.4-7 10-4-1.6-7-5.5-7-10V6l7-3z"/><path d="M12 8v5M12 16h.01"/>',
  unknown: '<circle cx="12" cy="12" r="9"/><path d="M12 8v4l2.5 2"/>'
};

let attachingScanner;
async function requestPageScan(action) {
  const send = () => chrome.tabs.sendMessage(tab.id, { type: action }, { frameId: 0 });
  try { return await send(); }
  catch (error) {
    if (!/Receiving end does not exist/i.test(error.message) || !/^https?:/i.test(tab.url || "")) throw error;
    const files = chrome.runtime.getManifest().content_scripts[0].js;
    if (!attachingScanner) {
      attachingScanner = chrome.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, files })
        .then(watchPage)
        .finally(() => { attachingScanner = undefined; });
    }
    await attachingScanner;
    return send();
  }
}

const timeFormat = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit", second: "2-digit" });
function renderScanDetails(result, pageNote) {
  const label = !result ? "Page unavailable" : !result.reputation ? "Partial check" : result.page ? "Page checked" : "Address checked";
  $("scan-label").textContent = label;
  $("scan-details").setAttribute("aria-label", label + ". Open scan details");
  $("scan-coverage").textContent = result?.page
    ? "Checked the top-level page, embedded credential frames, forms, meta redirects, and up to 512 links (body content first, up to 64 unique hosts)."
    : pageNote;
  const time = $("scan-time");
  time.hidden = !result;
  if (result) {
    const checked = new Date();
    time.dateTime = checked.toISOString();
    time.textContent = timeFormat.format(checked);
  } else {
    time.removeAttribute("datetime");
    time.textContent = "";
  }
  $("scan-list").textContent = !result ? "No hostname to check." : !result.reputation
    ? "The bundled domain list was unavailable for this scan."
    : "Compared with " + (result.domainCount ? result.domainCount.toLocaleString() + " domains in " : "") +
      "HaGeZi’s Fake list." + (result.listUpdated ? " List updated " + result.listUpdated + "." : "");
}

$("build").textContent = "Seryn " + chrome.runtime.getManifest().version;
$("scan-details").onclick = () => $("scan-sheet").showModal();
$("sheet-close").onclick = () => $("scan-sheet").close();

async function matchCounts(navigationStart) {
  const matches = await chrome.declarativeNetRequest.getMatchedRules({
    tabId: tab.id, minTimeStamp: navigationStart
  });
  const blocked = { base: 0, extra: 0 };
  for (const { rule } of matches.rulesMatchedInfo) {
    if (rule.rulesetId === "popup_hosts") blocked.base++;
    if (rule.rulesetId === "extra_popup") blocked.extra++;
  }
  return blocked;
}

function updateHeaderPill(paused, enabledCount) {
  const pill = $("shield-pill");
  if (paused) {
    pill.textContent = "Paused";
    pill.dataset.state = "paused";
  } else if (!enabledCount) {
    pill.textContent = "Shield off";
    pill.dataset.state = "off";
  } else {
    pill.textContent = "Active";
    pill.dataset.state = "on";
  }
}

async function refresh(action = "scan", completedScan) {
  const generation = ++ticket;
  let result;
  let pageNote = link
    ? "Inspect the destination after opening it to check its page content."
    : "Chrome restricts inspection on this page.";
  try {
    if (link) result = link;
    else result = completedScan ?? await requestPageScan(action);
  } catch (error) {
    result = inspectAddress(tab?.url);
    if (result && !["chromewebstore.google.com", "chrome.google.com"].includes(result.host)) {
      pageNote = /permission|cannot access/i.test(error.message)
        ? "Chrome denied page inspection. Check this extension’s site access in Chrome, then scan again."
        : "The page scanner did not respond. Wait for the page to load, then scan again.";
    }
  }
  if (result && result.reputation === undefined) {
    const response = await chrome.runtime.sendMessage({ type: "reputation", hosts: [result.host] }).catch(() => null);
    result = applyReputation(structuredClone(result), response);
  }
  if (!link && result?.page && tab?.id) {
    const frameReply = await chrome.runtime.sendMessage({ type: "frame-findings", tabId: tab.id, tabUrl: tab.url || "" }).catch(() => null);
    if (frameReply?.findings?.length) {
      result = structuredClone(result);
      result.findings = [...result.findings, ...frameReply.findings];
      result.level = Math.max(result.level, ...frameReply.findings.map(f => f.level));
    }
  }
  let blocked;
  if (result?.navigationStart && tab?.id) {
    // Rapid page mutations can exceed Chrome's match-history query quota.
    const now = Date.now();
    if (completedScan && blockHistory?.document === result.navigationStart && now - blockHistory.at < 10000) {
      blocked = blockHistory.count;
    } else {
      try {
        blocked = await matchCounts(result.navigationStart);
      } catch { /* Match history can be restricted even when scanning works. */ }
      if (generation === ticket) blockHistory = { document: result.navigationStart, at: now, count: blocked };
    }
  }
  if (generation !== ticket) return;

  renderScanDetails(result, pageNote);

  const telemetry = $("telemetry");
  const summary = $("summary");
  if (result?.page) {
    telemetry.hidden = false;
    $("stat-links").textContent = String(result.linksChecked);
    $("stat-forms").textContent = String(result.formsChecked);
    $("stat-blocked").textContent = blocked === undefined ? "—" : String(blocked.base + blocked.extra);
    summary.className = "sr-note compact";
    summary.textContent = result.linksChecked + (result.linksChecked === 1 ? " link" : " links") + " sampled · " +
      result.formsChecked + (result.formsChecked === 1 ? " form" : " forms") + " inspected" +
      (blocked === undefined ? "" : " · " + (blocked.base + blocked.extra) + " requests blocked");
  } else {
    telemetry.hidden = true;
    summary.className = "sr-note";
    summary.textContent = result?.wrapper ? "Embedded destination via " + result.wrapper
      : result ? "Address-only inspection" : "Page unavailable";
  }

  const proto = $("protocol-chip");
  if (result?.protocol) {
    proto.hidden = false;
    proto.dataset.proto = result.protocol;
    proto.textContent = result.protocol.toUpperCase();
  } else {
    proto.hidden = true;
  }

  $("network-detail").textContent = !result?.page ? "Available for an inspected page." : !blocked
    ? "Chrome did not provide match history for this page."
    : "Since this page loaded, Chrome recorded " + blocked.base + " HaGeZi pop-up list matches and " +
      blocked.extra + " extra AdGuard list matches. These rules block requests to listed domains.";

  const activity = result?.activity;
  $("activity").hidden = !activity;
  if (activity) {
    $("activity-count").textContent = activity.automatic + (activity.automatic === 1 ? " auto" : " auto");
    $("activity-last").textContent = activity.lastAutomatic
      ? activity.lastReason + " · " + timeFormat.format(new Date(activity.lastAutomatic))
      : "Waiting for the first automatic check";
    $("activity-toolbar").textContent = String(activity.toolbar);
    $("activity-hosts").textContent = result.hostsCompared === null ? "Lookup unavailable" : String(result.hostsCompared);
    $("activity-paused").textContent = String(activity.paused);
  }

  const host = !link && result?.page ? result.host : undefined;
  if (host !== preferenceHost) {
    preferenceHost = host;
    $("site-option").hidden = true;
    $("trust-option").hidden = true;
    syncWarningControls();
  }
  const isTrustedHost = host ? (await chrome.storage.local.get(trustKey(host)))[trustKey(host)] === true : false;

  $("scope").textContent = link ? "SELECTED LINK" : "CURRENT WEBSITE";
  $("host").textContent = result?.host || "Unavailable page";
  const level = result?.level ?? "unknown";
  exitDocument = !link && result?.page && level === 2 && !isTrustedHost ? result.navigationStart : undefined;
  $("leave-page").hidden = exitDocument === undefined;
  $("hero").dataset.level = isTrustedHost ? "trusted" : level;
  $("verdict-icon").innerHTML = verdictIcons[isTrustedHost ? 0 : level] ?? verdictIcons.unknown;
  $("verdict").textContent = !result ? "Unable to inspect"
    : isTrustedHost ? "Trusted site"
    : level === 2 ? "High risk"
    : level === 1 ? "Use caution"
    : !result.reputation ? "Limited checks"
    : result.page ? "No warning signs"
    : "Address checked";
  $("advice").textContent = !result ? "Open an HTTP or HTTPS website to inspect it."
    : isTrustedHost ? "Warnings are suppressed because you trusted this host. Findings stay visible below."
    : level === 2 ? (link ? "Avoid opening this link." : "Leave this page before sharing personal details.")
    : level === 1 ? "Review the findings below before continuing."
    : !result.reputation ? "Domain reputation could not be checked. See scan details."
    : result.page ? "No configured risk signals were detected."
    : pageNote;

  const findings = result?.findings || [];
  currentReport = findings.length ? [
    chrome.runtime.getManifest().name + " " + chrome.runtime.getManifest().version,
    "Review requested for " + (result.page ? "page inspection" : "address inspection"),
    "Verdict: " + $("verdict").textContent,
    "Checks: " + [...new Set(findings.map(f => f.id || "unknown-check"))].sort().join(", "),
    "Domain list: " + (result.listUpdated || "unavailable")
  ].join("\n") : "";
  $("report-open").hidden = !currentReport;
  if (result) {
    const protoLabel = result.protocol ? " (" + result.protocol.toUpperCase() + ")" : "";
    const lines = [
      "Seryn check · " + result.host + protoLabel,
      "Verdict: " + $("verdict").textContent + " (" + findings.length + (findings.length === 1 ? " finding)" : " findings)")
    ];
    for (const f of findings.slice(0, 5)) lines.push("- " + f.area + ": " + f.detail);
    lines.push("Checked locally with Seryn " + chrome.runtime.getManifest().version);
    currentShareSummary = lines.join("\n");
  } else {
    currentShareSummary = "";
  }
  $("copy-summary").hidden = !currentShareSummary;
  $("count").textContent = result ? findings.length + (findings.length === 1 ? " finding" : " findings") : "";
  $("current").hidden = !link;

  // Preserve expanded evidence and keyboard focus when only the scan time or counts change.
  const signature = JSON.stringify([Boolean(link), result?.host, result?.page,
    result?.reputation, result?.hidden, isTrustedHost, findings, pageNote]);
  if (signature === evidenceSignature) return;
  evidenceSignature = signature;

  $("checks").replaceChildren();
  areas.forEach((area, index) => {
    const items = findings.filter(item => item.area === area);
    const checked = result && (index === 3 ? result.reputation : index === 0 || result.page);
    const row = document.createElement("details");
    const title = document.createElement("summary");
    const icon = document.createElement("span");
    icon.className = "cat-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.innerHTML = categoryIcons[index];
    const labelSpan = document.createElement("span");
    labelSpan.className = "cat-label";
    labelSpan.textContent = labels[index];
    const state = document.createElement("small");
    const isHigh = items.some(item => item.level === 2);
    state.textContent = checked ? (items.length ? (isHigh ? "High risk" : "Caution") : "Clear") : "Unchecked";
    state.dataset.status = items.length ? "review" : checked ? "clear" : "unknown";
    if (isHigh) state.dataset.severity = "high";
    title.append(icon, labelSpan, state);
    row.append(title);

    const notes = items.length ? items.map(i => i.detail) : [checked ? [
      "No configured address warnings.",
      "No matching impersonation or sensitive-form signals.",
      "No matching fake support overlays.",
      "No sampled hostname matches the bundled HaGeZi Fake list."
    ][index] : index === 3 && result
      ? "The packaged reputation list could not be read. Retry the scan."
      : pageNote];
    for (const note of notes) {
      const p = document.createElement("p");
      p.textContent = note;
      row.append(p);
    }
    if (index === 2 && (items.length || result?.hidden)) {
      const button = document.createElement("button");
      button.textContent = result.hidden ? "Restore hidden overlay" : "Hide deceptive overlay";
      button.onclick = () => refresh(result.hidden ? "restore" : "hide");
      row.append(button);
    }
    row.open = items.length > 0 || Boolean(index === 2 && result?.hidden);
    $("checks").append(row);
  });
}

let connection;
function watchPage() {
  if (connection) connection.disconnect();
  connection = chrome.tabs.connect(tab.id, { name: "live-inspection", frameId: 0 });
  connection.onMessage.addListener(message => {
    if (!link && message.type === "changed" && message.result) refresh("scan", message.result);
  });
  connection.onDisconnect.addListener(() => { void chrome.runtime.lastError; });
}

chrome.tabs.onUpdated.addListener(async (id, change) => {
  if (id !== tab?.id || link || change.status !== "complete") return;
  tab = await chrome.tabs.get(id);
  watchPage();
  await refresh();
});

let preferenceHost;
let preferenceRead = 0;
async function syncWarningControls() {
  const revision = ++preferenceRead;
  const host = preferenceHost;
  const keys = ["alerts", "pageWarnings", "linkWarnings", "hoverHints"];
  if (host) keys.push(muteKey(host), trustKey(host));
  const values = await chrome.storage.local.get(keys);
  if (revision !== preferenceRead) return;
  const prefs = warningPreferences(values);
  $("alerts").checked = prefs.pageWarnings;
  $("link-warnings").checked = prefs.linkWarnings;
  $("hover-hints").checked = prefs.hoverHints;
  $("site-option").hidden = !host;
  $("trust-option").hidden = !host;
  if (host) {
    $("site-name").textContent = host + " · Scans and network blocking stay active.";
    $("site-mute").checked = values[muteKey(host)] === true;
    $("trust-name").textContent = host + " · Allowlist host and suppress warnings.";
    $("site-trust").checked = values[trustKey(host)] === true;
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  syncWarningControls();
  if ("stats" in changes) renderStats(changes.stats.newValue);
  if (preferenceHost && trustKey(preferenceHost) in changes && !link) refresh("status");
  if (!$("preferences").hidden) {
    const keys = Object.keys(changes);
    if (keys.some(key => key.startsWith("muteWarnings:") || key.startsWith("trustSite:"))) {
      renderMutedSites();
      renderTrustedSites();
    }
  }
});

function renderStats(raw) {
  const stats = normalizeStats(raw);
  $("stats-warnings").textContent = String(stats.highRiskWarnings);
  $("stats-clicks").textContent = String(stats.clicksPaused);
  $("stats-overlays").textContent = String(stats.overlaysHidden);
  $("stats-since").textContent = "Since " + stats.since + " · no URLs saved";
}

async function loadStats() {
  const { stats } = await chrome.storage.local.get("stats");
  renderStats(stats);
}

async function init() {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const key = "link-" + tab.id;
  const stored = (await chrome.storage.session.get(key))[key];
  if (stored && Date.now() - stored.time < 60000) link = stored.result;
  await chrome.storage.session.remove(key);
  await syncWarningControls();
  await readNetworkControls();
  watchPage();
  await scanWithFeedback();
}

async function scanWithFeedback() {
  const button = $("rescan");
  button.disabled = true;
  button.textContent = "Scanning…";
  const radar = document.querySelector(".radar");
  radar.classList.add("scanning");
  try { await refresh(); }
  finally {
    radar.classList.remove("scanning");
    button.disabled = false;
    button.textContent = "Scan again";
  }
}

$("leave-page").onclick = async () => {
  const button = $("leave-page");
  if (exitDocument === undefined || button.disabled) return;
  button.disabled = true;
  try {
    const reply = await chrome.tabs.sendMessage(tab.id, { type: "leave-page", navigationStart: exitDocument }, { frameId: 0 });
    if (reply?.leaving) window.close();
    else await refresh();
  } catch {
    await refresh();
  } finally {
    button.disabled = false;
  }
};

$("rescan").onclick = scanWithFeedback;

async function readNetworkControls() {
  const [enabled, session] = await Promise.all([
    chrome.runtime.sendMessage({ type: "network-lists" }),
    chrome.declarativeNetRequest.getSessionRules()
  ]);
  if (!Array.isArray(enabled)) {
    $("network-status").textContent = "Chrome could not read the network settings. Reopen the toolbox to retry.";
    return;
  }
  for (const [id, ruleset] of Object.entries(networkControls)) $(id).checked = enabled.includes(ruleset);
  const paused = session.some(rule => rule.id === tab.id && rule.condition.tabIds?.includes(tab.id));
  $("tab-pause").checked = paused;
  updateHeaderPill(paused, enabled.length);
  $("blocking-state").textContent = paused
    ? "Network blocking paused in this tab"
    : !enabled.length ? "Network blocking off" : "";
}

async function changeNetworkControl(input, change) {
  const controls = [...Object.keys(networkControls), "tab-pause"].map($);
  controls.forEach(control => control.disabled = true);
  $("network-status").textContent = "";
  try {
    await change(input.checked);
    $("network-status").textContent = "Applied to future requests.";
  } catch {
    $("network-status").textContent = "Chrome could not apply this change. Try again.";
  } finally {
    try { await readNetworkControls(); }
    finally { controls.forEach(control => control.disabled = false); }
  }
}

for (const [id, ruleset] of Object.entries(networkControls)) {
  $(id).onchange = () => changeNetworkControl($(id), async enabled => {
    const reply = await chrome.runtime.sendMessage({ type: "set-network-list", ruleset, enabled });
    if (!reply?.saved) throw new Error("Could not save list preference");
  });
}

$("tab-pause").onchange = () => changeNetworkControl($("tab-pause"), enable =>
  chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: [tab.id],
    addRules: enable ? [pauseRule(tab.id)] : []
  })
);

$("report-open").onclick = () => {
  $("report-title").textContent = "False-warning report";
  $("pause-feedback").hidden = true;
  $("report-text").value = currentReport;
  $("report-status").textContent = "";
  $("report-sheet").showModal();
};

let networkReport;
$("pause-result").onchange = () => {
  $("report-text").value = networkReport + "\nPausing helped (user observation): " + $("pause-result").value;
  $("report-status").textContent = "";
};

$("broken-open").onclick = async () => {
  const button = $("broken-open");
  button.disabled = true;
  try {
    const [enabled, rules] = await Promise.all([
      chrome.declarativeNetRequest.getEnabledRulesets(),
      chrome.declarativeNetRequest.getSessionRules()
    ]);
    const page = await requestPageScan("status").catch(() => null);
    const counts = page?.navigationStart ? await matchCounts(page.navigationStart).catch(() => null) : null;
    networkReport = [
      "Seryn " + chrome.runtime.getManifest().version + " · Broken-site report",
      "HaGeZi pop-up list now: " + (enabled.includes("popup_hosts") ? "on" : "off"),
      "AdGuard extra list now: " + (enabled.includes("extra_popup") ? "on" : "off"),
      "Network blocking paused in tab: " + (rules.some(r => r.condition.tabIds?.includes(tab.id) && r.id === tab.id) ? "yes" : "no"),
      counts ? "Matches since page load: HaGeZi " + counts.base + ", AdGuard " + counts.extra + "."
        : "Chrome did not provide match history for this page."
    ].join("\n");
    $("report-title").textContent = "Broken-site report";
    $("pause-feedback").hidden = false;
    $("pause-result").value = "Not tested";
    $("pause-result").onchange();
    $("report-sheet").showModal();
  } catch {
    $("network-status").textContent = "Could not prepare the report. Reopen the toolbox and try again.";
  } finally { button.disabled = false; }
};

$("report-close").onclick = () => $("report-sheet").close();
$("report-copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("report-text").value);
    $("report-status").textContent = "Copied to clipboard.";
  } catch {
    $("report-text").focus();
    $("report-text").select();
    $("report-status").textContent = "Report selected. Use your browser’s Copy command.";
  }
};

$("current").onclick = () => { link = null; refresh(); };

let trustListRead = 0;
async function renderHostList({ prefix, totalId, containerId, emptyText, buttonLabel, keyFn, summaryHostId }) {
  const values = await chrome.storage.local.get(null);
  const hosts = Object.keys(values)
    .filter(key => key.startsWith(prefix) && values[key] === true)
    .map(key => key.slice(prefix.length))
    .sort();
  $(totalId).textContent = String(hosts.length);
  const container = $(containerId);
  container.replaceChildren();
  if (!hosts.length) container.textContent = emptyText;
  for (const host of hosts) {
    const row = document.createElement("div");
    const name = document.createElement("span");
    name.textContent = host;
    const button = document.createElement("button");
    button.textContent = buttonLabel;
    button.setAttribute("aria-label", buttonLabel + " " + host);
    button.onclick = async () => {
      await chrome.storage.local.remove(keyFn(host));
      $(summaryHostId).querySelector("summary").focus();
    };
    row.append(name, button);
    container.append(row);
  }
}

let muteListRead = 0;
async function renderMutedSites() {
  const revision = ++muteListRead;
  await renderHostList({
    prefix: "muteWarnings:",
    totalId: "mute-total",
    containerId: "mute-entries",
    emptyText: "No websites muted.",
    buttonLabel: "Unmute",
    keyFn: muteKey,
    summaryHostId: "muted-list"
  });
  if (revision !== muteListRead) return;
}

async function renderTrustedSites() {
  const revision = ++trustListRead;
  await renderHostList({
    prefix: "trustSite:",
    totalId: "trust-total",
    containerId: "trust-entries",
    emptyText: "No websites trusted.",
    buttonLabel: "Remove",
    keyFn: trustKey,
    summaryHostId: "trusted-list"
  });
  if (revision !== trustListRead) return;
}

function preferences(open) {
  $("rescan").hidden = open;
  $("done").hidden = !open;
  $("overview").hidden = open;
  $("preferences").hidden = !open;
  $("settings").setAttribute("aria-expanded", String(open));
  $("settings").setAttribute("aria-label", open ? "Return to inspection" : "Open settings");
  if (open) {
    renderMutedSites();
    renderTrustedSites();
    loadStats();
  }
  (open ? $("theme") : $("settings")).focus();
}

$("settings").onclick = () => preferences($("preferences").hidden);
$("done").onclick = () => preferences(false);
$("stats-reset").onclick = () => {
  const empty = normalizeStats(null);
  renderStats(empty);
  return chrome.storage.local.set({ stats: empty });
};
$("alerts").onchange = () => chrome.storage.local.set({ pageWarnings: $("alerts").checked });
$("link-warnings").onchange = () => chrome.storage.local.set({ linkWarnings: $("link-warnings").checked });
$("hover-hints").onchange = () => chrome.storage.local.set({ hoverHints: $("hover-hints").checked });
let copyStatusTimer;
$("copy-summary").onclick = async () => {
  if (!currentShareSummary) return;
  try {
    await navigator.clipboard.writeText(currentShareSummary);
    $("copy-summary-status").textContent = "Summary copied to clipboard.";
  } catch {
    $("copy-summary-status").textContent = "Could not access clipboard.";
  }
  clearTimeout(copyStatusTimer);
  copyStatusTimer = setTimeout(() => { $("copy-summary-status").textContent = ""; }, 2200);
};
$("site-mute").onchange = () => {
  if (!preferenceHost) return;
  const key = muteKey(preferenceHost);
  return $("site-mute").checked ? chrome.storage.local.set({ [key]: true }) : chrome.storage.local.remove(key);
};
$("site-trust").onchange = () => {
  if (!preferenceHost) return;
  const key = trustKey(preferenceHost);
  return $("site-trust").checked ? chrome.storage.local.set({ [key]: true }) : chrome.storage.local.remove(key);
};

$("export-settings").onclick = async () => {
  try {
    const [values, enabled] = await Promise.all([
      chrome.storage.local.get(null),
      chrome.declarativeNetRequest.getEnabledRulesets()
    ]);
    const payload = buildSettingsExport(values, enabled);
    const blob = new Blob([JSON.stringify(payload, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "seryn-settings.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    $("backup-status").textContent = "Exported seryn-settings.json (no stats or URLs).";
  } catch {
    $("backup-status").textContent = "Could not export settings.";
  }
};

$("import-settings").onclick = () => $("import-file").click();
$("import-file").onchange = async () => {
  const file = $("import-file").files?.[0];
  $("import-file").value = "";
  if (!file) return;
  if (file.size > 262144) {
    $("backup-status").textContent = "Settings file is too large.";
    return;
  }
  let parsed;
  try { parsed = JSON.parse(await file.text()); }
  catch {
    $("backup-status").textContent = "Invalid JSON file.";
    return;
  }
  const { settings, error } = validateSettingsImport(parsed);
  if (error) {
    $("backup-status").textContent = error;
    return;
  }
  try {
    const existing = await chrome.storage.local.get(null);
    const removeKeys = Object.keys(existing).filter(k => k.startsWith("muteWarnings:") || k.startsWith("trustSite:"));
    if (removeKeys.length) await chrome.storage.local.remove(removeKeys);
    const next = {};
    if (settings.theme !== undefined) next.theme = settings.theme;
    if (settings.pageWarnings !== undefined) next.pageWarnings = settings.pageWarnings;
    if (settings.linkWarnings !== undefined) next.linkWarnings = settings.linkWarnings;
    if (settings.hoverHints !== undefined) next.hoverHints = settings.hoverHints;
    for (const h of settings.mutedHosts) next[muteKey(h)] = true;
    for (const h of settings.trustedHosts) next[trustKey(h)] = true;
    await chrome.storage.local.set(next);
    for (const ruleset of ["popup_hosts", "extra_popup"]) {
      if (typeof settings[ruleset] === "boolean") {
        await chrome.runtime.sendMessage({ type: "set-network-list", ruleset, enabled: settings[ruleset] });
      }
    }
    await readNetworkControls();
    await syncWarningControls();
    await renderMutedSites();
    await renderTrustedSites();
    $("backup-status").textContent = "Settings imported cleanly.";
  } catch {
    $("backup-status").textContent = "Could not apply imported settings.";
  }
};

init().catch(() => {
  renderScanDetails(null, "The extension could not read this tab. Reopen the toolbox to retry.");
  $("host").textContent = "Inspection unavailable";
  $("verdict").textContent = "Reopen toolbox";
  $("advice").textContent = "Select a website and open Seryn again.";
});
