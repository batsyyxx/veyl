// Lightweight subframe scanner for embedded password / one-time-code forms.
// Exits immediately in the top frame and stays silent on iframes without credential inputs.
(() => {
  if (window.top === window || globalThis.serynFrameInstalled) return;
  globalThis.serynFrameInstalled = true;

  const brands = {
    PayPal: ["paypal.com"],
    Microsoft: ["microsoft.com", "live.com", "microsoftonline.com"],
    Netflix: ["netflix.com"],
    IRS: ["irs.gov"],
    Amazon: ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.ca", "amazon.fr", "amazon.co.jp", "amazon.com.au"],
    Apple: ["apple.com", "icloud.com"],
    Google: ["accounts.google.com", "google.com"],
    GitHub: ["github.com"],
    Chase: ["chase.com"],
    Coinbase: ["coinbase.com"],
    Discord: ["discord.com", "discordapp.com"],
    Steam: ["steampowered.com", "steamcommunity.com"]
  };

  const host = location.hostname.toLowerCase().replace(/\.$/, "");
  const isLocal = ["localhost", "127.0.0.1", "[::1]"].includes(host);
  const hostMatches = domains => domains.some(d => host === d || host.endsWith("." + d));
  const isVisible = el => el.checkVisibility({ visibilityProperty: true, opacityProperty: true });

  let lastSignature = "";
  let timer = null;

  function inspectFrame() {
    if (!/^https?:$/.test(location.protocol)) return;
    const passwords = Array.from(document.querySelectorAll('input[type="password"]:enabled')).filter(isVisible);
    const codes = Array.from(document.querySelectorAll('input[autocomplete~="one-time-code" i]:enabled'))
      .filter(f => ["text", "password", "number", "tel"].includes(f.type) && isVisible(f));

    if (!passwords.length && !codes.length) {
      if (lastSignature) {
        lastSignature = "";
        chrome.runtime.sendMessage({ type: "frame-clear" }).catch(() => {});
      }
      return;
    }

    const insecurePage = !isLocal && location.protocol === "http:";
    let getCredential = false;
    let insecureAction = false;
    const checkedForms = new Set();
    for (const field of [...passwords, ...codes]) {
      if (!field.form || !field.name || checkedForms.has(field.form)) continue;
      checkedForms.add(field.form);
      const form = field.form;
      const method = (form.method || "get").toLowerCase();
      if (method === "get" && (form.hasAttribute("method") || form.hasAttribute("action"))) {
        getCredential = true;
      }
      try {
        const target = new URL(form.action || location.href);
        const targetLocal = ["localhost", "127.0.0.1", "[::1]"].includes(target.hostname);
        if (target.protocol === "http:" && !targetLocal) insecureAction = true;
      } catch { /* Ignore invalid action URLs. */ }
    }

    const labels = [...passwords, ...codes].flatMap(field => [
      field.getAttribute("aria-label") || "",
      field.placeholder || "",
      ...Array.from(field.labels || [], l => l.innerText || "")
    ]);
    const headings = [document.title || "", document.querySelector("h1")?.innerText || ""];
    const impersonatedBrand = Object.keys(brands).find(name => {
      if (hostMatches(brands[name])) return false;
      const option = new RegExp("\\b(?:pay|continue|sign in|log in|connect|link) (?:with|using) " + name + "\\b", "gi");
      const mention = new RegExp("\\b" + name + "\\b", "i");
      if (labels.some(t => mention.test(t) && /\b(?:password|code|pin)\b/i.test(t) && !/\b(?:do not|don['’]t|never)\b/i.test(t))) {
        return true;
      }
      return headings.some(t => mention.test(t.replace(option, "")) && !/\b(?:partner|docs|developer|api|guide|tutorial|clone|sample)\b/i.test(t));
    }) || null;

    const payload = {
      type: "frame-signal",
      host,
      insecurePage,
      getCredential,
      insecureAction,
      impersonatedBrand,
      hasPassword: passwords.length > 0
    };
    const sig = JSON.stringify(payload);
    if (sig === lastSignature) return;
    lastSignature = sig;
    chrome.runtime.sendMessage(payload).catch(() => {});
  }

  function queue() {
    if (!timer) timer = setTimeout(() => { timer = null; inspectFrame(); }, 500);
  }

  inspectFrame();
  new MutationObserver(queue).observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["type", "autocomplete", "action", "method", "disabled", "hidden", "style", "aria-label", "placeholder"]
  });
})();
