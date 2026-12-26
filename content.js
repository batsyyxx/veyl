(() => {
  if (globalThis.serynInstalled) return;
  globalThis.serynInstalled = true;

  const brands = {
    PayPal: ["paypal.com"],
    Microsoft: ["microsoft.com", "live.com", "microsoftonline.com"],
    Netflix: ["netflix.com"],
    IRS: ["irs.gov"],
    Amazon: ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.ca", "amazon.fr", "amazon.co.jp", "amazon.com.au"],
    Apple: ["apple.com", "icloud.com"],
    Chase: ["chase.com"],
    "Bank of America": ["bankofamerica.com"],
    "Wells Fargo": ["wellsfargo.com"],
    Coinbase: ["coinbase.com"],
    Binance: ["binance.com", "binance.us"],
    Discord: ["discord.com", "discordapp.com"],
    Steam: ["steampowered.com", "steamcommunity.com"],
    Dropbox: ["dropbox.com"],
    Adobe: ["adobe.com"],
    FedEx: ["fedex.com"],
    UPS: ["ups.com"],
    USPS: ["usps.com"],
    DHL: ["dhl.com"]
  };

  const providerHosts = {
    google: ["accounts.google.com"],
    github: ["github.com"],
    microsoft: ["login.microsoftonline.com", "login.live.com", "account.microsoft.com"],
    apple: ["appleid.apple.com", "account.apple.com", "icloud.com"],
    paypal: ["www.paypal.com", "paypal.com"]
  };

  const brandNames = {
    google: "Google",
    github: "GitHub",
    microsoft: "Microsoft",
    apple: "Apple",
    paypal: "PayPal"
  };

  const benignHeadingContext = /\b(?:partner portal|documentation|docs|developer|api|tutorial|guide|clone|sample|status|blog|news|review|course|community|integration|compatible with|help center|for business|client)\b/i;

  const serynMarkSvg = `<svg viewBox="0 0 128 128" width="22" height="22" aria-hidden="true">
    <rect x="2" y="2" width="124" height="124" rx="30" fill="#131519"/>
    <path d="M98 26H46L26 46V60H44V52L52 44H86L98 26Z" fill="#ecc665"/>
    <path d="M26 60H82L72 72H38L26 60Z" fill="#ecc665"/>
    <path d="M30 102H82L102 82V68H84V76L76 84H42L30 102Z" fill="#b7862c"/>
    <path d="M102 68H46L56 56H90L102 68Z" fill="#b7862c"/>
  </svg>`;

  let hidden = new Map(), timer, lastBadge, banner, dismissed = false, alerts = false;
  const siteKey = muteKey(location.hostname);
  const trustedKey = trustKey(location.hostname);
  let guard = false, hoverHints = false, muted = false, trusted = false, warningDialog;
  const viewers = new Set();
  let previousSnapshot, theme = "system";

  chrome.runtime.onConnect.addListener(port => {
    if (port.name !== "live-inspection" || port.sender?.id !== chrome.runtime.id) return;
    viewers.add(port);
    port.onDisconnect.addListener(() => viewers.delete(port));
  });

  let approvedClick;
  let warningHost;
  let warningStyles;

  function warningRoot(host) {
    const root = host.attachShadow({ mode: "closed" });
    if (!warningStyles) {
      warningStyles = new CSSStyleSheet();
      warningStyles.replaceSync(`
        dialog, aside {
          box-sizing: border-box;
          width: min(352px, calc(100vw - 24px));
          padding: 18px 18px 16px;
          border: 1px solid light-dark(#e0ddd5, #282b33);
          border-radius: 16px;
          background: light-dark(#ffffff, #000000);
          color: light-dark(#141518, #f3f2ee);
          font: 13.5px/1.5 "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, sans-serif;
          text-align: start;
          overflow-wrap: anywhere;
          box-shadow: 0 18px 48px rgb(0 0 0 / 26%), 0 2px 8px rgb(0 0 0 / 12%);
        }
        aside {
          border-inline-start: 4px solid light-dark(#b42318, #f26b61);
        }
        dialog {
          border-top: 3px solid light-dark(#8a6116, #e5be5e);
        }
        dialog::backdrop {
          background: rgb(8 9 11 / 58%);
          backdrop-filter: blur(4px);
        }
        .head {
          display: flex;
          align-items: center;
          gap: 9px;
        }
        .head svg {
          flex: none;
          border-radius: 6px;
        }
        strong {
          display: block;
          font-size: 15px;
          font-weight: 650;
          letter-spacing: -0.01em;
          line-height: 1.25;
        }
        .tag {
          font-size: 11px;
          font-weight: 650;
          letter-spacing: 0.04em;
          text-transform: uppercase;
          color: light-dark(#8a6116, #e5be5e);
        }
        aside .tag {
          color: light-dark(#b42318, #f26b61);
        }
        p {
          margin: 10px 0 15px;
          color: light-dark(#4e5259, #b5b8bf);
        }
        .actions {
          display: flex;
          gap: 8px;
          flex-wrap: wrap;
        }
        button {
          font: 600 12.5px/1.2 "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif;
          min-height: 36px;
          padding: 0 14px;
          color: light-dark(#141518, #f3f2ee);
          background: light-dark(#f4f4f1, #191c22);
          border: 1px solid light-dark(#d8d6ce, #343842);
          border-radius: 9px;
          cursor: pointer;
          transition: filter 120ms ease, transform 80ms ease;
        }
        button.primary {
          background: light-dark(#e5be5e, #e9c46a);
          color: #1c1504;
          border-color: transparent;
        }
        button.danger {
          background: light-dark(#b42318, #e04f44);
          color: #ffffff;
          border-color: transparent;
        }
        button:hover { filter: brightness(0.94); }
        button:active { transform: translateY(1px); }
        button:focus-visible {
          outline: 2px solid light-dark(#8a6116, #e5be5e);
          outline-offset: 2px;
        }
      `);
    }
    root.adoptedStyleSheets = [warningStyles];
    return root;
  }

  function makeBrandHeader(eyebrow, titleText) {
    const head = document.createElement("div");
    head.className = "head";
    head.innerHTML = serynMarkSvg;
    const text = document.createElement("div");
    const tag = document.createElement("span");
    tag.className = "tag";
    tag.textContent = eyebrow;
    const heading = document.createElement("strong");
    heading.id = "warning-heading";
    heading.textContent = titleText;
    text.append(tag, heading);
    head.append(text);
    return head;
  }

  function warnBeforeClick(event) {
    if (!guard || muted || trusted || !event.isTrusted || event.defaultPrevented || event.button !== 0 ||
        event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    const anchor = event.composedPath().find(node => node instanceof HTMLAnchorElement);
    if (!anchor || !["https:", "http:"].includes(anchor.protocol)) return;
    const href = anchor.href;
    if (approvedClick?.anchor === anchor && approvedClick.href === href && approvedClick.until > Date.now()) {
      approvedClick = undefined;
      return;
    }
    const { target } = linkDestination(href);
    const mismatch = misleadingLink(anchor, target);
    const targetHost = target.hostname.toLowerCase().replace(/\.$/, "");
    const listed = confirmedListedHosts.has(targetHost) ||
      (!confirmedSafeHosts.has(targetHost) && isListedClickHost(targetHost, globalThis.scamHostBloom));
    const embedded = embeddedBrandDomain(target.hostname);
    const lookalike = lookalikeBrand(target.hostname);
    const downloadRisk = riskyDownloadInfo(target.href, anchor.getAttribute("download"));
    if (!listed && !mismatch && !embedded && !lookalike && !downloadRisk) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    hideHoverHint();
    if (warningHost?.isConnected) return;
    approvedClick = undefined;
    warningHost = document.createElement("div");
    warningHost.dataset.serynUi = "true";
    const root = warningRoot(warningHost);
    const dialog = document.createElement("dialog");
    dialog.style.colorScheme = theme === "system" ? "light dark" : theme;
    dialog.setAttribute("aria-labelledby", "warning-heading");
    const head = makeBrandHeader("Seryn link guard", "Check this destination");
    const reason = document.createElement("p");
    if (listed) reason.textContent = target.hostname + " matches the bundled scam-domain list.";
    else if (downloadRisk?.kind === "double-extension") reason.textContent = "This link disguises a file using a double extension (“" + downloadRisk.filename + "”).";
    else if (downloadRisk) reason.textContent = "This link downloads a high-risk script or shortcut file (“" + downloadRisk.filename + "”).";
    else if (embedded) reason.textContent = target.hostname + " contains " + embedded + " but is outside that domain.";
    else if (lookalike?.kind === "homograph") reason.textContent = target.hostname + " uses look-alike international characters resembling " + lookalike.target + ".";
    else if (lookalike) reason.textContent = target.hostname + " looks very similar to " + lookalike.target + ". Check the spelling carefully.";
    else reason.textContent = "The link displays " + mismatch.shown + " and opens " + mismatch.actual + ".";
    const actions = document.createElement("div");
    actions.className = "actions";
    const stay = document.createElement("button");
    stay.className = "primary";
    stay.textContent = "Stay here";
    stay.autofocus = true;
    stay.onclick = () => dialog.close();
    const allow = document.createElement("button");
    allow.textContent = "Allow next click";
    allow.onclick = () => {
      approvedClick = { anchor, href, until: Date.now() + 15000 };
      dialog.close();
    };
    actions.append(stay, allow);
    dialog.onclose = () => {
      warningHost?.remove();
      warningHost = null;
      warningDialog = null;
      anchor.focus({ preventScroll: true });
    };
    dialog.append(head, reason, actions);
    root.append(dialog);
    document.documentElement.append(warningHost);
    warningDialog = dialog;
    dialog.showModal();
    activity.paused++;
    chrome.runtime.sendMessage({ type: "stat", key: "clicksPaused" }).catch(() => {});
  }
  window.addEventListener("click", warnBeforeClick, true);

  // Subtle closed-Shadow-DOM hover tooltip on risky links (zero DOM mutations to page links).
  let hoverHost, hoverPill, hoverTimer, hoverAnchor;
  function hideHoverHint() {
    clearTimeout(hoverTimer);
    hoverTimer = null;
    hoverAnchor = null;
    hoverHost?.remove();
  }
  function linkRiskReason(anchor) {
    const { target } = linkDestination(anchor.href);
    const targetHost = target.hostname.toLowerCase().replace(/\.$/, "");
    const listed = confirmedListedHosts.has(targetHost) ||
      (!confirmedSafeHosts.has(targetHost) && isListedClickHost(targetHost, globalThis.scamHostBloom));
    if (listed) return "Listed scam domain: " + targetHost;
    const dl = riskyDownloadInfo(target.href, anchor.getAttribute("download"));
    if (dl?.kind === "double-extension") return "Disguised file: " + dl.filename;
    if (dl) return "High-risk download: " + dl.filename;
    const look = lookalikeBrand(target.hostname);
    if (look?.kind === "homograph") return "Look-alike characters for " + look.target;
    if (look) return "Similar to " + look.target;
    const embedded = embeddedBrandDomain(target.hostname);
    if (embedded) return "Outside official " + embedded + " domain";
    const mismatch = misleadingLink(anchor, target);
    if (mismatch) return "Opens " + mismatch.actual + " (not " + mismatch.shown + ")";
    return null;
  }
  function showHoverHint(anchor, reasonText, rect) {
    if (!hoverHost) {
      hoverHost = document.createElement("div");
      hoverHost.dataset.serynUi = "true";
      hoverHost.dataset.serynHover = "true";
      hoverHost.style.cssText = "all:initial;position:fixed;z-index:2147483646;pointer-events:none";
      const root = hoverHost.attachShadow({ mode: "closed" });
      const style = new CSSStyleSheet();
      style.replaceSync(`
        span {
          display:inline-flex; align-items:center; gap:7px;
          max-width:min(320px, calc(100vw - 16px));
          padding:6px 11px; border-radius:999px;
          border:1px solid light-dark(rgb(180 35 24 / 28%), rgb(242 107 97 / 38%));
          background:light-dark(#ffffff,#000000); color:light-dark(#141518,#f3f2ee);
          font:600 12px/1.3 "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif;
          box-shadow:0 8px 24px rgb(0 0 0 / 26%);
          overflow-wrap:anywhere;
        }
        span::before {
          content:""; flex:none; width:6px; height:6px; border-radius:50%;
          background:light-dark(#b42318,#f26b61);
        }
      `);
      root.adoptedStyleSheets = [style];
      hoverPill = document.createElement("span");
      hoverPill.setAttribute("role", "tooltip");
      root.append(hoverPill);
    }
    hoverHost.style.colorScheme = theme === "system" ? "light dark" : theme;
    hoverPill.textContent = "Seryn · " + reasonText;
    const left = Math.max(8, Math.min(rect.left, window.innerWidth - 332));
    const top = rect.top > 48 ? Math.max(8, rect.top - 38) : Math.min(window.innerHeight - 40, rect.bottom + 8);
    hoverHost.style.left = left + "px";
    hoverHost.style.top = top + "px";
    if (!hoverHost.isConnected && document.documentElement) document.documentElement.append(hoverHost);
  }
  window.addEventListener("pointerover", event => {
    if (!hoverHints || muted || trusted || event.pointerType === "touch") return;
    const anchor = event.composedPath().find(node => node instanceof HTMLAnchorElement);
    if (!anchor || !["https:", "http:"].includes(anchor.protocol)) return;
    if (anchor === hoverAnchor) return;
    hideHoverHint();
    hoverAnchor = anchor;
    hoverTimer = setTimeout(() => {
      if (hoverAnchor !== anchor || !anchor.isConnected) return;
      const reasonText = linkRiskReason(anchor);
      if (reasonText) showHoverHint(anchor, reasonText, anchor.getBoundingClientRect());
    }, 160);
  }, true);
  window.addEventListener("pointerout", event => {
    if (!hoverAnchor) return;
    if (!event.relatedTarget || !hoverAnchor.contains(event.relatedTarget)) hideHoverHint();
  }, true);
  window.addEventListener("scroll", hideHoverHint, { capture: true, passive: true });
  window.addEventListener("pagehide", hideHoverHint);
  window.addEventListener("keydown", e => { if (e.key === "Escape") hideHoverHint(); }, true);

  function overlays() {
    const threatRe = /virus|infected|trojan|malware|threat detected|computer (?:is )?locked|windows defender|security alert|suspicious activity/i;
    const callRe = /call.{0,40}(?:support|microsoft|apple|help desk|now)|support.{0,40}(?:number|hotline)|toll.?free/i;
    return Array.from(document.querySelectorAll('[role="dialog"],dialog,[aria-modal="true"],[class*="popup" i],[class*="overlay" i],[id*="popup" i],[id*="overlay" i]'))
      .slice(0, 250)
      .filter(el => {
        if (el.dataset?.serynUi) return false;
        const words = el.textContent.slice(0, 4000);
        return threatRe.test(words) && callRe.test(words) &&
          (el.matches('dialog,[role="dialog"],[aria-modal="true"]') || ["fixed", "absolute"].includes(getComputedStyle(el).position)) &&
          el.getClientRects().length;
      });
  }

  function hostMatches(host, domains) {
    return domains.some(domain => host === domain || host.endsWith("." + domain));
  }

  function scan() {
    const snippets = [];
    const blocks = document.querySelectorAll("h1,h2,h3,p,button,label,[role=alert]");
    let remaining = 24000;
    for (let i = 0; i < Math.min(140, blocks.length) && remaining > 0; i++) {
      const el = blocks[i];
      if (el.dataset?.serynUi || !el.getClientRects().length || el.isContentEditable || el.querySelector("[contenteditable],textarea")) continue;
      const snippet = (el.innerText || "").slice(0, Math.min(500, remaining));
      snippets.push(snippet);
      remaining -= snippet.length + 1;
    }
    const copy = snippets.join(" ");
    const visible = field => field.checkVisibility({ visibilityProperty: true, opacityProperty: true });
    const passwords = document.querySelectorAll('input[type="password"]:enabled');
    const visiblePasswords = Array.from(passwords).filter(visible);
    const passwordPrompt = visiblePasswords.length > 0;
    const headings = [document.title, document.querySelector("h1")?.innerText || ""];
    const passwordLabels = visiblePasswords.flatMap(field => [
      field.getAttribute("aria-label") || "",
      ...Array.from(field.labels || [], label => label.innerText)
    ]);
    const host = location.hostname.toLowerCase().replace(/\.$/, "");
    const brand = passwordPrompt && Object.keys(brands).find(name => {
      if (hostMatches(host, brands[name])) return false;
      const option = new RegExp("\\b(?:pay|continue|sign in|log in|connect|link) (?:with|using) " + name + "\\b", "gi");
      const mention = new RegExp("\\b" + name + "\\b", "i");
      const labelHit = passwordLabels.some(text => mention.test(text) && /\bpassword\b/i.test(text) && !/\b(?:do not|don['’]t|never)\b/i.test(text));
      if (labelHit) return true;
      return headings.some(text => {
        const cleaned = text.replace(option, "");
        return mention.test(cleaned) && !benignHeadingContext.test(cleaned);
      });
    });

    // Direct request for a major provider's password outside its official sign-in host.
    let providerPassword;
    for (const field of visiblePasswords) {
      const references = (field.getAttribute("aria-labelledby") || "").trim().split(/\s+/).filter(Boolean);
      const names = [
        references.map(id => document.getElementById(id)?.textContent || "").join(" "),
        field.getAttribute("aria-label"),
        field.placeholder,
        ...Array.from(field.labels || [], label => label.innerText)
      ];
      for (const name of names) {
        const trimmed = name?.trim();
        if (!trimmed || /\b(?:do not|don['’]t|never|avoid)\b/i.test(trimmed)) continue;
        const claim = /\b(?:enter\s+)?(?:your\s+)?(Google|GitHub|Microsoft|Apple|PayPal)\s+(?:account\s+)?password\b/i.exec(trimmed);
        if (!claim) continue;
        const key = claim[1].toLowerCase();
        if (!providerHosts[key].includes(host)) {
          providerPassword = brandNames[key];
          break;
        }
      }
      if (providerPassword) break;
    }

    const destinations = new Set();
    let getPassword = false;
    const credentialForms = new Set();
    const passwordForms = new Set();
    const codeForms = new Set();
    const codeRoutes = new Set();
    let getCode = false;
    let defaultGetPassword = false, defaultGetCode = false;
    let visibleCode = false;

    for (const field of document.querySelectorAll('input[autocomplete~="one-time-code" i]:enabled')) {
      if (!["text", "password", "number", "tel"].includes(field.type)) continue;
      visibleCode ||= field.checkVisibility({ visibilityProperty: true, opacityProperty: true });
      if (field.form && field.name) {
        credentialForms.add(field.form);
        codeForms.add(field.form);
      }
    }

    const namedPasswordForms = new Set();
    for (const field of passwords) {
      if (!field.form) continue;
      credentialForms.add(field.form);
      passwordForms.add(field.form);
      if (field.name) namedPasswordForms.add(field.form);
    }

    function recordRoute(form, submitter) {
      const overridesMethod = submitter?.hasAttribute("formmethod");
      const overridesAction = submitter?.hasAttribute("formaction");
      const method = overridesMethod ? submitter.formMethod : form.method;
      const address = overridesAction ? submitter.formAction : form.action;
      if (method === "dialog") return;
      try {
        const url = new URL(address || location.href);
        if (!["http:", "https:"].includes(url.protocol)) return;
        if (passwordForms.has(form)) destinations.add(url.href);
        if (codeForms.has(form)) codeRoutes.add(url.href);
        if (method === "get") {
          if (form.hasAttribute("action") || form.hasAttribute("method") || overridesMethod || overridesAction) {
            getPassword ||= namedPasswordForms.has(form);
            getCode ||= codeForms.has(form);
          } else {
            defaultGetPassword ||= namedPasswordForms.has(form);
            defaultGetCode ||= codeForms.has(form);
          }
        }
      } catch { /* Ignore malformed destinations. */ }
    }

    for (const form of credentialForms) recordRoute(form);
    if (credentialForms.size) {
      for (const control of document.querySelectorAll("[formaction]:enabled, [formmethod]:enabled")) {
        if (!credentialForms.has(control.form) || !["submit", "image"].includes(control.type)) continue;
        recordRoute(control.form, control);
      }
    }

    const routes = Array.from(destinations, href => new URL(href));
    const site = hostname => tldts.getDomain(hostname, { allowPrivateDomains: true }) || hostname;
    const currentSite = site(host);
    const externalForm = routes.some(url => site(url.hostname) !== currentSite);
    const unencrypted = url => url.protocol === "http:" &&
      !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    const insecureForm = routes.some(unencrypted);
    const codeTargets = Array.from(codeRoutes, href => new URL(href));
    const ipFormTarget = [...routes, ...codeTargets].find(url => isPublicIpHost(url.hostname))?.hostname || null;

    let brandAsset = null;
    let brandCopyright = null;
    if (passwordPrompt) {
      const assetUrls = [];
      for (const link of document.querySelectorAll('link[rel~="icon" i][href], link[rel="apple-touch-icon" i][href]')) {
        try { assetUrls.push(new URL(link.getAttribute("href"), location.href).href); } catch { /* Ignore invalid href. */ }
      }
      for (const meta of document.querySelectorAll('meta[property="og:image"][content]')) {
        try { assetUrls.push(new URL(meta.getAttribute("content"), location.href).href); } catch { /* Ignore invalid content. */ }
      }
      brandAsset = brandAssetMatch(assetUrls, host);
      const footerNodes = Array.from(document.querySelectorAll('footer, [role="contentinfo"], .footer, #footer'));
      const footerText = footerNodes.map(el => el.innerText || "").join("\n").slice(0, 4000);
      brandCopyright = brandCopyrightMatch(footerText, host);
    }

    const urgencyCopy = /account.{0,25}(?:suspended|locked|disabled|terminated|restricted|permanently deleted)|unusual (?:sign.?in|login|activity)|verify (?:your account )?within \d+ hours|avoid.{0,20}(?:suspension|closure|deletion)/i.test(copy);
    const hasCredentialRisk = externalForm || insecureForm || getPassword || Boolean(brandAsset) ||
      Boolean(brandCopyright) || Boolean(ipFormTarget) || Boolean(embeddedBrandDomain(host)) || Boolean(lookalikeBrand(host));
    const urgencyLure = passwordPrompt && urgencyCopy && hasCredentialRisk;

    // Sensitive payment & national-ID field checks (quiet on ordinary HTTPS checkouts).
    const sensitiveCueRe = /\b(?:card\s*(?:number|no|#)|cvv|cvc|security\s*code|social\s*security|ssn|tax\s*id|routing\s*number|iban)\b/i;
    const trustedProcessors = ["stripe.com", "paypal.com", "adyen.com", "braintreegateway.com", "squareup.com", "shopify.com", "razorpay.com"];
    const sensitiveInputs = Array.from(document.querySelectorAll("input:enabled:not([type=hidden]):not([type=search]):not([type=checkbox]):not([type=radio]):not([type=button]):not([type=submit])"))
      .filter(f => {
        if (!visible(f)) return false;
        const ac = (f.getAttribute("autocomplete") || "").toLowerCase();
        if (/\b(?:cc-number|cc-csc|cc-exp)\b/.test(ac)) return true;
        const meta = [f.name, f.id, f.placeholder, f.getAttribute("aria-label")].filter(Boolean).join(" ");
        return sensitiveCueRe.test(meta);
      });
    const isLocalHost = ["localhost", "127.0.0.1", "[::1]"].includes(host);
    const paymentPageHttp = sensitiveInputs.length > 0 && !isLocalHost && location.protocol === "http:";
    let paymentInUrl = false;
    let paymentTargetHttp = false;
    let paymentCrossSite = null;
    const payForms = new Set(sensitiveInputs.map(f => f.form).filter(Boolean));
    for (const form of payForms) {
      const method = (form.method || "get").toLowerCase();
      if (method === "dialog") continue;
      if (method === "get" && (form.hasAttribute("method") || form.hasAttribute("action"))) paymentInUrl = true;
      try {
        const u = new URL(form.action || location.href);
        if (!["http:", "https:"].includes(u.protocol)) continue;
        if (unencrypted(u)) paymentTargetHttp = true;
        const destSite = site(u.hostname);
        if (destSite !== currentSite && !trustedProcessors.some(p => u.hostname === p || u.hostname.endsWith("." + p))) {
          paymentCrossSite = destSite;
        }
      } catch { /* Ignore invalid form action. */ }
    }
    const cryptoDrainer = isCryptoDrainerLure(copy, host);

    return inspectAddress(location.href, {
      passwordPrompt,
      paymentPageHttp,
      paymentInUrl,
      paymentTargetHttp,
      paymentCrossSite,
      cryptoDrainer,
      seedRequest: snippets.some(requestsRecoverySecret) &&
        Array.from(document.querySelectorAll("textarea:enabled,input:enabled:not([type=hidden])")).some(visible),
      commandPrompt: /verify|verification|captcha|human/i.test(copy) &&
        /windows.{0,6}r\b|powershell|terminal|win\+r/i.test(copy) &&
        /paste.{0,40}command|paste.{0,30}press enter|ctrl\+v/i.test(copy),
      getPassword, getCode, defaultGetCode, defaultGetPassword, visibleCode,
      insecureCode: codeTargets.some(unencrypted),
      externalCode: codeTargets.some(url => site(url.hostname) !== currentSite),
      providerPassword,
      impersonation: passwordPrompt && brand,
      brandAsset,
      brandCopyright,
      ipFormTarget,
      urgencyLure,
      prize: /\b(?:won(?!['’]t)|winner|congratulations)\b/i.test(copy) &&
        /claim.{0,30}(prize|reward|gift card)|lottery/i.test(copy) &&
        Array.from(document.querySelectorAll('input[type="email"]:enabled,input[type="password"]:enabled')).some(visible),
      threat: /arrest|legal penalties|warrant|suspended account/i.test(copy) &&
        /urgent|immediate|final notice|within 24 hours/i.test(copy) &&
        passwordPrompt,
      externalForm, insecureForm,
      overlay: overlays().length > 0
    });
  }

  let cachedHosts, cachedReputation;
  let recordedHighRisk = false;
  const confirmedSafeHosts = new Set();
  const confirmedListedHosts = new Set();
  const activity = { automatic: 0, toolbar: 0, paused: 0, lastReason: null, lastAutomatic: null };

  async function update(reason) {
    const result = scan();
    const hosts = new Set([result.host]);
    let linksChecked = 0;
    const destinationsByHref = new Map();
    let firstMismatch;
    let brandLink;
    let lookalikeLink;
    let riskyDownload;
    const seenAnchors = new Set();
    const candidates = [];
    // Prioritize body/article links first so nav/header menus don't starve link inspection.
    for (const anchor of document.querySelectorAll("main a[href], article a[href], [role='main'] a[href]")) {
      if (candidates.length >= 256) break;
      if (!seenAnchors.has(anchor)) {
        seenAnchors.add(anchor);
        candidates.push(anchor);
      }
    }
    const maxTotal = Math.min(512, document.links.length + candidates.length);
    for (let i = 0; i < document.links.length && candidates.length < maxTotal; i++) {
      const anchor = document.links[i];
      if (!seenAnchors.has(anchor)) {
        seenAnchors.add(anchor);
        candidates.push(anchor);
      }
    }
    for (const anchor of candidates) {
      if (anchor.protocol !== "https:" && anchor.protocol !== "http:") continue;
      const href = anchor.href;
      let target = destinationsByHref.get(href);
      if (!target) {
        target = linkDestination(href).target;
        destinationsByHref.set(href, target);
      }
      const targetHost = target.hostname.toLowerCase().replace(/\.$/, "");
      if (hosts.size < 65) hosts.add(targetHost);
      firstMismatch ??= misleadingLink(anchor, target);
      if (!brandLink) {
        const embedded = embeddedBrandDomain(target.hostname);
        if (embedded) brandLink = { host: target.hostname, embedded };
      }
      if (!lookalikeLink) {
        const look = lookalikeBrand(target.hostname);
        if (look) lookalikeLink = { host: target.hostname, ...look };
      }
      if (!riskyDownload) {
        riskyDownload = riskyDownloadInfo(target.href, anchor.getAttribute("download"));
      }
      linksChecked++;
    }
    const refreshMeta = document.querySelector('meta[http-equiv="refresh" i][content]');
    if (refreshMeta) {
      const metaRisk = inspectMetaRefresh(refreshMeta.getAttribute("content"), location.href);
      if (metaRisk) {
        result.findings.push({
          id: "meta-refresh-risk",
          area: "Page",
          level: metaRisk.level,
          detail: "This page automatically redirects to " + metaRisk.targetHost + ", which " + metaRisk.reason + "."
        });
        result.level = Math.max(metaRisk.level, result.level);
      }
    }
    if (riskyDownload) {
      result.findings.push({
        id: "risky-download-link",
        area: "Page",
        level: riskyDownload.level,
        detail: riskyDownload.kind === "double-extension"
          ? "A link disguises a file using a double extension (“" + riskyDownload.filename + "”)."
          : "A link downloads a high-risk script or shortcut file (“" + riskyDownload.filename + "”)."
      });
      result.level = Math.max(riskyDownload.level, result.level);
    }
    if (lookalikeLink) {
      result.findings.push({
        id: "linked-lookalike-host",
        area: "Page",
        level: 1,
        detail: "A link points to " + lookalikeLink.host + ", which closely resembles " + lookalikeLink.target + "."
      });
      result.level = Math.max(1, result.level);
    }
    if (brandLink) {
      result.findings.push({
        id: "linked-brand-host",
        area: "Page",
        level: 1,
        detail: "A link points to " + brandLink.host + ", outside the " + brandLink.embedded + " domain named in its address."
      });
      result.level = Math.max(1, result.level);
    }
    if (firstMismatch) {
      result.findings.push({
        id: "link-label-mismatch",
        area: "Page",
        level: 1,
        detail: "A link displays " + firstMismatch.shown + " but opens " + firstMismatch.actual + "."
      });
      result.level = Math.max(1, result.level);
    }
    const key = JSON.stringify([...hosts]);
    if (key !== cachedHosts) {
      cachedHosts = key;
      const bloom = globalThis.scamHostBloom;
      if (bloom?.count) {
        const matches = [];
        const unconfirmed = [];
        for (const host of hosts) {
          if (confirmedListedHosts.has(host)) {
            matches.push(host);
          } else if (!confirmedSafeHosts.has(host) && isListedClickHost(host, bloom)) {
            unconfirmed.push(host);
          }
        }
        let updated = globalThis.scamHostIndexUpdated;
        let domainCount = bloom.count;
        if (unconfirmed.length) {
          const reply = await chrome.runtime.sendMessage({ type: "reputation", hosts: unconfirmed }).catch(() => null);
          if (Array.isArray(reply?.matches)) {
            const matchedSet = new Set(reply.matches);
            for (const host of unconfirmed) {
              if (matchedSet.has(host)) {
                confirmedListedHosts.add(host);
                matches.push(host);
              } else {
                confirmedSafeHosts.add(host);
              }
            }
            updated = reply.updated || updated;
            domainCount = reply.domainCount || domainCount;
          } else {
            cachedHosts = undefined;
            cachedReputation = null;
          }
        }
        if (cachedHosts !== undefined) {
          cachedReputation = { matches, updated, domainCount };
        }
      } else {
        cachedReputation = null;
      }
    }
    applyReputation(result, cachedReputation);
    result.linksChecked = linksChecked;
    result.formsChecked = document.forms.length;
    result.navigationStart = performance.timeOrigin;
    if (reason === "toolbar") activity.toolbar++;
    else if (reason) {
      activity.automatic++;
      activity.lastReason = reason;
      activity.lastAutomatic = Date.now();
    }
    result.activity = { ...activity };
    result.hostsCompared = result.reputation ? hosts.size : null;
    result.hidden = hidden.size;

    if (viewers.size && reason !== "toolbar") {
      const snapshot = JSON.stringify(result);
      if (snapshot !== previousSnapshot) {
        previousSnapshot = snapshot;
        for (const port of viewers) port.postMessage({ type: "changed", result });
      }
    }

    const risky = alerts && !muted && !trusted && result.level === 2;
    if (risky && !recordedHighRisk) {
      recordedHighRisk = true;
      chrome.runtime.sendMessage({ type: "stat", key: "highRiskWarnings" }).catch(() => {});
    }
    if (lastBadge !== risky) {
      lastBadge = risky;
      chrome.runtime.sendMessage({ type: "badge", risky }).catch(() => {});
    }
    if ((!risky || dismissed) && banner) {
      banner.remove();
      banner = null;
    }
    if (risky && !dismissed && !banner && document.body) {
      banner = document.createElement("div");
      banner.dataset.serynUi = "true";
      banner.style.cssText = "all:initial;position:fixed;inset:14px 14px auto auto;z-index:2147483647";
      const box = warningRoot(banner);
      const note = document.createElement("aside");
      note.setAttribute("role", "alert");
      const head = makeBrandHeader("High risk detected", "Proceed with caution");
      const advice = document.createElement("p");
      advice.textContent = "Avoid sharing personal details on this page. Open the Seryn toolbar to inspect the evidence.";
      const actions = document.createElement("div");
      actions.className = "actions";
      const leave = document.createElement("button");
      leave.className = "danger";
      leave.textContent = "Leave this page";
      leave.onclick = event => { if (event.isTrusted) location.replace("about:blank"); };
      const close = document.createElement("button");
      close.textContent = "Dismiss";
      close.onclick = () => { dismissed = true; update(); };
      actions.append(leave, close);
      note.append(head, advice, actions);
      box.append(note);
      document.body.append(banner);
    }
    const scheme = theme === "system" ? "light dark" : theme;
    if (banner && banner.style.colorScheme !== scheme) banner.style.colorScheme = scheme;
    return result;
  }

  chrome.runtime.onMessage.addListener((msg, sender, reply) => {
    if (sender.id !== chrome.runtime.id) return;
    if (msg.type === "leave-page") {
      if (sender.url !== chrome.runtime.getURL("popup.html") || msg.navigationStart !== performance.timeOrigin) {
        reply({ leaving: false });
        return;
      }
      const address = location.href;
      update().then(result => {
        const leaving = result.level === 2 && location.href === address;
        reply({ leaving });
        if (leaving) location.replace("about:blank");
      }, () => reply({ leaving: false }));
      return true;
    }
    if (!["scan", "status", "hide", "restore"].includes(msg.type)) return;
    if (msg.type === "hide") {
      const foundOverlays = overlays();
      for (const el of foundOverlays) {
        hidden.set(el, {
          display: el.style.getPropertyValue("display"),
          priority: el.style.getPropertyPriority("display"),
          modal: el.matches("dialog:modal")
        });
        if (hidden.get(el).modal) el.close();
        el.style.setProperty("display", "none", "important");
      }
      if (foundOverlays.length) {
        chrome.runtime.sendMessage({ type: "stat", key: "overlaysHidden" }).catch(() => {});
      }
    }
    if (msg.type === "restore") {
      for (const [el, original] of hidden) {
        if (el.isConnected) {
          el.style.setProperty("display", original.display, original.priority);
          if (original.modal && !el.open) {
            try { el.showModal(); } catch { /* Ignore invalid dialog state. */ }
          }
        }
      }
      hidden.clear();
    }
    update(msg.type === "scan" ? "toolbar" : undefined).then(reply);
    return true;
  });

  const preferenceKeys = ["alerts", "pageWarnings", "linkWarnings", "hoverHints", "theme", siteKey, trustedKey];
  let preferenceRevision = 0;
  async function syncPreferences(reason) {
    const revision = ++preferenceRevision;
    const values = await chrome.storage.local.get(preferenceKeys);
    if (revision !== preferenceRevision) return;
    const prefs = warningPreferences(values);
    alerts = prefs.pageWarnings;
    guard = prefs.linkWarnings;
    hoverHints = prefs.hoverHints;
    muted = values[siteKey] === true;
    trusted = values[trustedKey] === true;
    theme = values.theme || "system";
    if (warningDialog) warningDialog.style.colorScheme = theme === "system" ? "light dark" : theme;
    if (hoverHost) hoverHost.style.colorScheme = theme === "system" ? "light dark" : theme;
    if (muted || trusted || !hoverHints) hideHoverHint();
    if (muted || trusted || !guard) {
      approvedClick = undefined;
      if (warningDialog?.open) warningDialog.close();
    }
    update(reason);
  }

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && preferenceKeys.some(key => key in changes)) syncPreferences("Settings changed");
  });
  syncPreferences("Scanner started");

  let pendingReason;
  function queueScan(reason) {
    if (!timer || reason === "Page address changed") pendingReason = reason;
    if (!timer) timer = setTimeout(() => { timer = null; update(pendingReason); }, 600);
  }

  // A client-side navigation may reuse the entire DOM, including relative links.
  let lastAddress = location.href;
  let lastPath = location.pathname;
  window.navigation?.addEventListener("currententrychange", () => {
    if (lastAddress === location.href) return;
    lastAddress = location.href;
    if (location.pathname !== lastPath) {
      lastPath = location.pathname;
      dismissed = false;
      recordedHighRisk = false;
    }
    queueScan("Page address changed");
  });

  function isOwnNode(node) {
    return node === banner || node === warningHost || node === hoverHost ||
      (node?.nodeType === 1 && node.dataset?.serynUi === "true");
  }

  function isRelevantMutation(record) {
    if (isOwnNode(record.target)) return false;
    if (record.type === "childList") {
      for (const node of record.addedNodes) if (!isOwnNode(node)) return true;
      for (const node of record.removedNodes) if (!isOwnNode(node)) return true;
      return false;
    }
    return true;
  }

  new MutationObserver(records => {
    if (records.some(isRelevantMutation)) queueScan("Page changed");
  }).observe(document.documentElement, {
    childList: true,
    subtree: true,
    characterData: true,
    attributes: true,
    attributeFilter: [
      "type", "autocomplete", "action", "formaction", "formmethod", "disabled",
      "form", "id", "href", "method", "name", "class", "open", "style", "hidden",
      "aria-label", "aria-labelledby", "placeholder", "for", "role", "aria-modal"
    ]
  });

  addEventListener("pageshow", event => {
    if (event.persisted) {
      lastBadge = undefined;
      update("Page restored");
    }
  });
})();
