// Match complete domain labels only. A protected name before another suffix
// does not make the destination part of that protected domain.
(() => {
  const protectedDomains = new Set([
    "paypal.com", "google.com", "github.com", "microsoft.com", "live.com",
    "microsoftonline.com", "apple.com", "icloud.com", "netflix.com", "irs.gov",
    "amazon.com", "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com",
    "stripe.com", "coinbase.com", "binance.com", "facebook.com", "instagram.com",
    "discord.com", "steampowered.com", "dropbox.com", "adobe.com", "linkedin.com",
    "fedex.com", "ups.com", "usps.com", "dhl.com"
  ]);

  globalThis.embeddedBrandDomain = function (hostname) {
    const labels = hostname.toLowerCase().replace(/\.$/, "").split(".");
    const suffix = labels.slice(-2).join(".");
    if (protectedDomains.has(suffix)) return null;
    for (let i = 0; i < labels.length - 2; i++) {
      const candidate = labels[i] + "." + labels[i + 1];
      if (protectedDomains.has(candidate)) return candidate;
    }
    return null;
  }
})();

// Local RFC 3492 Punycode decoder + homograph, confusable, typosquat, and brand-lure detection.
(() => {
  const MAX_INT = 0x7fffffff;
  const BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700, INITIAL_BIAS = 72, INITIAL_N = 128;

  function adaptBias(delta, numPoints, firstTime) {
    delta = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    let k = 0;
    while (delta > ((BASE - TMIN) * TMAX) >> 1) {
      delta = Math.floor(delta / (BASE - TMIN));
      k += BASE;
    }
    return k + Math.floor(((BASE - TMIN + 1) * delta) / (delta + SKEW));
  }

  function decodePunycodeLabel(label) {
    if (!label.startsWith("xn--")) return label;
    const input = label.slice(4);
    const output = [];
    const basicEnd = input.lastIndexOf("-");
    if (basicEnd > 0) {
      for (let i = 0; i < basicEnd; i++) {
        const code = input.charCodeAt(i);
        if (code >= 0x80) return label;
        output.push(code);
      }
    }
    let n = INITIAL_N, i = 0, bias = INITIAL_BIAS, idx = basicEnd > 0 ? basicEnd + 1 : 0;
    while (idx < input.length) {
      const oldi = i;
      let w = 1;
      for (let k = BASE; ; k += BASE) {
        if (idx >= input.length) return label;
        const c = input.charCodeAt(idx++);
        const digit = c - 48 < 10 ? c - 22 : c - 65 < 26 ? c - 65 : c - 97 < 26 ? c - 97 : BASE;
        if (digit >= BASE || digit > Math.floor((MAX_INT - i) / w)) return label;
        i += digit * w;
        const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
        if (digit < t) break;
        const baseMinusT = BASE - t;
        if (w > Math.floor(MAX_INT / baseMinusT)) return label;
        w *= baseMinusT;
      }
      const outLen = output.length + 1;
      bias = adaptBias(i - oldi, outLen, oldi === 0);
      if (Math.floor(i / outLen) > MAX_INT - n) return label;
      n += Math.floor(i / outLen);
      i %= outLen;
      if (n > 0x10ffff) return label;
      output.splice(i++, 0, n);
    }
    try { return String.fromCodePoint(...output); } catch { return label; }
  }

  // Cyrillic, Greek, and common visual confusables mapped to ASCII skeleton letters.
  const confusableMap = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j", "\u04cf": "l", "\u04bb": "h",
    "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b", "\u0433": "r",
    "\u043f": "n", "\u0451": "e", "\u0454": "e", "\u0457": "i", "\u0501": "d", "\u051b": "q",
    "\u051d": "w", "\u0527": "h", "\u0561": "a", "\u0570": "h", "\u0578": "n", "\u057d": "u",
    "\u0585": "o", "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v",
    "\u03ba": "k", "\u03b9": "i", "\u03c4": "t", "\u03c7": "x", "\u03c5": "u", "\u0131": "i",
    "\u017f": "s", "\u0261": "g", "\u0251": "a", "\u0252": "a", "\u025b": "e", "\u028f": "y"
  };

  function toAsciiSkeleton(str) {
    let out = "";
    for (const ch of str.normalize("NFKC")) {
      out += confusableMap[ch] || ch;
    }
    return out;
  }

  function asciiFold(str) {
    return str
      .replace(/rn/g, "m")
      .replace(/vv/g, "w")
      .replace(/0/g, "o")
      .replace(/1/g, "l")
      .replace(/3/g, "e")
      .replace(/4/g, "a")
      .replace(/5/g, "s")
      .replace(/6/g, "g")
      .replace(/7/g, "t")
      .replace(/8/g, "b");
  }

  function damerauLevenshtein(a, b) {
    const m = a.length, n = b.length;
    if (Math.abs(m - n) > 2) return 99;
    const d = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
    for (let i = 0; i <= m; i++) d[i][0] = i;
    for (let j = 0; j <= n; j++) d[0][j] = j;
    for (let i = 1; i <= m; i++) {
      for (let j = 1; j <= n; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
          d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
        }
      }
    }
    return d[m][n];
  }

  // Canonical brand -> official root domains (for exact-match exemption).
  const officialBrandDomains = {
    paypal: ["paypal.com", "paypal.co.uk", "paypal.de", "paypal.fr", "paypal.ca", "paypal.com.au", "paypal.me"],
    google: ["google.com", "google.co.uk", "google.co.in", "google.de", "google.fr", "google.ca", "google.co.jp", "google.com.au", "google.com.br", "google.es", "google.it", "google.nl", "google.pl", "google.ru"],
    github: ["github.com", "github.io", "github.dev"],
    microsoft: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "azure.com"],
    netflix: ["netflix.com"],
    amazon: ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.ca", "amazon.fr", "amazon.co.jp", "amazon.com.au", "amazon.es", "amazon.it", "amazon.nl", "amazon.com.br", "amazon.com.mx"],
    apple: ["apple.com", "icloud.com"],
    icloud: ["icloud.com", "apple.com"],
    chase: ["chase.com"],
    bankofamerica: ["bankofamerica.com"],
    wellsfargo: ["wellsfargo.com"],
    citibank: ["citibank.com", "citi.com"],
    stripe: ["stripe.com", "stripe.dev"],
    coinbase: ["coinbase.com"],
    binance: ["binance.com", "binance.us"],
    facebook: ["facebook.com", "fb.com"],
    instagram: ["instagram.com"],
    discord: ["discord.com", "discordapp.com", "discord.gg"],
    steampowered: ["steampowered.com", "steamcommunity.com"],
    dropbox: ["dropbox.com"],
    adobe: ["adobe.com"],
    linkedin: ["linkedin.com"],
    fedex: ["fedex.com"],
    ups: ["ups.com"],
    usps: ["usps.com"],
    dhl: ["dhl.com"],
    whatsapp: ["whatsapp.com"],
    telegram: ["telegram.org"],
    shopify: ["shopify.com", "myshopify.com"],
    spotify: ["spotify.com"],
    americanexpress: ["americanexpress.com", "amex.com"],
    capitalone: ["capitalone.com"],
    revolut: ["revolut.com"],
    robinhood: ["robinhood.com"],
    metamask: ["metamask.io"],
    kraken: ["kraken.com"],
    openai: ["openai.com", "chatgpt.com"],
    cloudflare: ["cloudflare.com"],
    youtube: ["youtube.com"],
    twitch: ["twitch.tv"]
  };

  // Brands eligible for fuzzy edit-distance checks (length >= 6, low collision with real domains).
  const fuzzyBrands = [
    "paypal", "google", "github", "microsoft", "netflix", "amazon",
    "bankofamerica", "wellsfargo", "citibank", "coinbase", "binance", "facebook",
    "instagram", "discord", "steampowered", "dropbox", "linkedin", "whatsapp",
    "telegram", "shopify", "spotify", "americanexpress", "capitalone", "revolut",
    "robinhood", "metamask", "kraken", "openai", "cloudflare", "youtube", "twitch"
  ];

  // Hyphenated brand-lure words commonly registered for credential/payment phishing.
  const lureWordRe = /^(?:login|log-in|signin|sign-in|verify|verification|secure|security|account|accounts|update|support|auth|wallet|billing|help|reset|confirm|portal|service|service-center|recovery|password|claim|alert|id)$/;

  function extractSld(hostname) {
    const clean = hostname.toLowerCase().replace(/\.$/, "");
    if (!clean || /^[\d.:[\]]+$/.test(clean) || clean === "localhost") return null;
    const labels = clean.split(".");
    if (labels.length < 2) return null;
    const twoPart = /^(?:co|com|org|net|gov|edu|ac)\.[a-z]{2}$/.test(labels.slice(-2).join("."));
    const sldIndex = twoPart && labels.length >= 3 ? labels.length - 3 : labels.length - 2;
    const registrable = labels.slice(sldIndex).join(".");
    return { label: labels[sldIndex], registrable, labels };
  }

  function isOfficial(brand, registrable) {
    return (officialBrandDomains[brand] || []).includes(registrable);
  }

  const lookalikeCache = new Map();
  globalThis.lookalikeBrand = function (hostname) {
    const cacheKey = hostname.toLowerCase().replace(/\.$/, "");
    if (lookalikeCache.has(cacheKey)) return lookalikeCache.get(cacheKey);
    const result = computeLookalike(cacheKey);
    if (lookalikeCache.size > 512) lookalikeCache.clear();
    lookalikeCache.set(cacheKey, result);
    return result;
  };

  function computeLookalike(hostname) {
    const info = extractSld(hostname);
    if (!info) return null;
    const { label, registrable } = info;
    const isPunycode = label.startsWith("xn--");
    const decoded = isPunycode ? decodePunycodeLabel(label) : label;
    const skeleton = toAsciiSkeleton(decoded);

    // 1. Unicode / Punycode homograph (e.g., xn--80ak6aa92e.com -> apple.com)
    if (isPunycode && skeleton !== label) {
      const foldedSkel = asciiFold(skeleton);
      for (const brand of Object.keys(officialBrandDomains)) {
        if (brand.length >= 4 && (skeleton === brand || foldedSkel === brand || foldedSkel === brand.replace(/l/g, "i"))) {
          if (!isOfficial(brand, registrable)) {
            return { kind: "homograph", brand, display: decoded, target: officialBrandDomains[brand][0] };
          }
        }
      }
      // Also check mixed-script or hyphenated Punycode containing a brand
      for (const brand of Object.keys(officialBrandDomains)) {
        if (brand.length >= 5 && skeleton.includes(brand) && !isOfficial(brand, registrable)) {
          return { kind: "homograph", brand, display: decoded, target: officialBrandDomains[brand][0] };
        }
      }
    }

    // 2. ASCII visual confusables (e.g., paypa1.com, rnicrosoft.com, g00gle.com, arnazon.com)
    const folded = asciiFold(label);
    const foldedAlt = label.replace(/rn/g, "m").replace(/vv/g, "w").replace(/0/g, "o").replace(/1/g, "i");
    for (const brand of Object.keys(officialBrandDomains)) {
      if (brand.length < 4 || label === brand) continue;
      if (folded === brand || foldedAlt === brand) {
        if (!isOfficial(brand, registrable)) {
          return { kind: "confusable", brand, display: label, target: officialBrandDomains[brand][0] };
        }
      }
    }

    // 3. Hyphenated brand-lure domain (e.g., paypal-verify.com, apple-id-reset.xyz)
    if (label.includes("-")) {
      const parts = label.split("-").filter(Boolean);
      for (const brand of Object.keys(officialBrandDomains)) {
        if (brand.length < 4 || isOfficial(brand, registrable)) continue;
        const brandIdx = parts.indexOf(brand);
        if (brandIdx === -1) continue;
        if (parts.some((part, i) => i !== brandIdx && lureWordRe.test(part))) {
          return { kind: "brand-lure", brand, display: label, target: officialBrandDomains[brand][0] };
        }
      }
    }

    // 4. Damerau-Levenshtein typosquat (unambiguous brands only)
    for (const brand of fuzzyBrands) {
      if (label === brand || isOfficial(brand, registrable)) continue;
      if (label.length < 5) continue;
      const dist = damerauLevenshtein(label, brand);
      const maxDist = brand.length >= 11 ? 2 : 1;
      if (dist > 0 && dist <= maxDist) {
        return { kind: "typosquat", brand, display: label, target: officialBrandDomains[brand][0], distance: dist };
      }
    }
    return null;
  }
})();

// Common URL shorteners that obscure the final destination.
const shortenerHosts = new Set([
  "bit.ly", "t.co", "tinyurl.com", "ow.ly", "is.gd", "buff.ly",
  "rb.gy", "cutt.ly", "shorturl.at", "rebrand.ly", "t.ly", "goo.gl"
]);

// Inspect embedded HTTP destinations in recognized redirect wrappers, without visiting them.
globalThis.linkDestination = function (address) {
  let target = new URL(address);
  const wrapper = target.hostname;
  for (let depth = 0; depth < 3; depth++) {
    let keys;
    const host = target.hostname.toLowerCase();
    if ((host === "google.com" || host === "www.google.com" ||
        /^(?:www\.)?google\.(?:co\.[a-z]{2}|com\.[a-z]{2}|[a-z]{2})$/.test(host)) &&
        target.pathname === "/url") {
      keys = ["q", "url"];
    } else if (host === "duckduckgo.com" && target.pathname === "/l/") {
      keys = ["uddg"];
    } else if (["www.youtube.com", "m.youtube.com", "youtube.com"].includes(host) && target.pathname === "/redirect") {
      keys = ["q"];
    } else if (["l.facebook.com", "lm.facebook.com", "l.instagram.com"].includes(host) && target.pathname === "/l.php") {
      keys = ["u"];
    } else if (/^[a-z0-9-]+\.safelinks\.protection\.outlook\.com$/.test(host)) {
      keys = ["url"];
    } else break;
    if (!["https:", "http:"].includes(target.protocol) || target.username || target.password || target.port) break;
    const values = keys.flatMap(key => target.searchParams.getAll(key));
    if (values.length !== 1 || !/^https?:\/\//i.test(values[0])) break;
    try { target = new URL(values[0]); } catch { break; }
  }
  return { target, wrapper };
};

globalThis.applyReputation = function (result, reply) {
  if (!result) return result;
  result.reputation = Array.isArray(reply?.matches);
  if (result.reputation) {
    result.listUpdated = reply.updated;
    result.domainCount = reply.domainCount;
  }
  for (const host of reply?.matches || []) {
    const current = host === result.host;
    const level = current ? 2 : 1;
    const detail = current
      ? "This hostname matches HaGeZi’s Fake domain list."
      : "A page link points to " + host + ", which matches HaGeZi’s Fake domain list.";
    result.findings.push({ id: current ? "listed-site" : "listed-link", area: "Reputation", level, detail });
    result.level = Math.max(result.level, level);
  }
  return result;
};

// Shared by the toolbar and the isolated content script.
globalThis.inspectAddress = function (address, page) {
  const findings = [];
  const add = (id, area, level, detail) => findings.push({ id, area, level, detail });
  let url;
  try { url = new URL(address); } catch { return null; }
  if (!["https:", "http:"].includes(url.protocol)) return null;
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(host);
  const embedded = embeddedBrandDomain(host);
  if (embedded) {
    add("brand-in-host", "Address", page?.passwordPrompt ? 2 : 1,
      host + " contains " + embedded + " but is outside that domain." +
      (page?.passwordPrompt ? " This page also asks for a password." : ""));
  }
  const lookalike = lookalikeBrand(host);
  if (lookalike) {
    if (lookalike.kind === "homograph") {
      add("homograph-host", "Address", 2,
        host + " uses international look-alike characters resembling " + lookalike.target + ".");
    } else if (lookalike.kind === "confusable") {
      add("typosquat-host", "Address", page?.passwordPrompt ? 2 : 1,
        host + " uses look-alike letters or digits resembling " + lookalike.target + "." +
        (page?.passwordPrompt ? " This page also asks for a password." : ""));
    } else if (lookalike.kind === "brand-lure") {
      add("brand-lure-host", "Address", page?.passwordPrompt ? 2 : 1,
        host + " pairs the name “" + lookalike.brand + "” with sign-in or security words outside " + lookalike.target + ".");
    } else {
      add("typosquat-host", "Address", page?.passwordPrompt ? 2 : 1,
        host + " is spelled very similarly to " + lookalike.target + ". Check the spelling carefully.");
    }
  }
  if (url.username || url.password) {
    add("embedded-login", "Address", 2, "The address contains embedded sign-in details, which can disguise the destination.");
  }
  if (!local && url.protocol === "http:") {
    if (page?.passwordPrompt) {
      add("password-page-http", "Page", 2, "This password prompt was loaded over HTTP. The page can be altered before you enter your password.");
    } else {
      add("http-address", "Address", 1, "This connection uses unencrypted HTTP.");
    }
  }
  if (host.split(".").some(label => label.startsWith("xn--"))) {
    add("international-host", "Address", 1, "Internationalized domain. Check that the spelling matches the intended site.");
  }
  if (shortenerHosts.has(host)) {
    add("short-link", "Address", 1, "Shortened link. The final destination is unknown until opened.");
  }
  const downloadRisk = riskyDownloadInfo(address);
  if (downloadRisk) {
    add("risky-download-url", "Address", downloadRisk.level,
      downloadRisk.kind === "double-extension"
        ? "This link ends with a disguised double extension (“" + downloadRisk.filename + "”), a common malware lure."
        : "This link downloads a high-risk script or shortcut file (“" + downloadRisk.filename + "”).");
  }
  if (page) {
    if (page.visibleCode && !local && url.protocol === "http:") {
      add("code-page-http", "Page", 2, "This one-time code prompt was loaded over HTTP. The page could be altered before you enter the code.");
    }
    if (page.getCode) {
      add("code-in-url", "Page", 2, "This form can put your one-time code in the destination URL.");
    } else if (page.defaultGetCode) {
      add("code-default-route", "Page", 1, "This form leaves its submission route unspecified. A browser submission could put your one-time code in the URL. The page may handle it another way.");
    }
    if (page.insecureCode) {
      add("code-target-http", "Page", 2, "This form can send your one-time code over unencrypted HTTP.");
    }
    if (page.externalCode) {
      add("code-cross-site", "Page", 1, "The one-time code form submits to another site. Verify the sign-in provider.");
    }
    if (page.seedRequest) {
      add("wallet-secret", "Page", 2, "A recovery phrase or private key is requested alongside an input field. Sharing it can give someone control of your wallet.");
    }
    if (page.commandPrompt) {
      add("command-verification", "Page", 2, "The page asks you to open a system command tool and paste a command for verification.");
    }
    if (page.getPassword) {
      add("password-in-url", "Page", 2, "A password form uses GET. Its submitted values can appear in the destination URL.");
    } else if (page.defaultGetPassword) {
      add("password-default-route", "Page", 1, "This form leaves its submission route unspecified. A browser submission could put your password in the URL. The page may handle it another way.");
    }
    if (page.providerPassword) {
      add("provider-password", "Page", 1, "This page asks for your " + page.providerPassword +
        " password outside its standard sign-in host. Verify the site before entering it.");
    }
    if (page.impersonation) {
      add("brand-password", "Page", 2, page.impersonation + " branding accompanies a password prompt outside its recognized domains.");
    }
    if (page.prize) {
      add("prize-claim", "Page", 2, "A prize claim asks for personal information.");
    }
    if (page.threat) {
      add("legal-threat", "Page", 2, "An urgent legal threat appears alongside a request for sensitive information.");
    }
    if (page.urgencyLure) {
      add("urgency-credential-lure", "Page", 2, "Urgent account-suspension language appears alongside a suspicious sign-in form.");
    }
    if (page.insecureForm) {
      add("password-target-http", "Page", 2, "A password form is configured to send credentials over unencrypted HTTP.");
    }
    if (page.paymentPageHttp) {
      add("payment-page-http", "Page", 2, "This page asks for payment or identity details over unencrypted HTTP.");
    }
    if (page.paymentInUrl) {
      add("payment-in-url", "Page", 2, "A payment or identity form uses GET and can expose sensitive values in the URL.");
    }
    if (page.paymentTargetHttp) {
      add("payment-target-http", "Page", 2, "A payment or identity form submits sensitive details over unencrypted HTTP.");
    }
    if (page.paymentCrossSite) {
      add("payment-cross-site", "Page", 1, "A payment or identity form submits to another site (" + page.paymentCrossSite + "). Verify the processor.");
    }
    if (page.cryptoDrainer) {
      add("crypto-drainer-lure", "Page", 2, "Wallet-connect or airdrop-claim wording matches common crypto-drainer lures outside official wallet domains.");
    }
    if (page.ipFormTarget) {
      add("ip-form-target", "Page", 2, "A credential form submits directly to a raw public IP address (" + page.ipFormTarget + ").");
    }
    if (page.brandAsset) {
      add("brand-asset-mismatch", "Page", 2,
        "This sign-in page loads " + page.brandAsset.brand + " icon or preview artwork from " +
        page.brandAsset.assetHost + " while hosted on an unrelated domain.");
    }
    if (page.brandCopyright) {
      add("brand-copyright-mismatch", "Page", 2,
        "This sign-in page displays a " + page.brandCopyright + " copyright notice outside its recognized domains.");
    }
    if (page.externalForm) {
      add("password-cross-site", "Page", 1, "A password form submits to a different site. Verify the sign-in provider.");
    }
    if (page.overlay) {
      add("support-overlay", "Pop-ups", 2, "A floating warning claims an infection or device lock and directs you to contact support.");
    }
  }
  return {
    host,
    protocol: local ? "local" : url.protocol === "https:" ? "https" : "http",
    findings,
    level: Math.max(0, ...findings.map(item => item.level)),
    page: Boolean(page)
  };
};

// Detect raw public IP hosts (excluding loopback and private LAN ranges).
globalThis.isPublicIpHost = function (hostname) {
  const clean = (hostname || "").toLowerCase().replace(/\.$/, "");
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(clean);
  if (ipv4) {
    const octets = ipv4.slice(1).map(Number);
    if (octets.some(n => n > 255)) return false;
    const [a, b] = octets;
    if (a === 127 || a === 10 || a === 0) return false;
    if (a === 192 && b === 168) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 169 && b === 254) return false;
    return true;
  }
  // Bracketed IPv6 literal (exclude loopback [::1] and ULA/link-local)
  if (/^\[[0-9a-f:]+\]$/.test(clean)) {
    const inner = clean.slice(1, -1);
    if (inner === "::1" || /^fe[89ab]/i.test(inner) || /^f[cd]/i.test(inner)) return false;
    return true;
  }
  return false;
};

// Brand-exclusive asset domains for favicon / apple-touch-icon / og:image hotlink detection.
(() => {
  const brandAssets = [
    { brand: "PayPal", assetHosts: ["paypalobjects.com", "paypal.com"], officialHosts: ["paypal.com", "paypal.co.uk", "paypal.de", "paypal.fr", "paypal.ca", "paypal.com.au"] },
    { brand: "Netflix", assetHosts: ["nflxext.com", "nflxso.net", "netflix.com"], officialHosts: ["netflix.com"] },
    { brand: "GitHub", assetHosts: ["github.githubassets.com", "github.com"], officialHosts: ["github.com", "github.io"] },
    { brand: "Amazon", assetHosts: ["media-amazon.com"], officialHosts: ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.ca", "amazon.fr", "amazon.co.jp", "amazon.com.au"] },
    { brand: "Instagram", assetHosts: ["static.cdninstagram.com"], officialHosts: ["instagram.com"] },
    { brand: "Facebook", assetHosts: ["static.xx.fbcdn.net"], officialHosts: ["facebook.com", "fb.com"] },
    { brand: "Apple", assetHosts: ["apple.com", "icloud.com"], officialHosts: ["apple.com", "icloud.com"] },
    { brand: "Microsoft", assetHosts: ["microsoft.com"], officialHosts: ["microsoft.com", "live.com", "microsoftonline.com", "office.com", "azure.com"] },
    { brand: "Coinbase", assetHosts: ["coinbase.com"], officialHosts: ["coinbase.com"] },
    { brand: "Binance", assetHosts: ["binance.com"], officialHosts: ["binance.com", "binance.us"] },
    { brand: "Chase", assetHosts: ["chase.com"], officialHosts: ["chase.com"] },
    { brand: "Dropbox", assetHosts: ["dropbox.com"], officialHosts: ["dropbox.com"] },
    { brand: "Adobe", assetHosts: ["adobe.com"], officialHosts: ["adobe.com"] },
    { brand: "Discord", assetHosts: ["discord.com"], officialHosts: ["discord.com", "discordapp.com"] },
    { brand: "Steam", assetHosts: ["steampowered.com", "steamcommunity.com"], officialHosts: ["steampowered.com", "steamcommunity.com"] }
  ];

  const matchDomain = (host, list) => list.some(d => host === d || host.endsWith("." + d));

  globalThis.brandAssetMatch = function (assetUrls, pageHost) {
    const cleanPage = (pageHost || "").toLowerCase().replace(/\.$/, "");
    for (const raw of assetUrls || []) {
      let url;
      try { url = new URL(raw); } catch { continue; }
      if (!["https:", "http:"].includes(url.protocol)) continue;
      const assetHost = url.hostname.toLowerCase().replace(/\.$/, "");
      for (const entry of brandAssets) {
        if (matchDomain(cleanPage, entry.officialHosts)) continue;
        if (matchDomain(assetHost, entry.assetHosts)) {
          return { brand: entry.brand, assetHost };
        }
      }
    }
    return null;
  };

  const brandCopyrights = [
    { brand: "PayPal", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\bpaypal\b/i, officialHosts: ["paypal.com", "paypal.co.uk", "paypal.de", "paypal.fr", "paypal.ca", "paypal.com.au"] },
    { brand: "Microsoft", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\bmicrosoft\s+(?:corp(?:oration)?|inc|ltd)?\b/i, officialHosts: ["microsoft.com", "live.com", "microsoftonline.com", "office.com", "azure.com", "github.com"] },
    { brand: "Netflix", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\bnetflix\b/i, officialHosts: ["netflix.com"] },
    { brand: "Apple", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\bapple\s+(?:inc|corp(?:oration)?|computer)?\b/i, officialHosts: ["apple.com", "icloud.com"] },
    { brand: "Amazon", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\bamazon(?:\.com)?\s*(?:,?\s*inc)?\b/i, officialHosts: ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.ca", "amazon.fr", "amazon.co.jp", "amazon.com.au"] },
    { brand: "GitHub", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\bgithub\b/i, officialHosts: ["github.com", "github.io", "github.dev"] },
    { brand: "Chase", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\b(?:jpmorgan\s+)?chase\b/i, officialHosts: ["chase.com"] },
    { brand: "Coinbase", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\bcoinbase\b/i, officialHosts: ["coinbase.com"] },
    { brand: "Binance", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\bbinance\b/i, officialHosts: ["binance.com", "binance.us"] },
    { brand: "Discord", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\bdiscord\b/i, officialHosts: ["discord.com", "discordapp.com"] },
    { brand: "Adobe", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\badobe\b/i, officialHosts: ["adobe.com"] },
    { brand: "Dropbox", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\bdropbox\b/i, officialHosts: ["dropbox.com"] },
    { brand: "IRS", pattern: /(?:©|\bcopyright\b)[^.\n]{0,36}\binternal\s+revenue\s+service\b/i, officialHosts: ["irs.gov"] }
  ];

  globalThis.brandCopyrightMatch = function (text, pageHost) {
    if (!text) return null;
    const cleanPage = (pageHost || "").toLowerCase().replace(/\.$/, "");
    for (const entry of brandCopyrights) {
      if (matchDomain(cleanPage, entry.officialHosts)) continue;
      if (entry.pattern.test(text)) return entry.brand;
    }
    return null;
  };
})();

// Evaluate each instruction separately: safety advice or scam warnings may precede a real request.
globalThis.requestsRecoverySecret = function (text) {
  const requests = /\b(?:enter|paste|provide|type|submit)\s+(?:your\s+|the\s+)?(?:wallet\s+)?(?:seed phrase|recovery phrase|private key)\b/gi;
  for (const match of text.matchAll(requests)) {
    const prefix = text.slice(Math.max(0, match.index - 70), match.index);
    const negated = /\b(?:never|do not|don['’]t|should not|shouldn['’]t|avoid|stop)\s+(?:ever\s+)?(?:(?:let|allow)\s+\w+\s+(?:ask|tell|trick|get)\s+(?:you|users?|people|anyone)\s+to\s+|(?:ask|tell|let|allow)\s+\w+\s+to\s+)?$/i.test(prefix);
    const warningContext = /\b(?:scam(?:mers?)?|phish(?:ers?|ing)?|fraudsters?|attackers?|fake sites?|sites?)\s+(?:that\s+|often\s+|may\s+)?(?:ask(?:ing)?|tell(?:ing)?|trick(?:ing)?|urg(?:e|ing))\s+(?:you|users?|people|anyone)\s+to\s+$/i.test(prefix);
    if (!negated && !warningContext) return true;
  }
  return false;
};

// Detect disguised double extensions (e.g. invoice.pdf.exe) and high-risk script/shortcut downloads.
(() => {
  const doubleExtRe = /\.(?:pdf|docx?|xlsx?|pptx?|txt|csv|rtf|jpe?g|png|gif|webp|mp4|mov|mp3|zip|rar|7z)\.(exe|scr|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|lnk|pif|reg|com|jar|apk)$/i;
  const highRiskExtRe = /\.(hta|scr|lnk|pif|reg|vbs|vbe|jse|wsf|wsh)$/i;

  function checkFilename(raw) {
    if (!raw || typeof raw !== "string") return null;
    let clean = raw.split(/[\\/]/).pop() || "";
    try { clean = decodeURIComponent(clean); } catch { /* Keep raw segment. */ }
    clean = clean.trim().replace(/[. ]+$/, "");
    if (!clean || clean.length > 260) return null;
    if (doubleExtRe.test(clean)) {
      return { kind: "double-extension", filename: clean, level: 2 };
    }
    if (highRiskExtRe.test(clean)) {
      return { kind: "dangerous-type", filename: clean, level: 2 };
    }
    return null;
  }

  globalThis.riskyDownloadInfo = function (address, downloadAttr) {
    const fromAttr = checkFilename(downloadAttr);
    if (fromAttr) return fromAttr;
    if (!address || typeof address !== "string") return null;
    try {
      const url = new URL(address);
      if (!["https:", "http:"].includes(url.protocol)) return null;
      return checkFilename(url.pathname);
    } catch {
      return null;
    }
  };
})();

// Parse <meta http-equiv="refresh"> and flag suspicious external/look-alike/download redirects.
globalThis.inspectMetaRefresh = function (content, pageUrl) {
  if (!content || typeof content !== "string" || !pageUrl) return null;
  const match = /url\s*=\s*(?:"([^"]+)"|'([^']+)'|([^;\s]+))/i.exec(content);
  const rawTarget = (match?.[1] || match?.[2] || match?.[3] || "").trim();
  if (!rawTarget) return null;
  let current, target;
  try {
    current = new URL(pageUrl);
    target = linkDestination(new URL(rawTarget, current.href).href).target;
  } catch {
    return null;
  }
  if (!["http:", "https:"].includes(target.protocol)) return null;
  const curHost = current.hostname.toLowerCase().replace(/\.$/, "");
  const tgtHost = target.hostname.toLowerCase().replace(/\.$/, "");
  if (tgtHost === curHost) return null;
  const lookalike = lookalikeBrand(tgtHost);
  if (lookalike) {
    return { level: 2, targetHost: tgtHost, reason: "resembles " + lookalike.target };
  }
  const embedded = embeddedBrandDomain(tgtHost);
  if (embedded) {
    return { level: 2, targetHost: tgtHost, reason: "contains " + embedded + " outside that domain" };
  }
  const dl = riskyDownloadInfo(target.href);
  if (dl) {
    return { level: 2, targetHost: tgtHost, reason: "points to a risky file (“" + dl.filename + "”)" };
  }
  if (shortenerHosts.has(tgtHost)) {
    return { level: 1, targetHost: tgtHost, reason: "bounces through shortened link " + tgtHost };
  }
  return null;
};

// Detect common crypto-drainer / fake airdrop wallet-connect lures outside official domains.
(() => {
  const officialCryptoHosts = [
    "metamask.io", "phantom.app", "ledger.com", "trezor.io", "walletconnect.com",
    "coinbase.com", "binance.com", "binance.us", "kraken.com", "uniswap.org",
    "opensea.io", "trustwallet.com", "rainbow.me"
  ];
  const drainerActionRe = /\b(?:validate|synchronize|sync|rectify|restore|claim|verify)\s+(?:your\s+)?(?:wallet|airdrop|tokens?|allocation|rewards?)\b|\b(?:free|exclusive|urgent)\s+(?:crypto\s+)?airdrop\b/i;
  const walletCueRe = /\b(?:metamask|phantom|ledger|trezor|walletconnect|trust\s*wallet|connect\s+(?:your\s+)?wallet|web3\s*wallet)\b/i;
  const warningRe = /\b(?:never|do not|don['’]t|scam(?:mers?)?|phish(?:ing)?|beware|how to spot|avoid)\b[^.\n]{0,50}\b(?:validate|sync(?:hronize)?|rectify|claim|connect)\b/i;

  globalThis.isCryptoDrainerLure = function (text, hostname) {
    if (!text || typeof text !== "string") return false;
    const host = (hostname || "").toLowerCase().replace(/\.$/, "");
    if (officialCryptoHosts.some(d => host === d || host.endsWith("." + d))) return false;
    if (!drainerActionRe.test(text) || !walletCueRe.test(text)) return false;
    if (warningRe.test(text)) return false;
    return true;
  };
})();
