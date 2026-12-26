const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const scanner = vm.createContext({ URL, atob: s => Buffer.from(s, "base64").toString("binary") });
for (const filename of ["vendor/tldts/index.umd.min.js", "heuristics.js", "link-check.js"]) {
  vm.runInContext(fs.readFileSync(path.join(__dirname, "..", filename), "utf8"), scanner);
}

for (const [label, destination, mismatch] of [
  ["https://help.example.co.uk", "https://login.example.co.uk", false],
  ["https://one.github.io", "https://two.github.io", true],
  ["https://example.com", "https://example.com.unrelated.test", true],
  ["Read our documentation", "https://docs.example.org", false],
]) {
  test(label + " → " + destination, () => {
    const result = scanner.misleadingLink({textContent:label, href:destination});
    assert.equal(Boolean(result), mismatch);
  });
}

const wrap = destination => "https://www.google.com/url?q=" + encodeURIComponent(destination);
const duck = destination => "https://duckduckgo.com/l/?uddg=" + encodeURIComponent(destination);

test("compares the displayed site to the embedded destination through nested wrappers", () => {
  const href = wrap(duck("https://docs.example.org/path?a=1&b=2"));
  assert.equal(scanner.linkDestination(href).target.href, "https://docs.example.org/path?a=1&b=2");
  assert.equal(scanner.misleadingLink({textContent:"https://example.org", href}), null);
  assert.equal(scanner.misleadingLink({textContent:"https://another.test", href}).actual, "docs.example.org");
});

test("leaves ambiguous, unsupported and look-alike wrapper addresses intact", () => {
  for (const href of [wrap("https://one.test") + "&url=https://two.test",
    wrap("javascript:void(0)"), wrap("not a URL"), wrap("https://one.test").replace("google.com","google.com.example.org")]) {
    assert.equal(scanner.linkDestination(href).target.href, href);
  }
});

test("a protected domain followed by another suffix produces an explainable address finding", () => {
  const href = "https://login.paypal.com.accounts.example/";
  const address = scanner.inspectAddress(href);
  assert.equal(address.level, 1);
  assert.match(address.findings[0].detail, /outside that domain/);
  assert.equal(scanner.inspectAddress(href, {passwordPrompt:true}).level, 2);
  assert.equal(scanner.inspectAddress(href, {passwordPrompt:false}).level, 1);
});

test("domain comparison respects DNS labels, trailing dots, and recognized suffixes", () => {
  for (const host of ["paypal.com", "login.paypal.com.", "notpaypal.com.example", "example.org"]) {
    assert.equal(scanner.embeddedBrandDomain(host), null);
  }
  assert.equal(scanner.embeddedBrandDomain("PAYPAL.COM.accounts.example."), "paypal.com");
});

test("checks rendered www labels and ignores hidden DOM text", () => {
  const anchor = {innerText:"www.paypal.com/login", textContent:"www.paypal.com/login extra", href:"https://unrelated.example/"};
  assert.equal(scanner.misleadingLink(anchor).shown, "www.paypal.com");
  assert.equal(scanner.misleadingLink({...anchor, href:"https://accounts.paypal.com/"}), null);
  assert.equal(scanner.misleadingLink({...anchor, innerText:"Read www.paypal.com for help"}), null);
});

test("HTTP password prompts are high risk even when their submission route is secure", () => {
  const inspect = (url, visible) => scanner.inspectAddress(url, {passwordPrompt:visible, insecureForm:false}).level;
  assert.equal(inspect("http://accounts.example", true), 2);
  assert.equal(inspect("http://accounts.example", false), 1);
  assert.equal(inspect("https://accounts.example", true), 0);
  assert.equal(inspect("http://localhost", true), 0);
});

test("YouTube redirect inspection accepts one unambiguous HTTP destination", () => {
  const url = "https://www.youtube.com/redirect?q=https%3A%2F%2Fshop.example%2F";
  assert.equal(scanner.linkDestination(wrap(url)).target.hostname, "shop.example");
  for (const href of [url + "&q=https://other.test", url.replace(".com/", ".com.example/"),
    url.replace("redirect?", "watch?"), url.replace("https%3A%2F%2Fshop.example%2F", "javascript:alert(1)")]) {
    assert.equal(scanner.linkDestination(href).target.href, href);
  }
});

test("click index matches listed parents and complete DNS labels", () => {
  const hosts = ["a.example", "bad.example", "z.example"];
  for (const name of ["A.EXAMPLE.", "nested.bad.example", "z.example"]) {
    assert.equal(scanner.isListedClickHost(name, hosts), true);
  }
  for (const name of ["notbad.example", "bad.example.org", "127.0.0.1", "localhost"]) {
    assert.equal(scanner.isListedClickHost(name, hosts), false);
  }
});

test("unwraps regional Google, Meta, and Outlook SafeLinks redirect wrappers", () => {
  assert.equal(
    scanner.linkDestination("https://www.google.co.in/url?q=https%3A%2F%2Fdocs.example.org%2F").target.hostname,
    "docs.example.org"
  );
  assert.equal(
    scanner.linkDestination("https://l.facebook.com/l.php?u=https%3A%2F%2Fshop.example%2Fitem").target.hostname,
    "shop.example"
  );
  assert.equal(
    scanner.linkDestination("https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fportal.example%2Flogin").target.hostname,
    "portal.example"
  );
  // Look-alike hosts must remain untouched
  const fake = "https://www.google.co.in.evil.example/url?q=https%3A%2F%2Fdocs.example.org%2F";
  assert.equal(scanner.linkDestination(fake).target.href, fake);
});

test("expanded brand-in-host and URL shortener detection", () => {
  for (const host of ["amazon.com", "coinbase.com", "discord.com", "chase.com", "fedex.com"]) {
    assert.equal(scanner.embeddedBrandDomain("secure." + host + ".verify.example"), host);
  }
  assert.equal(scanner.inspectAddress("https://rb.gy/abc123").findings[0].id, "short-link");
  assert.equal(scanner.inspectAddress("https://shorturl.at/xyz").findings[0].id, "short-link");
  assert.equal(scanner.inspectAddress("https://example.org/").protocol, "https");
  assert.equal(scanner.inspectAddress("http://127.0.0.1:8000/").protocol, "local");
});

test("recovery secret detector distinguishes scam education from direct solicitation", () => {
  assert.equal(scanner.requestsRecoverySecret("Scammers often ask you to enter your recovery phrase."), false);
  assert.equal(scanner.requestsRecoverySecret("Never let anyone ask you to paste your seed phrase."), false);
  assert.equal(scanner.requestsRecoverySecret("To unlock your wallet, enter your recovery phrase below."), true);
  assert.equal(scanner.requestsRecoverySecret("Never share your phrase elsewhere. Paste your private key here."), true);
});

test("detects Punycode homographs, ASCII confusables, typosquats, and brand-lure domains", () => {
  // Real Cyrillic 'аррӏе.com' (xn--80ak6aa92e.com) -> Apple homograph (High risk even without password prompt)
  const appleHomo = scanner.inspectAddress("https://xn--80ak6aa92e.com/");
  assert.equal(appleHomo.level, 2);
  assert.ok(appleHomo.findings.some(f => f.id === "homograph-host"));

  // ASCII confusables
  for (const host of ["paypa1.com", "rnicrosoft.com", "arnazon.com", "g00gle.com", "app1e.com", "netf1ix.com"]) {
    const res = scanner.inspectAddress("https://" + host + "/");
    assert.equal(res.level, 1, host + " should be caution on address");
    assert.ok(res.findings.some(f => f.id === "typosquat-host"), host);
    assert.equal(scanner.inspectAddress("https://" + host + "/", { passwordPrompt: true }).level, 2, host + " should escalate on password prompt");
  }

  // Edit-distance typosquats
  for (const host of ["paypall.com", "gogle.com", "microsft.com", "amzon.com", "discrd.com", "coinbas.com", "drpbox.com"]) {
    const res = scanner.inspectAddress("https://" + host + "/");
    assert.equal(res.level, 1, host);
    assert.ok(res.findings.some(f => f.id === "typosquat-host"), host);
  }

  // Hyphenated brand-lure compounds
  for (const host of ["paypal-verify.com", "microsoft-support.xyz", "apple-id-reset.top", "chase-security.net"]) {
    const res = scanner.inspectAddress("https://" + host + "/");
    assert.equal(res.level, 1, host);
    assert.ok(res.findings.some(f => f.id === "brand-lure-host"), host);
    assert.equal(scanner.inspectAddress("https://" + host + "/", { passwordPrompt: true }).level, 2, host);
  }
});

test("look-alike detector avoids false positives on official and ordinary domains", () => {
  const safe = [
    "paypal.com", "www.paypal.com", "paypal.co.uk",
    "google.com", "accounts.google.com", "google.co.in",
    "amazon.com", "amazon.co.uk", "amazon.in",
    "apple.com", "icloud.com", "github.com", "docs.github.com",
    "microsoft.com", "login.microsoftonline.com", "outlook.office.com",
    "stripe.com", "checkout.stripe.dev", "example.org", "wikipedia.org",
    "hicloud.com", "pcloud.com",
    "apply.com", "phase.com", "strip.com", "team.com", "stream.com", "maple.org"
  ];
  for (const host of safe) {
    assert.equal(scanner.lookalikeBrand(host), null, host + " should not be flagged");
  }
});

test("compiled Bloom click index has zero false negatives and compact footprint", () => {
  const bloomPath = path.join(__dirname, "..", "data", "click-index.js");
  const bloomSrc = fs.readFileSync(bloomPath, "utf8");
  assert.ok(Buffer.byteLength(bloomSrc, "utf8") < 30000, "Expected compact <30 KB click-index.js");
  vm.runInContext(bloomSrc, scanner);
  const fakes = fs.readFileSync(path.join(__dirname, "..", "data", "fake-onlydomains.txt"), "utf8")
    .split(/\r?\n/)
    .filter(line => line && !line.startsWith("#"));
  for (const host of fakes) {
    assert.equal(scanner.isListedClickHost(host, scanner.scamHostBloom), true, "Missed " + host);
  }
  assert.equal(scanner.isListedClickHost("SUB." + fakes[0].toUpperCase() + ".", scanner.scamHostBloom), true);
  assert.equal(scanner.isListedClickHost("example.org", scanner.scamHostBloom), false);
});

test("detects hotlinked brand assets, spoofed brand copyright footers, and raw public IP targets", () => {
  assert.deepEqual(
    { ...scanner.brandAssetMatch(["https://www.paypalobjects.com/en_US/i/icon/pp_favicon_x.ico"], "evil.example") },
    { brand: "PayPal", assetHost: "www.paypalobjects.com" }
  );
  assert.equal(scanner.brandAssetMatch(["https://www.paypalobjects.com/icon.ico"], "www.paypal.com"), null);
  assert.equal(scanner.brandAssetMatch(["https://fonts.gstatic.com/s/inter.woff2"], "evil.example"), null);

  assert.equal(scanner.brandCopyrightMatch("© 2026 PayPal, Inc. All rights reserved.", "evil.example"), "PayPal");
  assert.equal(scanner.brandCopyrightMatch("Copyright © Microsoft Corporation", "evil.example"), "Microsoft");
  assert.equal(scanner.brandCopyrightMatch("© 2026 MyShop LLC. All rights reserved.", "myshop.example"), null);
  assert.equal(scanner.brandCopyrightMatch("© 2026 PayPal, Inc.", "www.paypal.com"), null);

  assert.equal(scanner.isPublicIpHost("203.0.113.10"), true);
  assert.equal(scanner.isPublicIpHost("127.0.0.1"), false);
  assert.equal(scanner.isPublicIpHost("192.168.1.1"), false);
  assert.equal(scanner.isPublicIpHost("10.0.0.5"), false);
  assert.equal(scanner.isPublicIpHost("[::1]"), false);
  assert.equal(scanner.inspectAddress("https://evil.example/", { passwordPrompt: true, ipFormTarget: "203.0.113.10" }).level, 2);
});

test("detects double-extension malware lures and high-risk script/shortcut downloads", () => {
  for (const url of [
    "https://files.example/invoice_2026.pdf.exe",
    "https://files.example/photo%20copy.jpg.scr",
    "https://files.example/receipt.docx.vbs",
    "https://files.example/update.hta",
    "https://files.example/shortcut.lnk"
  ]) {
    const info = scanner.riskyDownloadInfo(url);
    assert.ok(info && info.level === 2, url + " should be flagged high risk");
  }
  assert.equal(scanner.riskyDownloadInfo("https://files.example/download", "report.pdf.exe").kind, "double-extension");
  // Ordinary legitimate downloads stay clean
  for (const url of [
    "https://files.example/report.pdf",
    "https://files.example/setup.exe",
    "https://files.example/archive.zip",
    "https://cdn.example/app.min.js",
    "https://files.example/notes.txt"
  ]) {
    assert.equal(scanner.riskyDownloadInfo(url), null, url + " should not be flagged");
  }
  assert.equal(scanner.inspectAddress("https://files.example/invoice.pdf.exe").level, 2);
  assert.equal(scanner.inspectAddress("https://example.org/", { urgencyLure: true }).level, 2);
});

test("inspectMetaRefresh flags risky external redirects and ignores same-site refreshes", () => {
  assert.equal(scanner.inspectMetaRefresh("5; url=/status", "https://app.example/home"), null);
  assert.equal(scanner.inspectMetaRefresh("0; url=https://app.example/next", "https://app.example/home"), null);
  assert.equal(scanner.inspectMetaRefresh("0; url='https://paypa1.com/login'", "https://app.example/").level, 2);
  assert.equal(scanner.inspectMetaRefresh("0; url=https://dl.example/doc.pdf.exe", "https://app.example/").level, 2);
  assert.equal(scanner.inspectMetaRefresh("2; url=https://bit.ly/abc123", "https://app.example/").level, 1);
  assert.equal(scanner.inspectMetaRefresh("0; url=https://normal-partner.example/", "https://app.example/"), null);
});

test("detects crypto-drainer lures while exempting official domains and warnings", () => {
  assert.equal(scanner.isCryptoDrainerLure("Connect your MetaMask wallet now to claim your airdrop!", "fake-airdrop.example"), true);
  assert.equal(scanner.isCryptoDrainerLure("Synchronize wallet via WalletConnect to avoid lock.", "rectify-dapp.example"), true);
  assert.equal(scanner.isCryptoDrainerLure("Connect your wallet to claim rewards", "metamask.io"), false);
  assert.equal(scanner.isCryptoDrainerLure("Never connect your MetaMask wallet to sites asking you to claim an airdrop.", "blog.example"), false);
  assert.equal(scanner.inspectAddress("https://evil.example/", { cryptoDrainer: true }).level, 2);
  assert.equal(scanner.inspectAddress("https://evil.example/", { paymentPageHttp: true }).level, 2);
  assert.equal(scanner.inspectAddress("https://evil.example/", { paymentCrossSite: "collector.example" }).level, 1);
});
