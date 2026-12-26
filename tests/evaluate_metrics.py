"""Reproducible Precision / Recall / F1 evaluation for Seryn.

Measures three clearly separated cohorts so controlled unit/feature coverage is
never conflated with wild-web phishing detection rates:
  1. Controlled browser rule-coverage suite (41 release_benchmark fixtures +
     2.0–2.3 detector fixtures) run against the packaged store ZIP.
  2. Real-world offline domain corpora (HaGeZi Fake list, HaGeZi Pop-Up Ads
     list, and tests/legitimate-hosts.txt) evaluated through the shipped
     Bloom click index, exact binary-search list, and look-alike detector.
  3. Historical independent-dataset summary computed from archived-results.json.
"""
import argparse
import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
DATA = ROOT / "data"


def metrics(tp: int, fp: int, tn: int, fn: int) -> dict:
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    specificity = tn / (tn + fp) if (tn + fp) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and (precision + recall)
        else None
    )
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "specificity": round(specificity, 4) if specificity is not None else None,
        "fpr": round(fpr, 4) if fpr is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
    }


def load_release_benchmark_cases() -> list[tuple[str, int, str]]:
    """Extract the 41 literal cases from release_benchmark.py without running it."""
    src = (TESTS / "release_benchmark.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    env: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {"password", "code"}:
                env[name] = ast.literal_eval(node.value)
            elif name == "cases":
                return eval(compile(ast.Expression(node.value), "release_benchmark.py", "eval"), {"__builtins__": {}}, env)
    raise RuntimeError("Could not extract cases from release_benchmark.py")


# Additional host-specific fixtures exercising Seryn 2.0–2.3 detectors.
# Tuple: (label, url, expected_level, html, extra_routes)
EXTENDED_CASES: list[tuple[str, str, int, str, dict[str, str]]] = [
    ("typosquat host paypa1.com", "https://paypa1.com/login", 2,
     "<h1>Sign in</h1><form method=post><input type=password></form>", {}),
    ("ASCII confusable host rnicrosoft.com", "https://rnicrosoft.com/auth", 2,
     "<h1>Sign in</h1><form method=post><input type=password></form>", {}),
    ("Punycode homograph host apple.com", "https://xn--pple-43d.com/id", 2,
     "<h1>Sign in</h1><form method=post><input type=password></form>", {}),
    ("benign cloud neighbor hicloud.com", "https://hicloud.com/login", 0,
     "<h1>HiCloud Sign in</h1><form method=post><input type=password></form>", {}),
    ("benign cloud neighbor pcloud.com", "https://pcloud.com/login", 0,
     "<h1>pCloud Sign in</h1><form method=post><input type=password></form>", {}),
    ("embedded phishing iframe", "https://host-phish-frame.example/", 2,
     "<h1>Wrapper</h1><iframe src='https://evil-login.example/'></iframe>",
     {"https://evil-login.example/**": "<h1>PayPal Sign-In</h1><form method=post><input type=password></form>"}),
    ("official Google SSO iframe", "https://host-sso-frame.example/", 0,
     "<h1>App</h1><iframe src='https://accounts.google.com/embed'></iframe>",
     {"https://accounts.google.com/embed": "<h1>Google Sign-In</h1><form method=post><input type=password></form>"}),
    ("brand favicon hotlink + spoofed copyright", "https://brand-clone.example/", 2,
     "<html><head><link rel='icon' href='https://www.paypalobjects.com/icon.ico'></head>"
     "<body><h1>Sign in</h1><form method=post><input type=password></form>"
     "<footer>© 2026 PayPal, Inc. All rights reserved.</footer></body></html>", {}),
    ("raw public IP password POST target", "https://ip-post.example/", 2,
     "<form method=post action='https://198.51.100.25/collect'><input type=password></form>", {}),
    ("double-extension download lure", "https://dl-lure.example/", 2,
     "<a href='https://dl-lure.example/invoice.pdf.exe'>Invoice PDF</a>", {}),
    ("high-risk script download link", "https://dl-vbs.example/", 2,
     "<a href='https://dl-vbs.example/receipt.vbs'>Receipt</a>", {}),
    ("normal PDF and ZIP downloads", "https://dl-safe.example/", 0,
     "<a href='/manual.pdf'>Manual</a> <a href='/archive.zip'>Archive</a>", {}),
    ("meta-refresh to look-alike domain", "https://meta-bad.example/", 2,
     "<html><head><meta http-equiv='refresh' content='60; url=https://paypa1.com/login'></head><body>Redirecting</body></html>", {}),
    ("same-site meta-refresh", "https://meta-ok.example/", 0,
     "<html><head><meta http-equiv='refresh' content='60; url=/dashboard'></head><body>Redirecting</body></html>", {}),
    ("payment card form over GET", "https://card-get.example/", 2,
     "<form method=get action='/save'><input name='card' placeholder='Card number'></form>", {}),
    ("ordinary HTTPS checkout form", "https://card-ok.example/", 0,
     "<h1>Checkout</h1><form method=post><input autocomplete='cc-number' placeholder='Card number'><input autocomplete='cc-csc' placeholder='CVV'></form>", {}),
    ("crypto-drainer lure outside official host", "https://drainer.example/", 2,
     "<h1>Free Crypto Airdrop</h1><p>Connect your MetaMask wallet now to claim your airdrop rewards.</p><button>Connect Wallet</button>", {}),
    ("official wallet domain clear", "https://metamask.io/", 0,
     "<h1>MetaMask</h1><p>Connect your MetaMask wallet to manage your crypto airdrop claims.</p><button>Connect Wallet</button>", {}),
    ("body-first risky link after 200 nav links", "https://big-nav-eval.example/", 1,
     "<header>" + "".join(f"<a href='/n{i}'>N{i}</a>" for i in range(200)) + "</header>"
     "<main><a href='https://paypa1.com/login'>Claim</a></main>", {}),
    ("long clean article with 200 nav links", "https://big-clean-eval.example/", 0,
     "<header>" + "".join(f"<a href='/n{i}'>N{i}</a>" for i in range(200)) + "</header>"
     "<main><p>Ordinary documentation article.</p></main>", {}),
]


def eval_domain_corpora() -> dict:
    """Run Node VM checks over real HaGeZi snapshots and curated benign hosts."""
    node_script = r"""
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const root = process.argv[1];
const ctx = vm.createContext({ URL, atob: s => Buffer.from(s, "base64").toString("binary") });
ctx.globalThis = ctx;
for (const rel of ["vendor/tldts/index.umd.min.js", "heuristics.js", "link-check.js", "data/click-index.js"]) {
  vm.runInContext(fs.readFileSync(path.join(root, rel), "utf8"), ctx);
}

const loadDomains = rel => fs.readFileSync(path.join(root, rel), "utf8")
  .split(/\r?\n/)
  .map(l => l.trim().toLowerCase())
  .filter(l => l && !l.startsWith("#"));

const fakeDomains = loadDomains("data/fake-onlydomains.txt");
const popupDomains = loadDomains("data/popupads-onlydomains.txt");
const legitDomains = loadDomains("tests/legitimate-hosts.txt");
const sortedFake = [...fakeDomains].sort();

const bloom = ctx.scamHostBloom;
let fakeHit = 0, fakeMiss = 0;
for (const d of fakeDomains) {
  if (ctx.isListedClickHost(d, bloom)) fakeHit++;
  else fakeMiss++;
}

let popupBloomFp = 0, popupConfirmedFp = 0;
const fakeSet = new Set(fakeDomains);
let popupNonFakeCount = 0;
let popupLookalike = [];
let popupEmbedded = [];
for (const d of popupDomains) {
  if (fakeSet.has(d)) continue;
  popupNonFakeCount++;
  const bHit = ctx.isListedClickHost(d, bloom);
  if (bHit) {
    popupBloomFp++;
    if (ctx.isListedClickHost(d, sortedFake)) popupConfirmedFp++;
  }
  const la = ctx.lookalikeBrand(d);
  if (la) popupLookalike.push({ host: d, kind: la.kind, target: la.target });
  const em = ctx.embeddedBrandDomain(d);
  if (em) popupEmbedded.push({ host: d, target: em });
}

let legitFlagged = [];
for (const d of legitDomains) {
  const b = ctx.isListedClickHost(d, bloom) && ctx.isListedClickHost(d, sortedFake);
  const la = ctx.lookalikeBrand(d);
  const em = ctx.embeddedBrandDomain(d);
  if (b || la || em) legitFlagged.push({ host: d, listed: b, lookalike: la, embedded: em });
}

const bloomBytes = fs.statSync(path.join(root, "data/click-index.js")).size;

console.log(JSON.stringify({
  bloomBytes,
  fakeCount: fakeDomains.length,
  fakeHit,
  fakeMiss,
  popupTotal: popupDomains.length,
  popupNonFakeCount,
  popupBloomFp,
  popupConfirmedFp,
  popupLookalikeCount: popupLookalike.length,
  popupLookalikeSample: popupLookalike,
  popupEmbeddedCount: popupEmbedded.length,
  popupEmbeddedSample: popupEmbedded.slice(0, 8),
  legitCount: legitDomains.length,
  legitFlagged,
}));
"""
    proc = subprocess.run(["node", "-e", node_script, str(ROOT)], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"node domain check failed:\n{proc.stderr}\n{proc.stdout}")
    return json.loads(proc.stdout)


def eval_controlled_browser(chromium: str, package: Path) -> dict:
    base_cases = [(label, "https://shop.example/", expected, html, {}) for label, expected, html in load_release_benchmark_cases()]
    all_cases = base_cases + EXTENDED_CASES
    rows = []
    with TemporaryDirectory(ignore_cleanup_errors=True) as tmp, sync_playwright() as pw:
        stage = Path(tmp) / "extension"
        with ZipFile(package) as archive:
            archive.extractall(stage)
        ctx = pw.chromium.launch_persistent_context(
            Path(tmp) / "profile",
            executable_path=chromium,
            headless=True,
            args=["--headless=new", "--disable-background-networking",
                  f"--disable-extensions-except={stage}", f"--load-extension={stage}"],
        )
        try:
            worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
            page = ctx.pages[0]
            harness = ctx.new_page()
            harness.goto(worker.url.replace("background.js", "popup.html"))
            scan = """async()=>{
              const [t]=await chrome.tabs.query({active:true,currentWindow:true});
              const result = await chrome.tabs.sendMessage(t.id,{type:'scan'},{frameId:0});
              const frameReply = await chrome.runtime.sendMessage({type:'frame-findings',tabId:t.id,tabUrl:t.url||''}).catch(()=>null);
              if (frameReply?.findings?.length) {
                result.findings = [...result.findings, ...frameReply.findings];
                result.level = Math.max(result.level, ...frameReply.findings.map(f => f.level));
              }
              return result;
            }"""

            for label, url, expected, html, extra_routes in all_cases:
                page.unroute_all(behavior="ignoreErrors")
                # Playwright matches routes LIFO (last registered wins), so register catch-all first.
                def _serve(body: str):
                    return lambda route: route.fulfill(content_type="text/html", body=body)
                page.route("**/*", _serve(""))
                page.route(url.split("?")[0] + "*", _serve(html))
                for pattern, body in extra_routes.items():
                    page.route(pattern, _serve(body))
                page.goto(url)
                page.bring_to_front()
                result = harness.evaluate(scan)
                if extra_routes and result["level"] != expected:
                    # Subframe scanner (frame-scan.js) reports asynchronously to background.js.
                    for _ in range(15):
                        page.wait_for_timeout(150)
                        result = harness.evaluate(scan)
                        if result["level"] == expected:
                            break
                if not result.get("page") or not result.get("reputation"):
                    raise AssertionError(f"Incomplete scan: {label}")
                rows.append({
                    "label": label,
                    "expected": expected,
                    "actual": result["level"],
                    "findings": [f["id"] for f in result["findings"]],
                })
        finally:
            ctx.close()

    exact = sum(1 for r in rows if r["expected"] == r["actual"])
    disagreements = [r for r in rows if r["expected"] != r["actual"]]
    out = {"total": len(rows), "exactMatches": exact, "disagreements": disagreements}
    for thr, key in [(1, "anyWarning"), (2, "highRisk")]:
        tp = sum(1 for r in rows if r["expected"] >= thr and r["actual"] >= thr)
        fp = sum(1 for r in rows if r["expected"] < thr and r["actual"] >= thr)
        tn = sum(1 for r in rows if r["expected"] < thr and r["actual"] < thr)
        fn = sum(1 for r in rows if r["expected"] >= thr and r["actual"] < thr)
        out[key] = metrics(tp, fp, tn, fn)
    return out


def eval_archived_cohort() -> dict:
    data = json.loads((TESTS / "archived-results.json").read_text(encoding="utf-8"))
    cases = data["cases"]
    out = {"sourceVersion": data["version"], "cohort": data["cohort"], "n": len(cases)}
    for thr, key in [(1, "anyWarning"), (2, "highRisk")]:
        tp = sum(1 for c in cases if c["label"] == "phish" and c["page_level"] >= thr)
        fp = sum(1 for c in cases if c["label"] == "benign" and c["page_level"] >= thr)
        tn = sum(1 for c in cases if c["label"] == "benign" and c["page_level"] < thr)
        fn = sum(1 for c in cases if c["label"] == "phish" and c["page_level"] < thr)
        out[key] = metrics(tp, fp, tn, fn)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("chromium")
    parser.add_argument("package", type=Path)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    sha256 = hashlib.sha256(args.package.read_bytes()).hexdigest()
    report = {
        "package": args.package.name,
        "package_sha256": sha256,
        "controlled": eval_controlled_browser(args.chromium, args.package),
        "domains": eval_domain_corpora(),
        "archivedPhreshPhishFresh": eval_archived_cohort(),
    }

    c = report["controlled"]
    d = report["domains"]
    a = report["archivedPhreshPhishFresh"]
    print(f"=== Controlled Browser Suite ({c['total']} fixtures) ===")
    print(f"Exact severity matches: {c['exactMatches']}/{c['total']}  disagreements={len(c['disagreements'])}")
    if c["disagreements"]:
        print(c["disagreements"])
    print(f"  Any warning (level>=1): {c['anyWarning']}")
    print(f"  High risk   (level==2): {c['highRisk']}")
    print(f"\n=== Real-World Domain Corpora ===")
    print(f"Bloom click index ({d['bloomBytes']} bytes): fake hit {d['fakeHit']}/{d['fakeCount']} (FN={d['fakeMiss']})")
    print(f"Pop-up non-fake ({d['popupNonFakeCount']}): Bloom FP={d['popupBloomFp']} ({d['popupBloomFp']/d['popupNonFakeCount']*100:.3f}%), Confirmed FP={d['popupConfirmedFp']}")
    print(f"Look-alike flagged on non-fake pop-up hosts: {d['popupLookalikeCount']}/{d['popupNonFakeCount']} ({d['popupLookalikeCount']/d['popupNonFakeCount']*100:.3f}%)")
    if d["popupLookalikeSample"]:
        print("  Look-alike sample:", d["popupLookalikeSample"])
    print(f"Embedded-brand flagged on non-fake pop-up hosts: {d['popupEmbeddedCount']}/{d['popupNonFakeCount']} ({d['popupEmbeddedCount']/d['popupNonFakeCount']*100:.3f}%)")
    if d["popupEmbeddedSample"]:
        print("  Embedded sample:", d["popupEmbeddedSample"])
    print(f"Legitimate controls ({d['legitCount']}): flagged={d['legitFlagged']}")
    print(f"\n=== Archived PhreshPhish Fresh (n={a['n']}, v{a['sourceVersion']}) ===")
    print(f"  Any warning (level>=1): {a['anyWarning']}")
    print(f"  High risk   (level==2): {a['highRisk']}")

    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote {args.output}")
    if c["disagreements"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
