"""Evaluate a frozen, balanced PhiUSIIL sample without visiting its destinations."""
import argparse
from collections import Counter
import csv
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from playwright.sync_api import sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("chromium")
parser.add_argument("package", type=Path)
parser.add_argument("dataset", type=Path)
args = parser.parse_args()
digest = "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a"
if hashlib.sha256(args.dataset.read_bytes()).hexdigest() != digest:
    raise SystemExit("Unexpected dataset revision")
groups = {"0":set(), "1":set()}
with ZipFile(args.dataset) as archive, archive.open("PhiUSIIL_Phishing_URL_Dataset.csv") as data:
    for row in csv.DictReader(io.TextIOWrapper(data, encoding="utf-8-sig")):
        if row["URL"].lower().startswith(("https://", "http://")):
            groups[row["label"]].add(row["URL"])

with TemporaryDirectory(ignore_cleanup_errors=True) as tmp, sync_playwright() as pw:
    stage = Path(tmp)/"extension"
    with ZipFile(args.package) as archive:
        archive.extractall(stage)
    ctx = pw.chromium.launch_persistent_context(Path(tmp)/"profile", executable_path=args.chromium,
        headless=True, args=["--disable-background-networking","--no-proxy-server",
        "--host-resolver-rules=MAP * ~NOTFOUND",f"--disable-extensions-except={stage}",f"--load-extension={stage}"])
    try:
        worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
        site = ctx.pages[0]
        site.route("**/*", lambda r: r.fulfill(content_type="text/html", body="<a href='/'>Continue</a>")
                   if r.request.url == "https://eval.example/" else r.abort())
        site.goto("https://eval.example/")
        harness = ctx.new_page()
        harness.goto(worker.url.replace("background.js", "privacy.html"))
        harness.add_script_tag(url=worker.url.replace("background.js", "heuristics.js"))
        site.bring_to_front()
        site.evaluate("document.addEventListener('click', e => e.preventDefault())")
        scan = """async()=>{const [t]=await chrome.tabs.query({active:true,currentWindow:true});
            return chrome.tabs.sendMessage(t.id,{type:'scan'})}"""
        assert worker.evaluate(scan)["reputation"]
        for label, urls in groups.items():
            sample = sorted(urls, key=lambda u: hashlib.sha256(u.encode()).digest())[:128]
            reasons = Counter()
            levels = [0, 0, 0]
            paused_before = worker.evaluate(scan)["activity"]["paused"]
            for url in sample:
                result = harness.evaluate("""async u=>{
                    const {target}=linkDestination(u);
                    const result=inspectAddress(target.href);
                    const rep=await chrome.runtime.sendMessage({type:'reputation',hosts:[result.host]});
                    if (!Array.isArray(rep?.matches)) throw Error("Incomplete reputation lookup");
                    const inspected = applyReputation(result, rep);
                    return {level: inspected.level, ids: inspected.findings.map(f => f.id)};
                }""", url)
                levels[result["level"]] += 1
                reasons.update(result["ids"])
                site.locator("a").evaluate("(a,u)=>a.href=u", url)
                site.locator("a").click()
                site.keyboard.press("Escape")
            paused = worker.evaluate(scan)["activity"]["paused"] - paused_before
            print(json.dumps(dict(label="legitimate" if label=="1" else "phishing",
                evaluated=len(sample), clear=levels[0], caution=levels[1], high=levels[2], clicks_paused=paused, finding_counts=reasons)))
    finally:
        ctx.close()
