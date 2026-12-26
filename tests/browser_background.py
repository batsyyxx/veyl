"""Measure page-to-worker reputation traffic and verify same-document navigation scans."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
from playwright.sync_api import expect, sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("chromium")
parser.add_argument("package", type=Path)
args = parser.parse_args()

with TemporaryDirectory(ignore_cleanup_errors=True) as tmp, sync_playwright() as pw:
    stage = Path(tmp)/"extension"
    with ZipFile(args.package) as package:
        package.extractall(stage)
    feed = (stage/"data/fake-onlydomains.txt").read_text().splitlines()
    listed = next(host for host in feed if host and not host.startswith("#"))
    ctx = pw.chromium.launch_persistent_context(Path(tmp)/"profile", executable_path=args.chromium,
        headless=True, args=[f"--disable-extensions-except={stage}", f"--load-extension={stage}"])
    try:
        worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
        worker.evaluate("""() => {
          globalThis.pageLookups = 0;
          chrome.runtime.onMessage.addListener((m,s) => {
            if (m.type === 'reputation' && s.tab && s.frameId === 0) globalThis.pageLookups++;
          });
        }""")
        site = ctx.pages[0]
        site.route("https://portal.example/**", lambda r: r.fulfill(content_type="text/html",
            body="<h1>Portal</h1><a href='/help'>Read more</a>"))
        site.goto("https://portal.example/")
        ui = ctx.new_page()
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js","popup.html"))
        expect(ui.locator("#scan-label")).to_have_text("Page checked")
        scan = """async () => {
          const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
          return chrome.tabs.sendMessage(tab.id,{type:'scan'});
        }"""
        for i in range(8):
            host = f"sub.{listed}" if i == 7 else f"link{i}.example"
            site.locator("a").evaluate("(a, host) => a.href = 'https://' + host", host)
            result = ui.evaluate(scan)
            assert result["reputation"] and result["linksChecked"] == 1
            matches = [f for f in result["findings"] if f["id"] == "listed-link"]
            assert bool(matches) == (i == 7)
        messages = worker.evaluate("globalThis.pageLookups")
        print(f"Initial page plus eight changed destinations: {messages} page-to-worker reputation messages.", flush=True)
        expect(ui.locator("#activity-last")).to_contain_text("Page changed")
        counts = ui.evaluate(scan)["activity"]
        site.evaluate("""() => {
          history.pushState({}, '', '/checkout');
          history.replaceState({}, '', '/verify');
        }""")
        expect(ui.locator("#activity-last")).to_contain_text("Page address changed")
        after = ui.evaluate(scan)["activity"]
        assert after["automatic"] == counts["automatic"] + 1
        # Only the actual Bloom hit (sub.<listed>) queries the worker for exact confirmation.
        assert messages <= 1, f"Expected <=1 worker confirmation message, got {messages}"
        print("Listed-subdomain confirmation and a single automatic rescan for two route changes passed.")
    finally:
        ctx.close()
