"""Check packaged protection controls with real network requests confined to loopback."""
import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("browser")
parser.add_argument("package", type=Path)
args = parser.parse_args()


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        body = "<a href='/safe'>Read</a>" * 64 + "<a id='last'>Continue</a>"
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


with TemporaryDirectory(ignore_cleanup_errors=True) as tmp, sync_playwright() as pw:
    root = Path(tmp) / "extension"
    with ZipFile(args.package) as archive:
        archive.extractall(root)
    listed = next(x for x in (root/"data/fake-onlydomains.txt").read_text().splitlines() if x and x[0] != "#")
    extra = json.loads((root/"data/extra-popup-rules.json").read_text())[0]["condition"]["requestDomains"][0]
    with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_port
        origin = f"http://source.example:{port}"
        dest = f"http://{extra}:{port}/arrival"
        def launch():
            return pw.chromium.launch_persistent_context(Path(tmp)/"profile", executable_path=args.browser,
                headless=True, args=["--no-proxy-server","--host-resolver-rules=MAP * 127.0.0.1",
                "--disable-background-networking",f"--disable-extensions-except={root}",f"--load-extension={root}"])

        ctx = launch()
        try:
            worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
            site = ctx.pages[0]
            site.goto(origin + "/private-path?token=sensitive")
            ui = ctx.new_page()
            site.bring_to_front()
            ui.goto(worker.url.replace("background.js", "popup.html"))
            errors = []
            ui.on("pageerror", lambda e: errors.append(str(e)))
            expect(ui.locator("#scan-label")).to_have_text("Page checked")
            site.locator("#last").evaluate("(a,h) => a.href='https://www.youtube.com/redirect?q=https://sub.'+h", listed)
            site.locator("#last").click()
            assert "private-path" in site.url
            site.keyboard.press("Escape")
            ui.locator("#rescan").click()
            expect(ui.locator("#activity-paused")).to_have_text("1")
            ui.locator("#report-open").click()
            preview = ui.locator("#report-text").input_value()
            assert "http-address" in preview and all(x not in preview for x in ("private-path", "sensitive", "source.example", listed))
            ui.locator("#report-copy").click()
            expect(ui.locator("#report-status")).to_have_text(re.compile("Copied|selected"))
            ui.locator("#report-close").click()
            ui.locator("#settings").click()
            expect(ui.locator("#extra-blocker")).not_to_be_checked()

            def navigate(page, blocked):
                page.goto(origin)
                page.locator("#last").evaluate("(a,href) => a.href=href", dest)
                if blocked:
                    with page.expect_event("requestfailed", predicate=lambda r: r.url == dest) as event:
                        page.locator("#last").click(no_wait_after=True)
                    assert "ERR_BLOCKED_BY_CLIENT" in event.value.failure
                    page.wait_for_load_state("domcontentloaded")
                    page.wait_for_timeout(150)
                else:
                    page.locator("#last").click()
                    expect(page.locator("#last")).to_be_attached()
                    assert page.url == dest

            navigate(site, False)
            ui.locator("#extra-blocker").check()
            expect(ui.locator("#extra-blocker")).to_be_enabled()
            navigate(site, True)
            ui.locator("#tab-pause").check()
            expect(ui.locator("#tab-pause")).to_be_enabled()
            navigate(site, False)
            other = ctx.new_page()
            navigate(other, True)
            site.bring_to_front()
            ui.reload()
            ui.locator("#settings").click()
            expect(ui.locator("#tab-pause")).to_be_checked()
            ui.locator("#broken-open").click()
            expect(ui.locator("#report-title")).to_have_text("Broken-site report")
            ui.locator("#pause-result").select_option("Yes")
            report = ui.locator("#report-text").input_value()
            assert "AdGuard extra list now: on" in report and "paused in tab: yes" in report
            assert "Matches since page load:" in report or "did not provide match history" in report
            assert "user observation): Yes" in report and extra not in report and origin not in report
            ui.locator("#report-close").click()
            ui.locator("#tab-pause").uncheck()
            expect(ui.locator("#tab-pause")).to_be_enabled()
            navigate(site, True)
            ui.locator("#tab-pause").check()
            expect(ui.locator("#tab-pause")).to_be_enabled()
            expect(ui.locator("#blocking-state")).to_have_text("Network blocking paused in this tab")
            site.close()
            ui.wait_for_function("async () => (await chrome.declarativeNetRequest.getSessionRules()).length === 0")
            # Chromium resets static rules on update. Exercise restoration from saved choices.
            ui.locator("#blocker").uncheck()
            expect(ui.locator("#blocker")).to_be_enabled()
            manifest_path = root / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            manifest["version"] += ".1"
            assert ui.evaluate("() => chrome.storage.local.get(['extra_popup','popup_hosts'])") == {
                "extra_popup":True, "popup_hosts":False}
            popup_url = ui.url
            ctx.close()
            manifest_path.write_text(json.dumps(manifest))
            ctx = launch()
            worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
            assert worker.evaluate("chrome.runtime.getManifest().version") == manifest["version"]
            site = ctx.pages[0]
            site.goto(origin)
            ui = ctx.new_page()
            site.bring_to_front()
            ui.goto(popup_url)
            expect(ui.locator("#scan-label")).to_have_text("Page checked")
            ui.locator("#settings").click()
            expect(ui.locator("#extra-blocker")).to_be_checked()
            expect(ui.locator("#blocker")).not_to_be_checked()
            assert not errors, errors
            print("Passed packaged click 65, report redaction, optional blocking, scoped pause, resume, tab cleanup and settings across an extension update.")
        finally:
            ctx.close()
            server.shutdown()
