"""Exercise the packaged toolbox in both themes and optionally save toolbar previews."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from playwright.sync_api import expect, sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("chromium")
parser.add_argument("package", type=Path)
parser.add_argument("--screenshots", type=Path)
args = parser.parse_args()
if args.screenshots:
    args.screenshots.mkdir(parents=True, exist_ok=True)

with TemporaryDirectory(ignore_cleanup_errors=True) as tmp, sync_playwright() as pw:
    stage = Path(tmp)/"extension"
    with ZipFile(args.package) as package:
        package.extractall(stage)
    ctx = pw.chromium.launch_persistent_context(Path(tmp)/"profile", executable_path=args.chromium,
        headless=True, args=[f"--disable-extensions-except={stage}", f"--load-extension={stage}"])
    try:
        worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
        site = ctx.pages[0]
        site.route("https://portal.example.org/**", lambda route: route.fulfill(content_type="text/html",
            body="<h1>Account portal</h1><form method=post><input type=password></form><a href='/help'>Help</a>"))
        site.goto("https://portal.example.org/")
        privacy = ctx.new_page()
        privacy.goto(worker.url.replace("background.js", "privacy.html"))
        ui = ctx.new_page()
        errors = []
        ui.on("pageerror", lambda e: errors.append(str(e)))
        ui.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        ui.on("requestfailed", lambda r: errors.append(r.failure))
        ui.on("response", lambda r: errors.append(str(r.status)) if r.status >= 400 else None)
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js","popup.html"))
        expect(ui.locator("#verdict")).to_have_text("No warning signs")
        expect(ui.locator("html")).to_have_attribute("data-theme","system")
        for theme, bg in [("light","rgb(255, 255, 255)"), ("dark","rgb(0, 0, 0)")]:
            ui.emulate_media(color_scheme=theme, reduced_motion="reduce")
            expect(ui.locator("html")).to_have_css("background-color",bg)
            for width in (320, 400):
                ui.set_viewport_size({"width":width, "height":596})
                assert ui.evaluate("document.documentElement.scrollWidth <= innerWidth")
                ui.locator("#settings").focus()
                ui.keyboard.press("Enter")
                expect(ui.locator("#theme")).to_be_focused()
                assert ui.locator("main").evaluate("m => m.scrollWidth <= m.clientWidth")
                ui.locator("#done").click()
                ui.locator("#scan-details").click()
                expect(ui.locator("dialog:modal")).to_be_visible()
                ui.keyboard.press("Escape")
                expect(ui.locator("#scan-details")).to_be_focused()
            if args.screenshots:
                ui.locator("#scan-details").blur()
                ui.mouse.move(0,0)
                ui.screenshot(path=args.screenshots/f"Seryn-{theme}.png")

        # Explicit light mode takes precedence over the browser's dark preference.
        ui.locator("#settings").click()
        ui.locator("#theme").select_option("light")
        expect(ui.locator("html")).to_have_css("background-color","rgb(255, 255, 255)")
        expect(privacy.locator("html")).to_have_attribute("data-theme","light")
        site.bring_to_front()
        ui.reload()
        expect(ui.locator("html")).to_have_attribute("data-theme","light")
        expect(ui.locator("#verdict")).to_have_text("No warning signs")
        site.bring_to_front()
        site.locator("a").evaluate("a => a.textContent='www.paypal.com'")
        site.locator("a").click()
        expect(site).to_have_url("https://portal.example.org/")
        ui.locator("#settings").click()
        ui.locator("#theme").select_option("dark")
        expect(privacy.locator("html")).to_have_css("background-color","rgb(0, 0, 0)")
        # A closed shadow root keeps the site from styling or accessing the modal.
        client = ctx.new_cdp_session(site)
        client.send("DOM.enable")
        doc = client.send("DOM.getDocument", {"depth":-1, "pierce":True})
        def find_dialog(node):
            if node["nodeName"] == "DIALOG":
                return node["nodeId"]
            for child in node.get("children", []) + node.get("shadowRoots", []):
                found = find_dialog(child)
                if found:
                    return found
        dialog = find_dialog(doc["root"])
        assert dialog
        client.send("CSS.enable")
        colors = client.send("CSS.getComputedStyleForNode", {"nodeId":dialog})["computedStyle"]
        assert next(prop["value"] for prop in colors if prop["name"] == "background-color") == "rgb(0, 0, 0)"
        site.keyboard.press("Escape")
        expect(site.locator("a")).to_be_focused()
        assert not errors, errors
        print("Passed system themes, saved overrides, disclosure focus, 320/400px layouts and live dialog updates.")
    finally:
        ctx.close()
