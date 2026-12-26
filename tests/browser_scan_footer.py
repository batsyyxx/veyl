"""Exercise footer coverage and keyboard behavior with a disposable Chromium profile."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import Error, expect, sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("chromium")
parser.add_argument("--extension", type=Path, help="Extracted release directory")
args = parser.parse_args()
root = args.extension.resolve() if args.extension else Path(__file__).resolve().parents[1]
feed = (root / "data/fake-onlydomains.txt").read_text().splitlines()
date = next(line.removeprefix("# Last modified: ") for line in feed if line.startswith("# Last modified: "))
with sync_playwright() as playwright, TemporaryDirectory(ignore_cleanup_errors=True) as profile:
    ctx = playwright.chromium.launch_persistent_context(
        profile, executable_path=args.chromium, headless=True,
        args=[f"--disable-extensions-except={root}", f"--load-extension={root}"],
    )
    try:
        worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
        site = ctx.pages[0]
        site.route("https://shop.example/", lambda route: route.fulfill(
            content_type="text/html", body="<h1>Shop</h1><input type=password aria-label='Shop password'>"))
        site.goto("https://shop.example/")
        ui = ctx.new_page()
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#scan-label")).to_have_text("Page checked")
        expect(ui.locator("#scan-time")).to_be_visible()
        ui.locator("#activity summary").click()
        expect(ui.locator("#activity-toolbar")).to_have_text("1")
        expect(ui.locator("#activity-hosts")).to_have_text("1")
        site.evaluate("""() => {
          const a = document.createElement('a');
          a.href = 'https://other.example/'; a.textContent = 'More';
          document.body.append(a);
        }""")
        expect(ui.locator("#activity-last")).to_contain_text("Page changed")
        expect(ui.locator("#activity-hosts")).to_have_text("2")
        expect(ui.locator("#activity-toolbar")).to_have_text("1")
        # A sign-in component can relabel its mounted field without changing the page tree.
        field = site.locator("input[type=password]")
        field.evaluate("el => el.setAttribute('aria-label', 'Microsoft password')")
        expect(ui.locator("#verdict")).to_have_text("High risk")
        field.evaluate("el => el.setAttribute('aria-label', 'Shop password')")
        expect(ui.locator("#verdict")).to_have_text("No warning signs")
        expect(ui.locator("#activity-toolbar")).to_have_text("1")
        ui.locator("#activity summary").click()
        ui.locator("#scan-details").focus()
        ui.keyboard.press("Enter")
        expect(ui.get_by_role("dialog")).to_be_visible()
        expect(ui.locator("#scan-list")).to_contain_text(date)
        ui.keyboard.press("Escape")
        expect(ui.locator("#scan-details")).to_be_focused()

        evidence = ui.locator("#checks details").first
        evidence.locator("summary").click()
        ui.locator("#rescan").click()
        expect(ui.locator("#rescan")).to_be_enabled()
        expect(evidence).to_have_attribute("open", "")
        expect(ui.locator("#activity-toolbar")).to_have_text("2")
        site.bring_to_front()
        worker.evaluate("""async () => {
          const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
          await chrome.storage.session.set({['link-'+tab.id]:{
            result:inspectAddress('https://selected.example/'),time:Date.now()
          }});
        }""")
        ui.reload()
        expect(ui.locator("#scan-label")).to_have_text("Address checked")
        expect(ui.locator("#host")).to_have_text("selected.example")
        expect(ui.locator("#activity")).to_be_hidden()
        expect(ui.get_by_role("button", name="Leave this page")).to_have_count(0)
        site.evaluate("""() => {
          document.title = 'PayPal sign-in';
          document.body.innerHTML = '<input type=password>';
        }""")
        site.bring_to_front()
        ui.reload()
        expect(ui.locator("#verdict")).to_have_text("High risk")
        exit_button = ui.get_by_role("button", name="Leave this page")
        expect(exit_button).to_be_visible(timeout=1800)
        stale = ui.evaluate("""async () => {
          const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
          return chrome.tabs.sendMessage(tab.id, {type:"leave-page", navigationStart:-1});
        }""")
        assert stale == {"leaving":False}
        other = ctx.new_page()
        other.goto("about:blank#other-tab")
        exit_button.focus()
        try:
            ui.keyboard.press("Enter")
        except Error:
            # The successful action closes its popup, sometimes before keyup returns.
            if not ui.is_closed():
                raise
        expect(site).to_have_url("about:blank")
        assert other.url == "about:blank#other-tab"
        site.goto("https://shop.example/")
        site.evaluate("""() => {
          document.title = 'PayPal sign-in';
          document.body.innerHTML = '<input type=password>';
        }""")
        # Chromium exposes the modal-free banner in tab order even in a closed shadow root.
        site.wait_for_function("document.body.lastElementChild?.style.zIndex === '2147483647'")
        site.locator("input").focus()
        site.keyboard.press("Tab")
        site.keyboard.press("Enter")
        expect(site).to_have_url("about:blank")
        ui = ctx.new_page()
        site.goto("chrome://version/")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#scan-label")).to_have_text("Page unavailable")
        expect(ui.locator("#scan-time")).to_be_hidden()
        print("Page, selected link, restricted tab, list provenance, disclosure focus, and rescan passed.")
    finally:
        ctx.close()
