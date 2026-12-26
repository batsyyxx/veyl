"""Opt-in, read-only smoke test of a packaged extension on public sign-in and checkout pages."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from zipfile import ZipFile

from playwright.sync_api import Error, expect, sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("browser")
parser.add_argument("package", type=Path)
args = parser.parse_args()

cases = [
    ("GitHub account redirect", "https://github.com/settings/profile", "input[type=password]:visible"),
    ("Google sign-in", "https://accounts.google.com/ServiceLogin", "input[autocomplete~=username]:visible"),
    ("Microsoft My Apps redirect", "https://myapps.microsoft.com/", "input[name=loginfmt]:visible"),
    ("Sauce Labs demo sign-in", "https://www.saucedemo.com/", "input[type=password]:visible"),
    ("PayPal sign-in", "https://www.paypal.com/signin", "input[name=login_email]:visible"),
    ("Stripe checkout demo", "https://checkout.stripe.dev/", None),
    ("PSF contribution handoff", "https://donate.python.org/", None),
]

with sync_playwright() as pw, TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
    stage = Path(tmp) / "extension"
    with ZipFile(args.package) as archive:
        archive.extractall(stage)
    ctx = pw.chromium.launch_persistent_context(Path(tmp)/"profile", executable_path=args.browser,
        headless=True, args=[f"--disable-extensions-except={stage}", f"--load-extension={stage}"])
    try:
        worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
        popup_url = worker.url.replace("background.js", "popup.html")
        ui = ctx.new_page()
        measured = 0
        high_risk = 0
        print("Chromium", ctx.browser.version, flush=True)
        for label, url, selector in cases:
            page = ctx.new_page()
            entry_page = page
            page.set_default_timeout(12000)
            try:
                response = page.goto(url, wait_until="domcontentloaded", timeout=25000)
                if not response or not response.ok:
                    print(label, "unmeasured, HTTP", response.status if response else "unknown", flush=True)
                    continue
                if selector:
                    page.locator(selector).first.wait_for()
                elif label.startswith("Stripe"):
                    page.get_by_text("Full page", exact=True).first.click()
                    page.get_by_text("View demo", exact=True).click()
                    expect(page.get_by_text("One-time payment", exact=True).first).to_be_visible()
                else:
                    partner = page.locator('a[href^="https://psfmember.org/civicrm/contribute/transact"]:visible').first
                    if partner.get_attribute("target") == "_blank":
                        with page.expect_popup() as opened:
                            partner.click()
                        page = opened.value
                    else:
                        partner.click()
                    page.wait_for_url("https://psfmember.org/**", timeout=15000)
                    page.locator("form").filter(has=page.locator('input:visible, select:visible')).first.wait_for()
                page.bring_to_front()
                ui.goto(popup_url)
                expect(ui.locator("#scan-label")).to_have_text("Page checked", timeout=12000)
                expect(ui.locator("#host")).to_have_text(urlsplit(page.url).hostname)
                verdict = ui.locator("#verdict").inner_text()
                measured += 1
                high_risk += verdict == "High risk"
                print(label, urlsplit(page.url).hostname, verdict, ui.locator("#count").inner_text(), flush=True)
            except (Error, AssertionError) as error:
                print(label, "unmeasured,", type(error).__name__, urlsplit(page.url).hostname, flush=True)
            finally:
                page.close()
                if page != entry_page:
                    entry_page.close()
        print(f"{measured}/{len(cases)} measured; {high_risk} high-risk verdicts.")
        if not measured:
            raise SystemExit("No live flow produced a complete report.")
    finally:
        ctx.close()
