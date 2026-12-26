"""Run with Playwright and a Chromium executable that supports unpacked extensions."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("chromium", help="Path to the Chromium executable")
parser.add_argument("--extension", type=Path, help="Extracted release directory")
args = parser.parse_args()
root = args.extension.resolve() if args.extension else Path(__file__).resolve().parents[1]
with sync_playwright() as playwright, TemporaryDirectory(ignore_cleanup_errors=True) as profile:
    context = playwright.chromium.launch_persistent_context(
        profile, executable_path=args.chromium, headless=True,
        args=[f"--disable-extensions-except={root}", f"--load-extension={root}"],
    )
    try:
        worker = next(iter(context.service_workers), None) or context.wait_for_event("serviceworker")
        page = context.pages[0]
        # All example-domain responses are fixtures. No credentials are submitted.
        page.route("https://**.example/**", lambda route: route.fulfill(
            content_type="text/html", body='<input type="password" hidden><a href="/next">Continue</a>'
        ))
        page.goto("https://paypal.com.accounts.example/")
        def inspect():
            return worker.evaluate("""async () => {
                const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
                return chrome.tabs.sendMessage(tab.id,{type:"scan"});
            }""")

        page.wait_for_load_state("load")
        assert inspect()["level"] == 1
        page.locator("input").evaluate("field => field.hidden = false")
        assert inspect()["level"] == 2
        page.route("http://accounts.example/", lambda route: route.fulfill(
            content_type="text/html",
            body='<form method="post" action="https://accounts.example/session"><input type="password"></form>'
        ))
        page.goto("http://accounts.example/")
        report = inspect()
        assert report["level"] == 2 and any("loaded over HTTP" in f["detail"] for f in report["findings"])
        page.locator("input").evaluate("field => field.disabled = true")
        assert inspect()["level"] == 1
        page.goto("https://shop.example/")
        page.evaluate("""() => {
          const form = document.createElement('form');
          form.method = 'post';
          form.innerHTML = '<input autocomplete="section-login one-time-code" name="code"><button>Verify</button>';
          document.body.append(form);
        }""")
        assert inspect()['level'] == 0
        page.locator('button').evaluate("b => b.formMethod='get'")
        assert any('one-time code' in f['detail'] for f in inspect()['findings'])
        page.locator('button').evaluate("b => {b.formMethod='post';b.formAction='http://collection.example/'}")
        assert inspect()['level'] == 2
        page.locator('input[autocomplete]').evaluate("f => f.disabled=true")
        assert inspect()['level'] == 0
        page.locator("a").evaluate("a => a.href = 'https://paypal.com.accounts.example/next'")
        assert any("paypal.com.accounts.example" in f["detail"] for f in inspect()["findings"])
        page.locator("a").click()
        assert page.url == "https://shop.example/"
        assert inspect()["activity"]["paused"] >= 1
        page.keyboard.press("Escape")
        page.locator("a").evaluate("""a => {
          a.href = '/next';
          a.innerHTML = 'www.paypal.com<span hidden> supplemental text</span>';
        }""")
        assert any("www.paypal.com" in f["detail"] for f in inspect()["findings"])
        page.locator("a").click()
        assert page.url == "https://shop.example/"
        page.keyboard.press("Escape")
        page.locator("a").evaluate("a => a.textContent = 'Continue'")
        page.locator("a").click()
        assert page.url.endswith("/next")
        print("Passed: address caution, visible-password escalation, generic-label click guard, ordinary navigation.")
    finally:
        context.close()
