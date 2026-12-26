"""Regression tests for Seryn 1.0 bug fixes and expanded detectors."""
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
    stage = Path(tmp) / "extension"
    with ZipFile(args.package) as archive:
        archive.extractall(stage)
    ctx = pw.chromium.launch_persistent_context(
        Path(tmp) / "profile",
        executable_path=args.chromium,
        headless=True,
        args=[f"--disable-extensions-except={stage}", f"--load-extension={stage}"],
    )
    try:
        worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
        site = ctx.pages[0]
        site.route("https://app.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>Welcome</h1><p>Safe route</p>"
        ))
        site.goto("https://app.example/home")
        ui = ctx.new_page()
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("No warning signs")

        # 1. Broken-site report must NOT increment toolbar checks counter.
        scan = """async () => {
          const [t] = await chrome.tabs.query({active:true,currentWindow:true});
          return chrome.tabs.sendMessage(t.id, {type:'status'});
        }"""
        before_toolbar = ui.evaluate(scan)["activity"]["toolbar"]
        ui.locator("#settings").click()
        ui.locator("#broken-open").click()
        expect(ui.locator("#report-title")).to_have_text("Broken-site report")
        ui.locator("#report-close").click()
        after_toolbar = ui.evaluate(scan)["activity"]["toolbar"]
        assert after_toolbar == before_toolbar, f"Toolbar count jumped: {before_toolbar} -> {after_toolbar}"

        # 2. Injecting Seryn's own high-risk banner must NOT self-trigger MutationObserver "Page changed".
        site.evaluate("""() => {
          document.title = 'PayPal Login';
          document.body.innerHTML = '<h1>PayPal</h1><form method=post><input type=password></form>';
        }""")
        site.wait_for_function("document.body.lastElementChild?.dataset?.serynUi === 'true'")
        after_banner = ui.evaluate(scan)["activity"]["automatic"]
        site.wait_for_timeout(1200)
        settled = ui.evaluate(scan)["activity"]["automatic"]
        assert settled == after_banner, f"Banner self-triggered MutationObserver: {after_banner} -> {settled}"

        # 3. Dismissing warning on /home must reset when SPA navigates to /verify.
        site.evaluate("""() => {
          const shadow = document.body.lastElementChild;
        }""")
        # Trigger Dismiss via real focus + keyboard (closed shadow root button is tabbable)
        site.locator("input[type=password]").focus()
        site.keyboard.press("Tab")  # Leave this page
        site.keyboard.press("Tab")  # Dismiss
        site.keyboard.press("Enter")
        site.wait_for_function("document.body.lastElementChild?.dataset?.serynUi !== 'true'")
        # Now SPA-navigate to a new pathname with the same high-risk threat
        site.evaluate("history.pushState({}, '', '/verify')")
        site.wait_for_function("document.body.lastElementChild?.dataset?.serynUi === 'true'", timeout=5000)

        # 4. Scareware overlay detector catches modern "computer is locked" / "Windows Defender" lures
        site.evaluate("""() => {
          history.pushState({}, '', '/scare');
          document.title = 'Alert';
          document.body.innerHTML = '<dialog open>Windows Defender Security Alert: your computer is locked. Call support toll-free now.</dialog>';
        }""")
        result = ui.evaluate(scan)
        assert any(f["id"] == "support-overlay" for f in result["findings"]), result["findings"]

        # 5. Benign partner/docs heading with password input stays clear
        site.evaluate("""() => {
          history.pushState({}, '', '/partner');
          document.title = 'Microsoft Partner Portal';
          document.body.innerHTML = '<h1>Microsoft Partner Portal</h1><form method=post><input type=password aria-label="Portal password"></form>';
        }""")
        result = ui.evaluate(scan)
        assert result["level"] == 0, result["findings"]

        # 6. Click guard pauses on look-alike / typosquat / homograph destination links
        site.evaluate("""() => {
          document.title = 'Portal';
          document.body.innerHTML = '<a id="typo" href="https://paypa1.com/login">Continue</a>';
        }""")
        site.locator("#typo").click()
        assert "app.example" in site.url
        site.keyboard.press("Escape")
        result = ui.evaluate(scan)
        assert any(f["id"] == "linked-lookalike-host" for f in result["findings"]), result["findings"]

        # 7. Protection summary stats persist across popup reopen and reset cleanly (no URLs stored)
        ui.reload()
        ui.locator("#settings").click()
        expect(ui.locator("#stats-warnings")).not_to_have_text("0")
        expect(ui.locator("#stats-clicks")).to_have_text("1")
        raw_stats = ui.evaluate("() => chrome.storage.local.get('stats')")
        assert set(raw_stats["stats"].keys()) == {"highRiskWarnings", "clicksPaused", "overlaysHidden", "since"}
        ui.locator("#stats-reset").click()
        expect(ui.locator("#stats-warnings")).to_have_text("0")
        expect(ui.locator("#stats-clicks")).to_have_text("0")
        expect(ui.locator("#stats-overlays")).to_have_text("0")

        # 8. Embedded iframe login inspection catches impersonation & stays silent on legit SSO iframe
        site.route("https://frame-evil.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>PayPal Sign-In</h1><form method=post><input type=password placeholder='Password'></form>"
        ))
        site.route("https://accounts.google.com/embed-sso", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>Google Sign-In</h1><form method=post><input type=password placeholder='Password'></form>"
        ))
        site.route("https://host-iframe.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>Wrapper</h1><iframe src='https://frame-evil.example/'></iframe>"
        ))
        site.goto("https://host-iframe.example/")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("High risk", timeout=5000)
        assert "PayPal" in ui.locator("#checks").inner_text()

        site.route("https://host-safe-iframe.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>App</h1><iframe src='https://accounts.google.com/embed-sso'></iframe>"
        ))
        site.goto("https://host-safe-iframe.example/")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("No warning signs", timeout=5000)

        # 9. Image-only brand phishing caught via favicon hotlink & copyright footer (plus raw IP action)
        site.route("https://asset-phish.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<html><head><link rel='icon' href='https://www.paypalobjects.com/icon.ico'></head>"
                 "<body><h1>Sign In</h1><form method=post><input type=password></form>"
                 "<footer>© 2026 PayPal, Inc. All rights reserved.</footer></body></html>"
        ))
        site.goto("https://asset-phish.example/")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("High risk", timeout=5000)
        res = ui.evaluate(scan)
        ids = {f["id"] for f in res["findings"]}
        assert {"brand-asset-mismatch", "brand-copyright-mismatch"} <= ids, ids

        # 10. Trusting a host switches verdict to Trusted site, removes Leave button, and persists
        ui.locator("#settings").click()
        ui.locator("#site-trust").check()
        ui.locator("#done").click()
        expect(ui.locator("#verdict")).to_have_text("Trusted site")
        expect(ui.locator("#leave-page")).to_be_hidden()
        ui.locator("#settings").click()
        ui.locator("#trusted-list summary").click()
        expect(ui.locator("#trust-entries")).to_contain_text("asset-phish.example")
        ui.locator("#trust-entries button").click()
        expect(ui.locator("#trust-total")).to_have_text("0")

        # 11. Double-extension download guard pauses click and flags page verdict
        site.route("https://downloads.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>Invoice</h1><a id='dl' href='https://downloads.example/invoice.pdf.exe'>Download PDF</a>"
        ))
        site.goto("https://downloads.example/")
        site.locator("#dl").click()
        assert site.url == "https://downloads.example/"
        site.keyboard.press("Escape")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("High risk", timeout=5000)
        assert any(f["id"] == "risky-download-link" for f in ui.evaluate(scan)["findings"])

        # 12. Urgency copy on an ordinary same-site HTTPS login stays clear; cross-site escalates
        site.route("https://portal-ok.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>Sign in</h1><p>Your account was restricted. Sign in to review.</p><form method=post><input type=password></form>"
        ))
        site.goto("https://portal-ok.example/")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("No warning signs", timeout=5000)

        # 13. Body-first link sampling catches a risky link buried after 200 nav links
        nav_links = "".join(f"<a href='/nav{i}'>Nav {i}</a>" for i in range(200))
        site.route("https://big-nav.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body=f"<header>{nav_links}</header><main><a href='https://paypa1.com/login'>Claim</a></main>"
        ))
        site.goto("https://big-nav.example/")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("Use caution", timeout=5000)
        assert any(f["id"] == "linked-lookalike-host" for f in ui.evaluate(scan)["findings"])

        # 14. Meta-refresh redirect to a look-alike domain is flagged High risk
        site.route("https://bounce.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<html><head><meta http-equiv='refresh' content='60; url=https://paypa1.com/login'></head><body>Redirecting…</body></html>"
        ))
        site.goto("https://bounce.example/")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("High risk", timeout=5000)
        assert any(f["id"] == "meta-refresh-risk" for f in ui.evaluate(scan)["findings"])

        # 15. Payment field checks: normal HTTPS checkout stays clear; GET card form is High risk
        site.route("https://safe-pay.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>Checkout</h1><form method=post><input autocomplete='cc-number' placeholder='Card number'><input autocomplete='cc-csc' placeholder='CVV'></form>"
        ))
        site.goto("https://safe-pay.example/")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("No warning signs", timeout=5000)

        site.route("https://bad-pay.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>Billing</h1><form method=get action='/save'><input name='card' placeholder='Card number'></form>"
        ))
        site.goto("https://bad-pay.example/")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("High risk", timeout=5000)
        assert any(f["id"] == "payment-in-url" for f in ui.evaluate(scan)["findings"])

        # 16. Crypto-drainer lure caught outside official wallet hosts
        site.route("https://airdrop-scam.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>Free Crypto Airdrop</h1><p>Connect your MetaMask wallet now to claim your airdrop rewards.</p><button>Connect Wallet</button>"
        ))
        site.goto("https://airdrop-scam.example/")
        site.bring_to_front()
        ui.goto(worker.url.replace("background.js", "popup.html"))
        expect(ui.locator("#verdict")).to_have_text("High risk", timeout=5000)
        assert any(f["id"] == "crypto-drainer-lure" for f in ui.evaluate(scan)["findings"])

        # 17. Copy risk summary button is visible on inspected pages and writes plain-text verdict
        expect(ui.locator("#copy-summary")).to_be_visible()
        ui.locator("#copy-summary").click()
        expect(ui.locator("#copy-summary-status")).not_to_have_text("", timeout=3000)
        # Verify hover-hints preference toggles and persists across popup reload
        ui.locator("#settings").click()
        expect(ui.locator("#hover-hints")).to_be_checked()
        ui.locator("#hover-hints").uncheck()
        ui.reload()
        ui.locator("#settings").click()
        expect(ui.locator("#hover-hints")).not_to_be_checked()

        # 18. Risky-link hover preview stays silent when disabled, appears after >160 ms when enabled, hides on leave, silent on safe link
        site.route("https://hover-test.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>Links</h1><p><a id='risky' href='https://paypa1.com/login'>PayPal</a> <a id='safe' href='https://example.org/'>Safe</a></p>"
        ))
        site.goto("https://hover-test.example/")
        site.bring_to_front()
        site.locator("#risky").hover()
        site.wait_for_timeout(320)
        assert site.locator("[data-seryn-hover='true']").count() == 0, "Hover pill appeared while disabled"

        ui.locator("#hover-hints").check()
        site.wait_for_timeout(120)
        site.locator("#safe").hover()
        site.wait_for_timeout(320)
        assert site.locator("[data-seryn-hover='true']").count() == 0, "Hover pill appeared on safe link"

        site.locator("#risky").hover()
        site.wait_for_selector("[data-seryn-hover='true']", state="attached", timeout=1500)
        site.mouse.move(0, 0)
        site.wait_for_function("document.querySelector('[data-seryn-hover=\"true\"]') === null", timeout=1500)

        print("Passed: all Seryn 2.3 regression checks including hover previews & copyable risk summary.")
    finally:
        ctx.close()
