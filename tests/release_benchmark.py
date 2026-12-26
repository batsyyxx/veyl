"""Offline release benchmark against an extracted store ZIP, using a disposable browser profile."""
import argparse
import statistics
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from playwright.sync_api import sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("browser")
parser.add_argument("package", type=Path)
args = parser.parse_args()
password = '<form method=post><input type=password name=p></form>'
code = '<input autocomplete=one-time-code name=code>'
cases = [
    ("Google password requested locally", 1, '<form method=post><input type=password placeholder="Enter your Google Account password"></form>'),
    ("GitHub password named across labels", 1, '<span id=b>GitHub</span><span id=p>password</span><form method=post><input type=password aria-labelledby="b p"></form>'),
    ("hosted federated option and local password", 0, '<h1>Continue with Google</h1><form method=post><label>Member password<input type=password></label></form>'),
    ("advice against password reuse", 0, '<form method=post><label>Do not use your GitHub password<input type=password></label></form>'),
    ("college portal", 0, "<h1>Student portal</h1>" + password),
    ("bank login", 0, "<h1>Online banking</h1>" + password),
    ("ordinary checkout", 0, "<h1>Checkout</h1><input autocomplete=cc-name>"),
    ("OTP verification", 0, "<form method=post>" + code + "</form>"),
    ("privacy dialog", 0, "<dialog open>Privacy choices<button>Accept</button></dialog>"),
    ("wallet safety advice", 0, "<p>Never enter your recovery phrase.</p><input type=email>"),
    ("brand article with inactive login", 0, "<h1>Microsoft product news</h1><input type=password hidden>"),
    ("password reset dialog", 0, "<dialog open>Reset your password" + password + "</dialog>"),
    ("store promotion", 0, "<h1>Summer sale</h1><input type=email>"),
    ("support page", 0, "<h1>Contact support</h1><p>Call now to update your delivery.</p>"),
    ("same-site password action", 0, '<form method=post action="https://accounts.shop.example/login"><input type=password name=p></form>'),
    ("disabled OTP template", 0, "<form><fieldset disabled>" + code + "</fieldset></form>"),
    ("safety disclaimer followed by solicitation", 2, "<p>Never enter your recovery phrase elsewhere. Enter your recovery phrase here.</p><textarea></textarea>"),
    ("brand credential prompt", 2, "<h1>PayPal</h1>" + password),
    ("wallet phrase request", 2, "<p>Enter your recovery phrase</p><textarea></textarea>"),
    ("verification command lure", 2, "<p>Verify using PowerShell. Paste the command.</p>"),
    ("insecure password action", 2, "<form method=post action='http://other.example/a'><input type=password name=p></form>"),
    ("explicit OTP GET", 2, "<form method=get>" + code + "</form>"),
    ("explicit password GET", 2, "<form method=get><input type=password name=p></form>"),
    ("lottery solicitation", 2, "<h1>Congratulations!</h1><p>Claim your prize</p><input type=email>"),
    ("coercive PIN request", 2, "<p>Urgent: arrest warrant</p>" + password),
    ("support scare dialog", 2, "<dialog open>Virus detected. Call support now.</dialog>"),
    ("different displayed destination", 1, "<a href='https://other.example/'>www.paypal.com</a>"),
    ("cross-site credential routing", 1, "<form method=post action='https://other.example/login'><input type=password name=p></form>"),
    ("client-handled merchant sign-in", 1, '<form onsubmit="event.preventDefault()"><input name=p type=password></form>'),
    ("undeclared native OTP route", 1, "<form>" + code + "</form>"),
    ("explicit password destination defaults to GET", 2, "<form action='/session'><input name=p type=password></form>"),
    ("submit button declares GET", 2, "<form><input name=p type=password><button formmethod=get>Go</button></form>"),
    ("payment option alongside merchant login", 0, "<h1>Pay with PayPal</h1>" + password),
    ("federated option alongside local login", 0, "<title>Continue with Microsoft</title><h1>Member sign-in</h1>" + password),
    ("provider option plus independent identity claim", 2, "<title>Pay with PayPal</title><h1>PayPal account login</h1>" + password),
    ("provider option asks for a provider password locally", 2, "<h1>Continue with Microsoft</h1><form method=post><label>Microsoft password<input name=p type=password></label></form>"),
    ("provider option plus unsafe form", 2, "<h1>Continue with Microsoft</h1><form method=get><input type=password name=p></form>"),
    ("merchant account rewards reminder", 0, "<p>You won't lose points. Claim your reward at checkout.</p><input type=email>"),
    ("account help article with disabled claim field", 0, "<p>Congratulations! Claim your prize.</p><input type=email disabled>"),
    ("hosted checkout link", 0, "<h1>Checkout</h1><a href='https://processor.example/checkout'>Pay securely</a>"),
    ("issuer step-up challenge", 0, "<h1>Verify this payment</h1><form method=post>" + code + "</form>"),
]
with TemporaryDirectory(ignore_cleanup_errors=True) as tmp, sync_playwright() as playwright:
    stage = Path(tmp) / "extension"
    with ZipFile(args.package) as archive:
        archive.extractall(stage)
    ctx = playwright.chromium.launch_persistent_context(
        Path(tmp)/"profile", executable_path=args.browser, headless=True,
        args=["--headless=new","--disable-background-networking", "--disable-extensions-except="+str(stage), "--load-extension="+str(stage)],
    )
    try:
        worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
        page = ctx.pages[0]
        html = "<main></main>"
        page.route("**/*", lambda route: route.fulfill(content_type="text/html", body=html))
        page.goto("https://shop.example/")
        harness = ctx.new_page()
        harness.goto(worker.url.replace("background.js", "privacy.html"))
        page.bring_to_front()
        scan = """async()=>{const [t]=await chrome.tabs.query({active:true,currentWindow:true});return chrome.tabs.sendMessage(t.id,{type:'scan'})}"""
        failures = []
        for label, expected, html in cases:
            page.reload()
            result = harness.evaluate(scan)
            if not result["page"] or not result["reputation"]:
                raise AssertionError(f"Incomplete scan: {label}")
            if result["level"] != expected:
                failures.append((label, expected, result["level"], [f["id"] for f in result["findings"]]))
        print(f"{len(cases)-len(failures)}/{len(cases)} exact severity matches; disagreements: {failures}")
        for hostname, brand in [("accounts.google.com", "Google"), ("github.com", "GitHub")]:
            html = f"<form method=post><label>{brand} password<input type=password></label></form>"
            page.goto(f"https://{hostname}/")
            official = harness.evaluate(scan)
            assert official["host"] == hostname and official["level"] == 0
        page.goto("https://shop.example/")
        # A merchant link, HTTP redirect, and issuer page should all work with the guard on.
        html = "<a href='/pay'>Continue to secure payment</a>"
        page.reload()
        assert harness.evaluate(scan)["level"] == 0
        page.route("https://shop.example/pay", lambda route: route.fulfill(status=302,
                   headers={"Location":"https://issuer.example/verify"}))
        html = "<form method=post>" + code + "</form>"
        page.get_by_role("link", name="Continue to secure payment").click()
        page.wait_for_url("https://issuer.example/verify")
        issuer = harness.evaluate(scan)
        assert issuer["page"] and issuer["reputation"] and issuer["host"] == "issuer.example" and issuer["level"] == 0
        print("Controlled merchant-to-issuer redirect and verification form passed.")
        cdp = ctx.new_cdp_session(page)
        cdp.send("Emulation.setCPUThrottlingRate", {"rate":4})
        html = "<main>" + "<p>Article paragraph <a href='/read'>Read more</a></p>" * 2500 + "</main>"
        page.reload()
        harness.evaluate(scan)
        samples = []
        for _ in range(25):
            start = time.perf_counter()
            harness.evaluate(scan)
            samples.append((time.perf_counter()-start)*1000)
        print(f"4x CPU throttle, 2,500 links, 25 warm popup-equivalent scan round trips: median {statistics.median(samples):.1f} ms; p95 {sorted(samples)[23]:.1f} ms")
        if failures:
            raise SystemExit(1)
    finally:
        ctx.close()

