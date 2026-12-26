"""Render Seryn's icons, promo tile, and Chrome Web Store 1280x800 showcase screenshots."""
import argparse
import base64
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

parser = argparse.ArgumentParser()
parser.add_argument("chromium")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]

draw_icon = """async ({size, source}) => {
  const image = new Image();
  image.src = source;
  await image.decode();
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = size;
  canvas.getContext('2d').drawImage(image, 0, 0, size, size);
  return canvas.toDataURL('image/png').split(',')[1];
}"""

source = "data:image/svg+xml;base64," + base64.b64encode((root / "icons/seryn.svg").read_bytes()).decode()

SHOWCASE_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    width: 1280px;
    height: 800px;
    overflow: hidden;
    background:
      radial-gradient(ellipse 680px 440px at 78% 18%, rgba(233, 196, 106, 0.14), transparent 68%),
      radial-gradient(ellipse 520px 380px at 18% 82%, rgba(74, 222, 157, 0.08), transparent 72%),
      #060709;
    color: #f3f2ee;
    font: 16px/1.45 "Segoe UI Variable Display", "Segoe UI", system-ui, sans-serif;
  }
  .canvas {
    height: 100%;
    padding: 58px 72px;
    display: grid;
    grid-template-columns: 1fr auto;
    align-items: center;
    gap: 54px;
  }
  .copy { max-width: 560px; }
  .brand-row { display: flex; align-items: center; gap: 14px; margin-bottom: 24px; }
  .brand-row img { width: 48px; height: 48px; border-radius: 12px; }
  .brand-row span { font-size: 24px; font-weight: 700; letter-spacing: -0.03em; }
  h1 {
    margin: 0 0 18px;
    font-size: 48px;
    font-weight: 750;
    letter-spacing: -0.04em;
    line-height: 1.07;
  }
  p.lead {
    margin: 0 0 28px;
    font-size: 19px;
    color: #a9adb5;
    line-height: 1.5;
  }
  .chips { display: flex; flex-wrap: wrap; gap: 10px; }
  .chip {
    font-size: 13px;
    font-weight: 600;
    color: #ecc768;
    background: rgba(236, 199, 104, 0.1);
    border: 1px solid rgba(236, 199, 104, 0.28);
    padding: 8px 14px;
    border-radius: 999px;
  }
  .frames {
    display: flex;
    align-items: center;
    gap: 24px;
  }
  .frame {
    border-radius: 18px;
    overflow: hidden;
    border: 1px solid rgba(255, 255, 255, 0.14);
    box-shadow: 0 28px 72px rgba(0, 0, 0, 0.65);
    background: #000;
  }
  .frame img { display: block; width: 340px; height: auto; }
  .frame.single img { width: 400px; }
  .frame.back { transform: translateY(20px); opacity: 0.96; }
</style>
</head>
<body>
  <div class="canvas">
    <div class="copy">
      <div class="brand-row">
        <img src="ICON_DATA" alt="">
        <span>Seryn</span>
      </div>
      <h1>TITLE_TEXT</h1>
      <p class="lead">LEAD_TEXT</p>
      <div class="chips">CHIP_HTML</div>
    </div>
    <div class="frames">FRAME_HTML</div>
  </div>
</body>
</html>"""


def to_data_uri(png_bytes):
    return "data:image/png;base64," + base64.b64encode(png_bytes).decode()


def render_showcase(page, title, lead, chips, frames, icon_uri, out_path):
    html = (
        SHOWCASE_HTML
        .replace("ICON_DATA", icon_uri)
        .replace("TITLE_TEXT", title)
        .replace("LEAD_TEXT", lead)
        .replace("CHIP_HTML", "".join(f'<span class="chip">{c}</span>' for c in chips))
        .replace("FRAME_HTML", frames)
    )
    page.set_viewport_size({"width": 1280, "height": 800})
    page.set_content(html, wait_until="load")
    page.screenshot(path=out_path)


with sync_playwright() as pw, TemporaryDirectory(ignore_cleanup_errors=True) as profile:
    browser = pw.chromium.launch(executable_path=args.chromium)
    try:
        page = browser.new_page()
        for size in (16, 32, 48, 128):
            data = base64.b64decode(page.evaluate(draw_icon, {"size": size, "source": source}))
            (root / f"icons/icon{size}.png").write_bytes(data)
        (root / "store/edge-logo-300.png").write_bytes(
            base64.b64decode(page.evaluate(draw_icon, {"size": 300, "source": source}))
        )
        (root / "store/seryn-mark.png").write_bytes(
            base64.b64decode(page.evaluate(draw_icon, {"size": 512, "source": source}))
        )
        page.set_viewport_size({"width": 440, "height": 280})
        page.goto((root / "store/promo-small.html").as_uri())
        page.wait_for_function("document.images[0].naturalWidth === 128")
        page.screenshot(path=root / "store/promo-small.png")
    finally:
        browser.close()

    icon_uri = to_data_uri((root / "icons/icon128.png").read_bytes())

    ctx = pw.chromium.launch_persistent_context(
        profile,
        executable_path=args.chromium,
        headless=True,
        args=[f"--disable-extensions-except={root}", f"--load-extension={root}"],
    )
    try:
        worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
        popup_url = worker.url.replace("background.js", "popup.html")

        # 1. Capture live clear popup (AMOLED dark & Light)
        site = ctx.pages[0]
        site.route("https://account.example.org/**", lambda r: r.fulfill(
            content_type="text/html",
            body="<h1>Member Portal</h1><form method=post><input type=password></form><a href='/docs'>Docs</a>"
        ))
        site.goto("https://account.example.org/")
        ui = ctx.new_page()
        ui.set_viewport_size({"width": 400, "height": 596})
        ui.emulate_media(color_scheme="dark", reduced_motion="reduce")
        site.bring_to_front()
        ui.goto(popup_url)
        expect(ui.locator("#verdict")).to_have_text("No warning signs")
        clear_dark = to_data_uri(ui.screenshot())

        # Capture Settings view (AMOLED dark)
        ui.locator("#settings").click()
        expect(ui.locator("#theme")).to_be_visible()
        ui.locator("#theme").blur()
        settings_dark = to_data_uri(ui.screenshot())

        # Capture Light mode Clear view (let theme transition settle)
        ui.emulate_media(color_scheme="light", reduced_motion="reduce")
        ui.locator("#done").click()
        expect(ui.locator("#verdict")).to_have_text("No warning signs")
        ui.wait_for_timeout(250)
        clear_light = to_data_uri(ui.screenshot())

        # 2. Capture live High-risk popup + realistic phishing banner page
        site.route("https://secure-notice.example/**", lambda r: r.fulfill(
            content_type="text/html",
            body="""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>PayPal - Secure Sign-In</title>
            <style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f6f9;font:15px system-ui,sans-serif;color:#1f2937}
            .card{background:#fff;width:390px;padding:34px;border-radius:14px;border:1px solid #e5e7eb;box-shadow:0 12px 32px #0001}
            h1{margin:0 0 8px;font-size:22px;color:#003087}p{margin:0 0 20px;color:#6b7280;font-size:14px}
            input{width:100%;padding:12px;margin-bottom:12px;border:1px solid #d1d5db;border-radius:8px;font:inherit;box-sizing:border-box}
            button{width:100%;padding:12px;border:0;border-radius:8px;background:#0070ba;color:#fff;font-weight:600;font-size:15px}
            </style></head><body><div class="card"><h1>PayPal Sign-In</h1>
            <p>Confirm your account credentials to restore access.</p>
            <form method="post"><input type="email" placeholder="Email address"><input type="password" placeholder="Password">
            <button>Continue</button></form></div></body></html>"""
        ))
        site.set_viewport_size({"width": 1280, "height": 800})
        site.emulate_media(color_scheme="dark", reduced_motion="reduce")
        site.bring_to_front()
        site.goto("https://secure-notice.example/")
        site.wait_for_function("document.body.lastElementChild?.dataset?.serynUi === 'true'")
        site.screenshot(path=root / "store/page-warning.png")

        ui.emulate_media(color_scheme="dark", reduced_motion="reduce")
        ui.reload()
        expect(ui.locator("#verdict")).to_have_text("High risk")
        high_risk_dark = to_data_uri(ui.screenshot())

        # Render 1280x800 showcase screenshots
        stage = ctx.new_page()
        render_showcase(
            stage,
            "Clear verdicts.<br>Zero guesswork.",
            "Inspect page signals, sign-in forms, outgoing links, and bundled domain reputation locally—without sending your browsing history anywhere.",
            ["100% On-device", "No account needed", "MV3 compliant"],
            f'<div class="frame back"><img src="{clear_light}"></div><div class="frame"><img src="{clear_dark}"></div>',
            icon_uri,
            root / "store/screenshot-1-popup.png",
        )
        render_showcase(
            stage,
            "Catch risky pages<br>before you submit.",
            "Seryn explains every warning in plain language—impersonated logins, unsafe credential routes, scam overlays, and listed pop-up domains.",
            ["Link-click guard", "Leave-page action", "Reversible overlay hide"],
            f'<div class="frame single"><img src="{high_risk_dark}"></div>',
            icon_uri,
            root / "store/screenshot-2-warning.png",
        )
        render_showcase(
            stage,
            "Built for control.<br>Tuned to stay quiet.",
            "Toggle HaGeZi and AdGuard pop-up lists independently, pause blocking per tab, mute trusted hosts, or preview redacted reports.",
            ["AMOLED dark & light", "Per-tab pause", "Redacted reports"],
            f'<div class="frame single"><img src="{settings_dark}"></div>',
            icon_uri,
            root / "store/screenshot-3-settings.png",
        )
        print("Rendered icons, promo tile, page warning, and 3 showcase screenshots.")
    finally:
        ctx.close()
