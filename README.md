<p align="center">
  <img src="store/seryn-mark.png" width="88" height="88" alt="Seryn">
</p>

<h1 align="center">Seryn</h1>

<p align="center">
  <strong>Invisible protection, Visible freedom</strong><br>
  Local-first Chrome Manifest V3 extension for phishing &amp; scam detection, link-click protection, deceptive overlay removal, and built-in pop-up blocking.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.3.0-e5be5e?style=flat-square" alt="Version 2.3.0">
  <img src="https://img.shields.io/badge/manifest-v3-4ade9d?style=flat-square" alt="Manifest V3">
  <img src="https://img.shields.io/badge/browsers-Chrome%20%7C%20Edge%20%7C%20Firefox-9ea2ab?style=flat-square" alt="Chrome, Edge, and Firefox">
  <img src="https://img.shields.io/badge/license-GPL--3.0-blue?style=flat-square" alt="GPL-3.0 License">
</p>

---

## Screenshots

| Clear Verdicts (Light &amp; AMOLED Dark) | High-Risk Warning &amp; Evidence | Controls &amp; Settings |
| :---: | :---: | :---: |
| ![Seryn popup in light and AMOLED dark modes](store/screenshot-1-popup.png) | ![Seryn high-risk detection view](store/screenshot-2-warning.png) | ![Seryn settings panel](store/screenshot-3-settings.png) |

---

## Features

- **Explainable verdicts** — Replaces opaque numeric trust scores with plain-language risk levels (*No warning signs*, *Use caution*, *High risk*) backed by expandable evidence rows across address, page signals, deceptive pop-ups, and domain reputation.
- **100% local inspection** — Checks run directly in your browser using bundled rules and domain snapshots. Zero accounts, zero analytics, and zero visited URLs sent to external services.
- **On-click link guard** — Intercepts unmodified clicks on links matching the bundled HaGeZi Fake list, embedded brand look-alikes (29 protected domains), or misleading displayed URLs—even past the first links on the page.
- **Redirect unwrapping** — Inspects destinations inside Google (including regional domains), DuckDuckGo, YouTube, Meta (`l.facebook.com`, `l.instagram.com`), and Outlook SafeLinks wrappers locally without visiting them.
- **Right-click link check** — Inspect any HTTP(S) link address and domain reputation before opening it.
- **Built-in pop-up blocking** — Uses Chrome `declarativeNetRequest` with HaGeZi's Pop-Up Ads list (71,429 domains) plus an optional AdGuard extra list (116 additional third-party destinations), independent toggles, and a per-tab temporary pause rule.
- **Scareware overlay hider** — Detects floating fake virus / Windows Defender / device-locked support alerts and lets you hide and restore them cleanly.
- **AMOLED dark &amp; light themes** — Follows your browser color scheme by default, with overrides for crisp white or true `#000000` AMOLED dark with brass accents.
- **Link hover previews &amp; copyable summary** — Shows a subtle closed-Shadow-DOM warning pill when hovering over a risky link (zero page-link mutation, toggleable in Settings) and adds a one-click **Copy risk summary** button in the popup.
- **Payment, ID &amp; crypto-drainer checks** — Flags credit card, CVV, SSN, and bank-routing/IBAN forms using HTTP, GET, or untrusted cross-site targets (staying quiet on ordinary HTTPS checkouts) plus fake wallet-connect/airdrop drainer lures outside official wallet domains.
- **Smart body-first link sampling &amp; meta-refresh guard** — Prioritizes `<main>` / `<article>` links (up to 512 anchors, 64 unique hosts) so nav menus never hide body threats, and flags automatic `<meta http-equiv="refresh">` bounces to look-alike, shortened, or risky download targets.
- **Double-extension &amp; script download guard** — Pauses and warns on disguised downloads like `invoice.pdf.exe` and high-risk `.hta` / `.scr` / `.lnk` / `.vbs` / `.reg` files without interrupting ordinary `.exe`, `.pdf`, or `.zip` downloads.
- **Urgency-credential lure check** — Flags urgent account-suspension/deletion phrasing combined with risky (cross-site, insecure, spoofed, or look-alike) sign-in forms.
- **Brand-mismatch &amp; IP-target checks** — Flags sign-in pages that hotlink brand favicons/preview images, spoof brand copyright footers, or POST credentials to a raw public IP address.
- **Embedded iframe login inspection** — A lightweight subframe scanner inspects iframes that render password or one-time-code inputs (staying silent on ordinary embeds and official SSO hosts) and flags impersonation, insecure HTTP/GET forms, and look-alike or listed hosts.
- **Look-alike &amp; homograph detection** — Decodes Punycode (`xn--`) locally and flags international homographs (e.g. Cyrillic `apple.com`), ASCII confusables (`paypa1.com`, `rnicrosoft.com`), typosquats, and hyphenated brand-lure domains.
- **Compact Bloom click index** — Ships a 25 KB Bloom filter (19.2 KB `Uint8Array` per tab, 87.7% smaller than a raw JS string array) with exact service-worker confirmation.
- **Local protection summary** — Tracks aggregate high-risk alerts, paused clicks, and hidden overlays locally in Settings with one-click reset and zero URLs stored.
- **Trusted hosts, shortcut &amp; backup** — Open Seryn anytime with `Alt+Shift+V`, allowlist trusted internal sites separately from muted hosts, and export/import validated settings JSON (excluding stats and browsing data).
- **Redacted diagnostics** — Previewable false-warning and broken-site reports omit URLs, hostnames, and page text before copying.

---

## Installation

### From a Release Archive
Download `Seryn-2.3.0.zip` (Chrome / Edge) or `Seryn-2.3.0-firefox.zip` (Firefox) from the [Releases](https://github.com/batsyyxx/seryn/releases) page:

- **Chrome / Edge:** Extract the ZIP → open `chrome://extensions` (or `edge://extensions`) → enable **Developer mode** → **Load unpacked** → select the extracted folder.
- **Firefox:** Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → select `Seryn-2.3.0-firefox.zip`.

### From Source
```bash
git clone https://github.com/batsyyxx/seryn.git
```
Load the cloned directory via `chrome://extensions` → **Developer mode** → **Load unpacked**. No build step is required.

---

## Architecture

| File | Responsibility |
| --- | --- |
| `manifest.json` | MV3 configuration, permissions, static DNR rulesets, content script declaration |
| `background.js` | Service worker handling context-menu checks, address-only reputation lookups, badge updates, and ruleset persistence |
| `content.js` | Top-level page scanner, SPA route watcher, mutation guard, overlay hider, and closed-Shadow-DOM warning UI |
| `frame-scan.js` | Lightweight `all_frames` scanner for embedded password and one-time-code forms |
| `heuristics.js` | Shared address/page risk analyzer, brand-in-host detector, redirect unwrapper, and recovery-phrase solicitation guard |
| `link-check.js` | Binary search over sorted scam-host index and `tldts`-backed misleading link comparison |
| `popup.html` / `popup.css` / `popup.js` | Toolbar toolbox UI, evidence views, settings, per-tab pause, and redacted report previews |
| `appearance.css` / `appearance.js` | Theme tokens and cross-document light/dark/system sync |
| `preferences.js` | Shared warning preference defaults and hostname normalization |
| `data/` | Pinned HaGeZi &amp; AdGuard upstream snapshots, compiled click index, and DNR rulesets |
| `vendor/tldts/` | Bundled `tldts` 7.6.2 (MIT) with Public Suffix List private-domain support |

---

## Development &amp; Verification

Run unit tests and generated-artifact checks:

```bash
node --test tests/*.test.cjs
python scripts/compile_protection.py --check
python scripts/build_store.py --firefox
```

Run browser E2E tests (requires a Playwright environment with Chromium / Chrome for Testing):

```bash
python tests/browser_appearance.py <chromium> store/Seryn-2.3.0.zip
python tests/browser_protection.py <chromium> store/Seryn-2.3.0.zip
python tests/browser_background.py <chromium> store/Seryn-2.3.0.zip
python tests/browser_brand_links.py <chromium>
python tests/browser_scan_footer.py <chromium>
python tests/browser_seryn_extras.py <chromium> store/Seryn-2.3.0.zip
python tests/release_benchmark.py <chromium> store/Seryn-2.3.0.zip
python tests/evaluate_metrics.py <chromium> store/Seryn-2.3.0.zip --output tests/evaluation-results.json
```

See [tests/EVALUATION.md](tests/EVALUATION.md) for measured Precision / Recall / F1 across controlled fixtures, real-world domain corpora, live benign sites, and historical independent datasets.

### Updating Blocklists

1. Stage a pinned HaGeZi commit:
   ```bash
   python scripts/stage_blocklists.py <40-char-commit-sha> <staging-dir>
   ```
2. Review additions, removals, and legitimate-host regressions:
   ```bash
   python scripts/review_lists.py --base HEAD --candidate <staging-dir> --output review.json
   ```
3. Copy reviewed snapshots and updated `data/NOTICE.md` into `data/`, recompile with `python scripts/compile_protection.py`, rebuild with `python scripts/build_store.py --firefox`, and re-run `tests/browser_protection.py`.

---

## Privacy

Seryn does not collect, transmit, or sell browsing data, credentials, or telemetry. Checks run locally on your device. Read the full [Privacy Policy](PRIVACY.md).

---

## Known Limitations

- Local heuristics are advisory and can both miss novel phishing campaigns and flag unusual legitimate forms.
- Non-credential embedded iframes and closed third-party shadow DOMs are outside content-script inspection.
- First-party direct visits to pop-up ad domains are not blocked by `declarativeNetRequest` rules (`domainType: "thirdParty"`).
- Bundled blocklists are point-in-time snapshots updated with extension releases.

---

## License &amp; Attributions

Seryn is licensed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE).

Third-party components and data snapshots:
- [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) — GPL-3.0 (`data/LICENSE`)
- [AdGuard DNS Popup Hosts Filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) — GPL-3.0 (`data/ADGUARD-LICENSE`)
- [tldts](https://github.com/remusao/tldts) — MIT (`vendor/tldts/LICENSE`)

See [data/NOTICE.md](data/NOTICE.md) for exact pinned upstream revisions.
