# Seryn 2.3.0 — Multi-Browser Store Submission Pack

**Recommended Store Listing Title:** `Seryn — Local Phishing & Link Guard` *(keeps toolbar icon crisp as `Seryn` while maximizing search discovery)*

## Packages

| Store | Fee | Package |
| --- | --- | --- |
| **Chrome Web Store** | \$5 one-time | `store/Seryn-2.3.0.zip` |
| **Microsoft Edge Add-ons** | **\$0 free** | `store/Seryn-2.3.0.zip` (same MV3 package) |
| **Firefox Add-ons (AMO)** | **\$0 free** | `store/Seryn-2.3.0-firefox.zip` (`background.scripts` + `gecko` settings) |

Build both locally with:
```bash
python scripts/build_store.py --firefox
```

## Listing Copy

**Tagline:** Invisible protection, Visible freedom

**Short description (manifest, 132 char limit):**
Local phishing & scam checker with explainable verdicts, link-click guard, deceptive overlay removal, and built-in pop-up blocking.

**Detailed description:**
Seryn helps you decide whether to trust an unfamiliar website before entering passwords, codes, or personal details. Open the toolbar icon (or press `Alt+Shift+V`) on any HTTP(S) page to inspect the address, sign-in form settings, embedded credential iframes, outgoing links, deceptive overlays, and bundled domain reputation—all running locally in your browser.

**Key features**
- **Explainable verdicts** — Clear risk levels (*No warning signs*, *Use caution*, *High risk*, *Trusted site*) backed by specific evidence rows, never opaque scores.
- **Look-alike & homograph detection** — Decodes Punycode (`xn--`) locally and catches international homographs, ASCII confusables (`paypa1.com`, `rnicrosoft.com`), typosquats, and hyphenated brand-lure domains.
- **Brand-mismatch & IP-target checks** — Flags sign-in pages hotlinking exclusive brand favicons/preview art, spoofing brand copyright footers, or submitting credentials to raw public IP addresses.
- **Embedded iframe login inspection** — Lightweight `all_frames` scanner flags phishing/insecure credential iframes while staying silent on ordinary embeds and official SSO hosts.
- **Link hover previews & copyable summary** — Subtle closed-Shadow-DOM warning pill on risky links (toggleable in Settings) and one-click **Copy risk summary** button for sharing a site verdict.
- **Compact Bloom click guard** — Pauses clicks on listed scam domains, embedded brand look-alikes, typosquats, or misleading link text with a 25 KB Bloom filter (87.7% smaller per tab) backed by exact worker confirmation.
- **Redirect unwrapping** — Locally inspects destinations inside Google (including regional domains), DuckDuckGo, YouTube, Meta (`l.facebook.com`, `l.instagram.com`), and Outlook SafeLinks wrappers.
- **Pop-up network blocking** — Ships HaGeZi’s Pop-Up Ads list (71,429 domains) plus an optional AdGuard extra list (116 additional third-party destinations) with independent switches and per-tab pause.
- **Deceptive overlay removal** — Detects floating scareware / Windows Defender / device-locked alerts and lets you hide and restore them cleanly.
- **Full user controls** — `Alt+Shift+V` shortcut, Trusted websites allowlist, Muted websites list, local privacy-safe Protection summary counters with Reset, and validated JSON settings export/import.
- **Private by design** — Zero accounts, zero analytics, zero external reputation calls. Redacted false-warning and broken-site reports omit URLs, hostnames, and page text.
- **AMOLED dark & light themes** — Follows browser theme automatically or locks to crisp white or true `#000000` AMOLED dark with brass accents.

## Single Purpose & Permissions Justification

**Single purpose:** Warn about phishing, scam, and deceptive pop-up signals during web browsing so the user can make informed navigation decisions.

| Permission / Access | User-facing purpose |
| --- | --- |
| `http://*/*`, `https://*/*` content scripts | Analyze pages on load and relevant DOM/route changes; run lightweight `all_frames` credential check inside subframes; render optional warning UI inside closed Shadow DOM. |
| `activeTab` | Identify the active tab when opening the popup and read available DNR match counts for that tab. |
| `scripting` | Attach the page scanner after toolbar invocation on tabs already open at install time. |
| `contextMenus` | Right-click “Inspect link in Seryn” to check an HTTP(S) link before visiting it. |
| `storage` | Save theme, warning toggles, trusted/muted hosts, and aggregate local counters; pass one-shot right-click link results in session storage. |
| `declarativeNetRequest` | Toggle bundled static pop-up blocking rulesets and manage temporary per-tab pause session rules. |

**Remote executable code:** None. All JavaScript, `tldts` PSL parsing, and blocklist snapshots are bundled in the extension package.

## Store URLs & Privacy

- **Source / License:** https://github.com/batsyyxx/seryn (**GPL-3.0**)
- **Privacy Policy URL:** https://github.com/batsyyxx/seryn/blob/main/PRIVACY.md
- **Support URL:** https://github.com/batsyyxx/seryn/issues

## Store Assets

- **Icon (128×128):** `icons/icon128.png` · **Edge Logo (300×300):** `store/edge-logo-300.png`
- **Small promo tile (440×280):** `store/promo-small.png`
- **Screenshots (1280×800):**
  1. `store/screenshot-1-popup.png` — Light & AMOLED dark clear verdict views
  2. `store/screenshot-2-warning.png` — High-risk phishing detection & evidence
  3. `store/screenshot-3-settings.png` — Controls, stats, trusted/muted hosts & backup
  4. `store/page-warning.png` — In-page closed-Shadow-DOM warning banner

## Non-Trader Privacy Checklist

- [x] Root GPL-3.0 `LICENSE` matching bundled HaGeZi & AdGuard lists (`data/LICENSE`, `data/ADGUARD-LICENSE`) and `vendor/tldts/LICENSE` (MIT).
- [x] Public HTTPS Privacy Policy live at `https://github.com/batsyyxx/seryn/blob/main/PRIVACY.md`.
- [x] Dedicated anonymous GitHub Issues support URL (`https://github.com/batsyyxx/seryn/issues`).
- [ ] Declare **Non-Trader** (free, open-source, no monetization) on each store dashboard.
- [ ] Use a separate non-personal publisher contact email if you want to keep your personal Gmail off store listings.
- [ ] Upload `store/Seryn-2.3.0.zip` (Chrome / Edge) or `store/Seryn-2.3.0-firefox.zip` (Firefox) and the assets above.
