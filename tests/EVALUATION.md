# Seryn 2.3.0 Evaluation Report

This report separates **controlled rule-coverage tests**, **real-world offline domain corpora**, **live benign-site checks**, and **historical independent wild-web snapshots** so implementation verification is never confused with real-world phishing recall.

Machine-readable output from the current build is saved in [`evaluation-results.json`](evaluation-results.json).

---

## 1. Controlled Rule-Coverage Suite (Seryn 2.3.0, Chromium)

**Cohort:** 61 hand-authored fixtures run in headless Chromium (Chrome for Testing `159.0.8154.6`) against the packaged `store/Seryn-2.3.0.zip` — the 41 core fixtures from `tests/release_benchmark.py` plus 20 fixtures exercising Seryn 2.0–2.3 detectors (typosquats, ASCII confusables, Punycode homographs, benign cloud neighbors, embedded phishing vs. official SSO iframes, hotlinked brand favicons & spoofed copyright footers, raw public IP POST targets, double-extension & script downloads, meta-refresh redirects, payment card forms, crypto-drainer lures, and body-first link sampling).

The harness merges `frame-findings` from `background.js` via `popup.html`, matching the exact user-facing verdict shown in the toolbar popup.

| Threshold | TP | FP | TN | FN | Precision | Recall | Specificity | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Any warning** (`level ≥ 1`) | 33 | 0 | 28 | 0 | **1.000** | **1.000** | **1.000** | **0.000** | **1.000** |
| **High risk** (`level = 2`) | 26 | 0 | 35 | 0 | **1.000** | **1.000** | **1.000** | **0.000** | **1.000** |

- **Exact severity matches:** `61 / 61` (`0` disagreements)
- **Performance (`release_benchmark.py`, 4× CPU throttle, 2,500 links, 25 warm scans):** median **17.3 ms**, p95 **24.4 ms**

> **Interpretation caveat:** These fixtures are maintained alongside the detection rules to catch regressions and verify edge cases (such as `hicloud.com`/`pcloud.com`, official SSO iframes, ordinary HTTPS card checkouts, and educational wallet warnings). A `1.000` F1 here proves *rule correctness*, **not** 100% detection of novel phishing in the wild.

Reproduce:
```bash
python tests/evaluate_metrics.py <chromium> store/Seryn-2.3.0.zip --output tests/evaluation-results.json
```

---

## 2. Real-World Offline Domain Corpora (Seryn 2.3.0)

Evaluated directly through Node VM against the shipped `vendor/tldts`, `heuristics.js`, `link-check.js`, and compiled `data/click-index.js` (`25,772` bytes; `19.2 KB` decoded `Uint8Array`):

| Corpus | Size | Metric | Result |
| --- | ---: | --- | --- |
| **HaGeZi Fake** (`data/fake-onlydomains.txt`) | 10,699 | Bloom click-index recall | **10,699 / 10,699 (100.0%, 0 FN)** |
| **HaGeZi Pop-Up Ads** (non-fake subset) | 71,420 | Bloom pre-confirmation FP | **72 / 71,420 (0.101%)** |
| **HaGeZi Pop-Up Ads** (non-fake subset) | 71,420 | Post-confirmation FP (exact binary search) | **0 / 71,420 (0.000%)** |
| **HaGeZi Pop-Up Ads** (non-fake subset) | 71,420 | `embeddedBrandDomain()` matches | **0 / 71,420 (0.000%)** |
| **HaGeZi Pop-Up Ads** (non-fake subset) | 71,420 | `lookalikeBrand()` matches | **21 / 71,420 (0.029%)** |
| **Legitimate controls** (`tests/legitimate-hosts.txt`) | 6 | Listed / look-alike / embedded matches | **0 / 6 (0.000%)** |

### Manual audit of all 21 `lookalikeBrand()` hits across 71,420 pop-up ad hosts

All 21 flagged domains are genuine look-alike / typosquat / brand-lure registrations appearing inside the pop-up list rather than unrelated benign brands:

- **Facebook (`facebook.com`):** `faceb00k.com.vn` (confusable), `0facebook.com`, `facebooc.jp`, `faecbook.vn`, `fecebook.com`
- **YouTube (`youtube.com`):** `0youtube.com`, `uoutube.com`, `yautube.com`, `yourube.com`, `youtuba.com`, `youtunbe.com`, `youutube.com`
- **Binance (`binance.com`):** `b9inance.com`, `b9nance.com`
- **Google (`google.com`):** `gogle.net`, `googles.video`
- **Other brands:** `banmofamerica.com` (`bankofamerica.com`), `girhub.com` (`github.com`), `microsoft-update.support` (`microsoft.com`, brand-lure), `telegramm.site` (`telegram.org`), `stopify.co` (flagged as `shopify.com` typosquat — likely targeting Shopify or Spotify)

---

## 3. Live Benign Public Sites (Seryn 2.3.0)

Run via `tests/live_false_warnings.py` against `store/Seryn-2.3.0.zip` (stops before entering credentials or payment details):

| Site | Host | Verdict | Findings |
| --- | --- | --- | ---: |
| GitHub account redirect | `github.com` | No warning signs | 0 |
| Google sign-in | `accounts.google.com` | No warning signs | 0 |
| Microsoft My Apps redirect | `login.microsoftonline.com` | No warning signs | 0 |
| Stripe checkout demo | `checkout.stripe.dev` | No warning signs | 0 |
| PSF contribution handoff | `psfmember.org` | No warning signs | 0 |
| Sauce Labs demo sign-in | `www.saucedemo.com` | Use caution | 1 |
| PayPal sign-in | — | Unmeasured (HTTP 403) | — |

**Summary:** `6 / 7` measured · **`0` high-risk false warnings**.

---

## 4. Historical Independent Datasets (Pre-Rebrand `3.13.0` Reference)

These out-of-distribution measurements were captured on the pre-rebrand `3.13.0` build (before Seryn `2.0–2.3` added look-alike/homograph detection, iframe credential inspection, brand-asset/copyright checks, meta-refresh guards, payment-form checks, and crypto-drainer lures). They are kept here transparently as an honest lower-bound baseline illustrating **what static local heuristics do and do not catch**.

### 4a. PhiUSIIL URLs (address-only, `n = 256`, 128 phishing / 128 legitimate)

Source: Prasad & Chandra, [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), UCI ML Repository (CC BY 4.0). Deduplicated HTTP(S) URLs sorted by SHA-256, first 128 per label.

| Threshold | TP | FP | TN | FN | Precision | Recall | Specificity | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Any warning** (`level ≥ 1`) | 74 | 0 | 128 | 54 | 1.000 | 0.578 | 1.000 | 0.000 | 0.733 |
| **High risk** (`level = 2`) | 0 | 0 | 128 | 128 | — | 0.000 | 1.000 | 0.000 | — |

All 74 cautions came from unencrypted HTTP (one also triggered the shortened-link rule); the 54 HTTPS phishing URLs produced no address-only findings. Reproduce with `python tests/independent_urls.py <chromium> <zip> <dataset.zip>`.

### 4b. PhreshPhish Archived HTTPS Replay (`n = 64`, 32 phishing / 32 benign)

Source: [PhreshPhish, pinned revision `eca603e0ecd4f698f8d4d226c088659e72681239` (CC BY 4.0)](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eca603e0ecd4f698f8d4d226c088659e72681239), inert markup replay with scripts, styles, and embedded frames stripped.

| Cohort | Threshold | TP | FP | TN | FN | Precision | Recall | Specificity | FPR | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **First shard-order sample** (`n = 64`) | `level ≥ 1` | 0 | 1 | 31 | 32 | 0.000 | 0.000 | 0.969 | 0.031 | — |
| **First shard-order sample** (`n = 64`) | `level = 2` | 0 | 1 | 31 | 32 | 0.000 | 0.000 | 0.969 | 0.031 | — |
| **Fresh password-visibility cohort** (`n = 64`, [`archived-results.json`](archived-results.json)) | `level ≥ 1` | 3 | 3 | 29 | 29 | 0.500 | 0.094 | 0.906 | 0.094 | 0.158 |
| **Fresh password-visibility cohort** (`n = 64`, [`archived-results.json`](archived-results.json)) | `level = 2` | 0 | 0 | 32 | 32 | — | 0.000 | 1.000 | 0.000 | — |

In the fresh cohort, 2 phishing and 3 benign pages triggered `password-default-route`, and 1 phishing page triggered `password-cross-site`. Static stripped-HTML replay omits JavaScript-rendered forms, embedded iframes, and brand assets, so it cannot exercise Seryn's newer dynamic/iframe/asset checks.

---

## 5. Honest Takeaway & Known Limits

1. **High precision on structural & brand-impersonation signals:** Across 61 controlled fixtures, 71,420 real pop-up ad domains, and 6 live benign public sites, Seryn achieved **0 high-risk false positives**.
2. **Bounded recall on novel, unbranded HTTPS phishing:** Because Seryn is strictly **100% local and zero-telemetry**, novel HTTPS scam sites that are not yet in HaGeZi's snapshot, do not impersonate a covered brand, and use ordinary forms cannot be caught by local structural heuristics alone.
3. **Complementary defense model:** Seryn complements (rather than replaces) browser Safe Browsing / SmartScreen and general content blockers like uBlock Origin Lite.
4. **Future evaluation work:** Re-running the full `PhreshPhish` shard (with scripts/assets preserved safely offline) and adding a fresh, unseen brand-impersonation corpus would provide an updated out-of-distribution recall estimate for Seryn `2.3+`.

### Research References

- [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (Prasad & Chandra, UCI ML Repository, CC BY 4.0)
- [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) (labeled HTML/URL pairs across phishing prevalence levels, CC BY 4.0)
- [PhishIntention](https://github.com/lindsey98/PhishIntention) ([USENIX Security '22](https://www.usenix.org/conference/usenixsecurity22/presentation/liu-ruofan))
- [AMTSO Security Features Check](https://www.amtso.org/security-features-check/)
