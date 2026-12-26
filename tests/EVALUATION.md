# Seryn 3.13.0 evaluation

## Independently labeled addresses

The sample uses Prasad and Chandra's [PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset), UCI Machine Learning Repository, CC BY 4.0. Labels describe the historical dataset. Within each label, the test deduplicates HTTP(S) addresses, sorts by SHA-256 of the exact URL string and selects the first 128. No detection rules were changed using this sample.

| External label | Addresses | No warning signs | Use caution | High risk | Clicks paused |
| --- | ---: | ---: | ---: | ---: | ---: |
| Phishing | 128 | 54 | 74 | 0 | 0 |
| Legitimate | 128 | 128 | 0 | 0 | 0 |

All 74 cautions included the unencrypted HTTP finding. One also had a shortened-link finding. The other 54 phishing addresses used HTTPS and produced no findings. This sample provides little evidence for identifying phishing from an unfamiliar HTTPS address alone.

The test runs the packaged address checks and reputation lookup. It also clicks each address on a controlled page with the neutral link text “Continue” and default warning preferences. Navigation is intercepted and destinations are never loaded. These results measure address evidence and click interruptions. They cannot measure forms, overlays, page-level warnings, or the prevalence of phishing during normal browsing.

To reproduce, download the [UCI archive](https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip). Run the following with Python and Playwright installed. The script verifies the archive digest before sampling.

~~~text
python tests/independent_urls.py <chromium-executable> store/Seryn-3.13.0.zip <dataset.zip>
~~~

## Pages checked in Chromium

The packaged extension matched expected severity on all 37 controlled page fixtures and the simulated merchant-to-issuer verification flow. These fixtures exercise specific rules and are maintained in this project.

On public sites, GitHub, Google, Microsoft, Stripe and the Python Software Foundation contribution flow completed with no warning signs. The Sauce Labs demo sign-in produced one caution. PayPal returned HTTP 403 and could not be assessed. Testing ended before entering credentials or payment details. Reproduce with the same browser and ZIP using tests/live_false_warnings.py.

## Archived HTTPS pages

Using the packaged 3.13.0 build, we compared address-only and page verdicts for the first 32 eligible HTTPS pages per external label, taking each hostname once in file order from the first PhreshPhish test shard. All 64 address checks returned no findings. After page inspection:

| External label | No warning signs | Use caution | High risk | Pages with inspected forms |
| --- | ---: | ---: | ---: | ---: |
| Phishing | 32 | 0 | 0 | 5 |
| Benign | 31 | 0 | 1 | 22 |

The benign high-risk verdict came from the password-in-url form check. The external label describes phishing status. The form warning concerns how a browser might submit a password. This experiment cannot establish what that live form actually submitted.

The harness replays an inert subset of archived markup under each original address. It retains form attributes, labels and page text while discarding scripts, styles and embedded documents. External requests are blocked. Network filtering in the temporary browser profile is switched off to isolate page inspection. Clicks and dynamic sign-in steps were outside the measurement. Only five phishing cases yielded inspected forms. This is a small first-shard sample and cannot estimate overall detection rates.

Source: [PhreshPhish, pinned dataset revision, CC BY 4.0](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eca603e0ecd4f698f8d4d226c088659e72681239). Download data/test-000.parquet from that revision. With Playwright and PyArrow installed in a virtual environment, run:

~~~text
python tests/archived_pages.py <chromium-executable> store/Seryn-3.13.0.zip <test-000.parquet>
~~~

## Fresh HTTPS sample grouped by password-field visibility

We excluded the original 64 hostnames, selected distinct hostnames in shard order, and filled four groups of 16. The external label came from the dataset. A separate browser query determined whether the replay contained an enabled password field visible to Chromium. Selection used neither the verdict nor the list of findings. All 64 address-only verdicts were clear.

| External label | Visible password field in replay | Pages | No warning signs | Caution | High risk |
| --- | --- | ---: | ---: | ---: | ---: |
| Phishing | Yes | 16 | 13 | 3 | 0 |
| Benign | Yes | 16 | 13 | 3 | 0 |
| Phishing | No | 16 | 16 | 0 | 0 |
| Benign | No | 16 | 16 | 0 | 0 |

Two phishing pages and three benign pages triggered the unspecified password submission route rule. One phishing page triggered the cross-site password submission rule. Both rules describe potential form risks. An unspecified route warning alone was common to both labels. At the threshold of any warning, 3/32 phishing pages were flagged and 3/32 benign pages were flagged. At the high-risk threshold, both counts were zero.

The [per-page results](archived-results.json) record the sample fingerprint, external label, visible password-field count, number of forms and sampled links, visible text length, omitted script and frame counts, both verdicts, and finding IDs. The header identifies the tested package by hash and the Chromium version. Levels 0, 1 and 2 mean no warning signs, caution and high risk. Zero visible password fields describes the static replay. A live site might display a form after running a script, following a link or opening a frame. Shared hosting and different hostnames belonging to the same campaign can also reduce independence.

To rerun, use the same pinned shard and browser command above with the additional arguments `--fresh --report results.json`. Compare the sample fingerprints and the warnings gained or lost for **each label** before interpreting changes. Keep this cohort for regression comparisons and reserve previously unseen campaigns for evaluating new detection rules.

### Research behind these checks

- PhreshPhish provides labeled HTML/URL pairs and benchmarks at several phishing prevalence levels. Our deliberately balanced diagnostic sample makes misses easy to inspect. It cannot tell a user the probability that a warning during ordinary browsing is correct. [PhreshPhish dataset](https://huggingface.co/datasets/phreshphish/phreshphish)
- PhishIntention evaluates brand identity and credential collection, including interaction to reach a login screen. This motivated recording whether the replay actually exposed a password field. Seryn's static replay measures only the captured page state. [Official repository](https://github.com/lindsey98/PhishIntention) · [USENIX paper](https://www.usenix.org/conference/usenixsecurity22/presentation/liu-ruofan)
- AMTSO uses harmless feature checks to verify installation and operation. Seryn's separate controlled tests serve that purpose for the click guard, tab pause and network blocker. Their pass count measures implementation behavior. [AMTSO feature checks](https://www.amtso.org/security-features-check/)

## Version 3.13.1 comparison

The new provider-password rule passed its two positive controls. The complete controlled suite passed 41/41, including federated options and password-reuse guidance. Separate checks on the standard Google and GitHub sign-in hosts remained clear. Replaying the 64-page password-visibility cohort produced identical finding IDs and page verdicts for every sample. This update establishes coverage for an explicit credential request, with no measured gain on the archived cohort.
