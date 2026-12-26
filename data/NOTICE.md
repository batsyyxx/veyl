# Bundled data

The Fake and Pop-Up Ads domain lists come from HaGeZi DNS Blocklists, revision a9c9b7edcded45c50256f815fe2369b390f7590d. The upstream plain-text lists, including timestamps and credits, are included here under the accompanying GPL-3.0 license. See https://github.com/hagezi/dns-blocklists/tree/a9c9b7edcded45c50256f815fe2369b390f7590d .

popup-rules.json groups the popup list into batches of 500 requestDomains for Chrome static blocking rules. Each rule applies to third-party scripts, frames, and navigations. The separate Fake list supplies offline hostname reputation in the report. Both snapshots update with extension releases.

Password-form site comparisons use the local browser bundle of tldts 7.6.2 (https://github.com/remusao/tldts) and its Public Suffix List data. The MIT license accompanies the bundle in vendor/tldts. Private suffix handling distinguishes separate hosted tenants.

The optional extra navigation rules derive from the [AdGuard DNS Popup Hosts filter](https://github.com/AdguardTeam/AdGuardSDNSFilter/blob/6277ebcdcb96dbd7571f8fbd1a12270177f12bb0/Filters/adguard_popup_filter.txt). The original snapshot with credits is adguard-popup.txt, distributed with ADGUARD-LICENSE (GPL-3.0). The filter combines AdGuard, EasyList, ABPindo and other contributors’ rules. scripts/compile_protection.py narrows supported hostname rules to third-party main-frame blocks, omits hostnames already covered by HaGeZi, and stops for review on unknown rules or exceptions. This adaptation does not perform DNS rewrites. The click index derives from the bundled HaGeZi Fake snapshot.
