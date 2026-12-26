# Seryn Privacy Policy

*Invisible protection, Visible freedom · Effective December 26, 2026*

## Summary
- **Local-only scanning:** Every address, link, iframe, and form check runs on your device. No browsing history leaves your browser.
- **No account or tracking:** Seryn collects zero analytics, telemetry, identifiers, or advertising profiles.
- **No secret input reads:** Seryn inspects form structure and labels—never the values you type into password or verification-code fields.

## What the extension checks
Seryn inspects the current page address, outgoing link destinations and labels, page titles, selected visible text (including footer notices), icon/preview metadata URLs, form attributes, and embedded frames containing visible password or one-time-code inputs to identify potential scam and phishing signals. Chrome applies packaged network blocking rules locally and may expose match counts to the toolbar.

## Where data goes
Checks run entirely in your browser. Seryn does not transmit browsing activity, form data, scan results, or settings to the developer, analytics services, or external reputation providers. Domain reputation snapshots ship inside the extension package. The developer does not sell or share user data.

## What is stored
Appearance, warning preferences (including page alerts, click guard, and link hover previews), muted and trusted hostnames, and aggregate local counters (total high-risk alerts, paused clicks, hidden overlays, and start date—no URLs or hostnames) are saved in local extension storage. Chrome also stores whether each static network ruleset is enabled. A temporary Chrome session rule records which tab has paused blocking. A right-click inspection temporarily saves hostname and finding metadata in browser session storage, cleared when the popup reads it or the tab/session closes.

## Your controls
Use the toolbar settings (or press `Alt+Shift+V`) to toggle warnings, manage trusted or muted hostnames, pause blocking per tab, export or import validated settings JSON (excluding stats and browsing data), reset local counters, or disable network blocking. Copying a false-warning or broken-site report places only the previewed redacted text onto your clipboard—never URLs, hostnames, or page copy. Clicking **Copy risk summary** is a separate action that explicitly copies the inspected host, verdict, up to five finding details, and extension version for sharing.

## Source & License
Seryn is open source under the **GNU General Public License v3.0**: https://github.com/batsyyxx/seryn
