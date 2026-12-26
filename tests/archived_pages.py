"""Compare address and static page verdicts on a pinned PhreshPhish test shard."""
import argparse
import json
from collections import Counter
from hashlib import sha256
from html import escape
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from zipfile import ZipFile

import pyarrow.parquet as pq
from playwright.sync_api import sync_playwright


class StaticPage(HTMLParser):
    """Keep scanner-visible markup. Drop active content, asset URLs and field values."""
    tags = set("html head title body main section article header footer nav div span p h1 h2 h3 h4 h5 h6 strong b i em br ul ol li a form label input button select textarea dialog fieldset legend table tr td".split())
    attrs = set("id class hidden role aria-label aria-hidden aria-labelledby type name action method href placeholder autocomplete open disabled form formaction formmethod".split())

    def __init__(self):
        super().__init__()
        self.parts = []
        self.omitted_tags = Counter()
        self.skip = None

    def handle_starttag(self, tag, attrs):
        if self.skip:
            return
        if tag in {"script", "style", "template", "iframe", "noscript"}:
            self.omitted_tags[tag] += 1
            self.skip = tag
        elif tag in self.tags:
            fields = [f' {key}="{escape(value or "", quote=True)}"' for key, value in attrs if key in self.attrs]
            self.parts.append("<" + tag + "".join(fields) + ">")

    def handle_endtag(self, tag):
        if self.skip:
            if tag == self.skip:
                self.skip = None
        elif tag in self.tags:
            self.parts.append("</" + tag + ">")

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(escape(data))


def select_rows(path, fresh):
    if sha256(path.read_bytes()).hexdigest() != "9ae7908b64cc75669e4be4cbd0fec884ac2b3f4984211eacfbf013a2ada12851":
        raise ValueError("Unexpected dataset shard")
    seen = set()
    if fresh:
        seen.update(urlsplit(row["url"]).hostname for row in select_rows(path, False))
    counts = Counter()
    for batch in pq.ParquetFile(path).iter_batches(batch_size=32, columns=["sha256", "url", "html", "label"]):
        for row in batch.to_pylist():
            label = row["label"]
            url = urlsplit(row["url"])
            if (label not in {"benign", "phish"} or (not fresh and counts[label] >= 32)
                    or url.scheme != "https" or not url.hostname or url.hostname in seen
                    or url.username or url.password or not row["html"]):
                continue
            seen.add(url.hostname)
            counts[label] += 1
            yield row
        if not fresh and min(counts["benign"], counts["phish"]) == 32:
            return


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("chromium")
    cli.add_argument("package", type=Path)
    cli.add_argument("shard", type=Path)
    cli.add_argument("--fresh", action="store_true", help="Exclude baseline hosts; sample up to 16 pages per label and password-visibility group")
    cli.add_argument("--report", type=Path, help="Save per-page diagnostics without addresses or markup")
    args = cli.parse_args()
    records = []
    groups = Counter()
    totals = Counter()
    diagnostics = Counter()
    with TemporaryDirectory(ignore_cleanup_errors=True) as tmp, sync_playwright() as pw:
        stage = Path(tmp) / "extension"
        with ZipFile(args.package) as archive:
            archive.extractall(stage)
        ctx = pw.chromium.launch_persistent_context(Path(tmp)/"profile", executable_path=args.chromium,
            service_workers="allow", headless=True, args=["--disable-background-networking", "--no-proxy-server",
            "--host-resolver-rules=MAP * ~NOTFOUND", f"--disable-extensions-except={stage}", f"--load-extension={stage}"])
        try:
            worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event("serviceworker")
            # Isolate page inspection from network blocking across successive test origins.
            worker.evaluate("""async () => {
                const dnr = chrome.declarativeNetRequest;
                await dnr.updateEnabledRulesets({disableRulesetIds: await dnr.getEnabledRulesets()});
            }""")
            page = ctx.pages[0]
            harness = ctx.new_page()
            harness.goto(worker.url.replace("background.js", "privacy.html"))
            harness.add_script_tag(url=worker.url.replace("background.js", "heuristics.js"))
            page.bring_to_front()
            def intercept(route):
                if route.request.is_navigation_request() and route.request.frame == page.main_frame:
                    route.fulfill(content_type="text/html", body=markup, headers={
                        "Content-Security-Policy": "default-src 'none'; form-action 'none'; base-uri 'none'"})
                else:
                    route.abort()
            page.route("**/*", intercept)
            for row in select_rows(args.shard, args.fresh):
                parser = StaticPage()
                parser.feed(row["html"])
                parser.close()
                markup = "".join(parser.parts)
                page.goto(row["url"], wait_until="domcontentloaded")
                visible = page.evaluate("""() => [...document.querySelectorAll('input[type=password]:enabled')]
                    .filter(el => el.checkVisibility({visibilityProperty:true, opacityProperty:true})).length""")
                group = (row["label"], bool(visible))
                if args.fresh and groups[group] >= 16:
                    continue
                baseline = harness.evaluate("""async url => {
                    const r = inspectAddress(url);
                    return applyReputation(r, await chrome.runtime.sendMessage({type:'reputation',hosts:[r.host]})).level
                }""", page.url)
                result = worker.evaluate("""async () => {
                    const [tab] = await chrome.tabs.query({active:true,currentWindow:true});
                    for (let i=0; i<25; i++) {
                        try { return await chrome.tabs.sendMessage(tab.id,{type:'scan'},{frameId:0}) }
                        catch (error) {
                            if (!error.message.includes('Receiving end does not exist') || i===24) throw error;
                            await new Promise(resolve=>setTimeout(resolve,80));
                        }
                    }
                }""")
                if not result["page"] or not result["reputation"] or result["host"] != urlsplit(page.url).hostname:
                    raise ValueError("Incomplete page scan")
                groups[group] += 1
                records.append(dict(sample=row["sha256"], label=row["label"], visible_password_fields=visible,
                    address_level=baseline, page_level=result["level"], forms=result["formsChecked"],
                    links=result["linksChecked"], visible_text_chars=page.evaluate("document.body.innerText.trim().length"),
                    archived_scripts=parser.omitted_tags["script"], archived_frames=parser.omitted_tags["iframe"],
                    findings=sorted({f["id"] for f in result["findings"]})))
                totals[row["label"], baseline, result["level"]] += 1
                if result["formsChecked"]:
                    diagnostics[row["label"], "pages with inspected forms"] += 1
                for finding in {f["id"] for f in result["findings"]}:
                    diagnostics[row["label"], finding] += 1
                if args.fresh and len(groups) == 4 and min(groups.values()) == 16:
                    break
            if args.report:
                report = dict(version=worker.evaluate("chrome.runtime.getManifest().version"),
                    package_sha256=sha256(args.package.read_bytes()).hexdigest(), browser=ctx.browser.version,
                    cohort="fresh" if args.fresh else "original", cases=records)
                args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        finally:
            ctx.close()
    for key, count in sorted(diagnostics.items()):
        print(*key, count)
    for key, count in sorted(totals.items()):
        print(*key, count)


if __name__ == "__main__":
    main()
