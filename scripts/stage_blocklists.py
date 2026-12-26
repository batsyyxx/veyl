"""Stage a pinned HaGeZi snapshot in a new directory; leave installed data untouched."""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from urllib.request import urlopen

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("revision", help="Reviewed full Git commit SHA")
parser.add_argument("output", type=Path, help="New staging directory")
args = parser.parse_args()
if not re.fullmatch(r"[0-9a-f]{40}", args.revision) or args.output.exists():
    parser.error("Supply a full lowercase commit SHA and a new output directory")
base = f"https://raw.githubusercontent.com/hagezi/dns-blocklists/{args.revision}/"

def download(path):
    with urlopen(base + path, timeout=30) as response:
        raw = response.read(20_000_001)
    if len(raw) > 20_000_000:
        raise ValueError(f"Unexpected upstream file size: {path}")
    return raw

with TemporaryDirectory(dir=args.output.parent) as tmp:
    stage = Path(tmp)/"data"
    stage.mkdir()
    license_data = download("LICENSE")
    if license_data.splitlines() != (root/"data/LICENSE").read_bytes().splitlines():
        raise ValueError("Review the changed upstream license before adopting this snapshot")
    (stage/"LICENSE").write_bytes(license_data)
    for name in ("fake-onlydomains.txt", "popupads-onlydomains.txt"):
        raw = download("wildcard/" + name)
        text = raw.decode("utf-8")
        domains = [line for line in text.splitlines() if line and not line.startswith("#")]
        count = re.search(r"^# Number of entries: (\d+)", text, re.M)
        if not count or int(count[1]) != len(domains) or len(set(domains)) != len(domains) or not domains:
            raise ValueError(f"Invalid domain counts in {name}")
        if any(not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host) or len(host)>253 for host in domains):
            raise ValueError(f"Unexpected hostname syntax in {name}")
        (stage/name).write_bytes(raw)
        print(name, len(domains), hashlib.sha256(raw).hexdigest())
        if name.startswith("popupads"):
            rules = [{"id":i//500+1, "action":{"type":"block"}, "condition":{
                "requestDomains":domains[i:i+500], "domainType":"thirdParty",
                "resourceTypes":["main_frame","sub_frame","script"]}} for i in range(0,len(domains),500)]
            (stage/"popup-rules.json").write_text(json.dumps(rules,separators=(",",":")),encoding="utf-8")
    notice = (root/"data/NOTICE.md").read_text(encoding="utf-8")
    (stage/"NOTICE.md").write_text(notice.replace(re.search(r"HaGeZi DNS Blocklists, revision ([0-9a-f]{40})", notice)[1], args.revision),encoding="utf-8")
    subprocess.run([sys.executable, str(root/'scripts/review_lists.py'), '--candidate', str(stage),
                    '--output', str(stage/'review.json')], check=True)
    stage.rename(args.output)
