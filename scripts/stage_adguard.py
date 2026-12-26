"""Stage a pinned AdGuard DNS Popup Hosts snapshot in a new directory."""
import argparse
import hashlib
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from compile_protection import adguard_host

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument("revision", help="Reviewed full Git commit SHA for AdguardTeam/AdGuardSDNSFilter")
parser.add_argument("output", type=Path, help="New staging directory")
args = parser.parse_args()

if not re.fullmatch(r"[0-9a-f]{40}", args.revision) or args.output.exists():
    parser.error("Supply a full lowercase commit SHA and a new output directory")

base = f"https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/{args.revision}/"


def download(path):
    with urlopen(base + path, timeout=30) as response:
        raw = response.read(5_000_001)
    if len(raw) > 5_000_000:
        raise ValueError(f"Unexpected upstream file size: {path}")
    return raw


args.output.parent.mkdir(parents=True, exist_ok=True)
with TemporaryDirectory(dir=args.output.parent) as tmp:
    stage = Path(tmp) / "data"
    stage.mkdir()

    license_data = download("LICENSE")
    if license_data.splitlines() != (root / "data/ADGUARD-LICENSE").read_bytes().splitlines():
        raise ValueError("Review the changed upstream AdGuard license before adopting this snapshot")
    (stage / "ADGUARD-LICENSE").write_bytes(license_data)

    raw = download("Filters/adguard_popup_filter.txt")
    text = raw.decode("utf-8")
    hosts = [adguard_host(line) for line in text.splitlines() if line and not line.startswith("!")]
    if not hosts:
        raise ValueError("Empty AdGuard popup host list")

    (stage / "adguard-popup.txt").write_bytes(raw)
    print("adguard-popup.txt", len(hosts), hashlib.sha256(raw).hexdigest())

    notice_src = (root / "data/NOTICE.md").read_text(encoding="utf-8")
    old_rev = re.search(r"AdGuardSDNSFilter/blob/([0-9a-f]{40})/", notice_src)
    if not old_rev:
        raise ValueError("Missing AdGuard revision in data/NOTICE.md")
    (stage / "NOTICE.md").write_text(
        notice_src.replace(old_rev[1], args.revision),
        encoding="utf-8",
        newline="\n",
    )
    stage.rename(args.output)
