"""Build Chrome/Edge and optional Firefox store ZIPs from reviewed extension files only."""
import argparse
import json
from pathlib import Path
from tempfile import NamedTemporaryFile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from compile_protection import DATA, artifacts
from review_lists import FILES, check_legitimate, entries

root = Path(__file__).resolve().parents[1]


def firefox_manifest(base_manifest):
    ff = json.loads(json.dumps(base_manifest))
    ff.pop("minimum_chrome_version", None)
    sw = ff["background"]["service_worker"]
    ff["background"] = {"scripts": [sw], "type": "module"}
    ff["browser_specific_settings"] = {
        "gecko": {
            "id": "seryn@batsyyxx.github.io",
            "strict_min_version": "128.0",
            "data_collection_permissions": {"required": ["none"]},
        }
    }
    return ff


def build_package(manifest, files, destination, manifest_override=None):
    destination.parent.mkdir(exist_ok=True)
    with NamedTemporaryFile(dir=destination.parent, delete=False) as tmp:
        pending = Path(tmp.name)
    try:
        with ZipFile(pending, "w") as archive:
            for name in sorted(files):
                info = ZipInfo(name)
                if name == "manifest.json" and manifest_override is not None:
                    data = (json.dumps(manifest_override, indent=2) + "\n").encode("utf-8")
                else:
                    data = (root / name).read_bytes()
                archive.writestr(info, data, compress_type=ZIP_DEFLATED)
        with ZipFile(pending) as archive:
            if archive.testzip():
                raise ValueError("Invalid release archive: " + str(destination))
        pending.replace(destination)
    finally:
        pending.unlink(missing_ok=True)
    return destination


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--firefox", action="store_true", help="Also build the Firefox AMO package")
    args = parser.parse_args()

    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8-sig"))
    for source in FILES:
        check_legitimate(source, entries(source, (DATA / source).read_text(encoding="utf-8")))
    for name, expected in artifacts().items():
        if (root / "data" / name).read_text(encoding="utf-8") != expected:
            raise ValueError(f"Rebuild generated data with scripts/compile_protection.py: {name}")

    files = {
        "manifest.json", "appearance.css", "appearance.js", "popup.css", "popup.js", "privacy.html",
        "data/fake-onlydomains.txt", "data/popupads-onlydomains.txt", "data/adguard-popup.txt",
        "data/ADGUARD-LICENSE", "data/LICENSE", "data/NOTICE.md", "vendor/tldts/LICENSE",
        manifest["background"]["service_worker"], manifest["action"]["default_popup"],
        *manifest["icons"].values(), *manifest["action"]["default_icon"].values(),
    }
    for group in manifest["content_scripts"]:
        files.update(group["js"])
        files.update(group.get("css", []))
    files.update(rule["path"] for rule in manifest["declarative_net_request"]["rule_resources"])

    chrome_zip = build_package(
        manifest,
        files,
        root / "store" / f"{manifest['name']}-{manifest['version']}.zip",
    )
    print(chrome_zip)

    if args.firefox:
        ff_zip = build_package(
            manifest,
            files,
            root / "store" / f"{manifest['name']}-{manifest['version']}-firefox.zip",
            manifest_override=firefox_manifest(manifest),
        )
        print(ff_zip)


if __name__ == "__main__":
    main()
