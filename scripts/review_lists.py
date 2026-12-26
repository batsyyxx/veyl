"""Compare packaged or staged source lists with a Git baseline; trace parent-domain matches."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from compile_protection import DATA, HOST, adguard_host

FILES = ("fake-onlydomains.txt", "popupads-onlydomains.txt", "adguard-popup.txt")
REGRESSIONS = DATA.parent / "tests" / "legitimate-hosts.txt"


def entries(name, text):
    result = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith(("!", "#")):
            continue
        host = adguard_host(line) if name == FILES[2] else line
        if not re.fullmatch(HOST, host):
            raise ValueError(f"Unexpected hostname in {name} at line {number}")
        result[host] = number
    if not result:
        raise ValueError("Empty list: " + name)
    return result


def matches(host, entries):
    labels = host.lower().rstrip(".").split(".")
    parents = [".".join(labels[i:]) for i in range(len(labels))]
    return [{"entry": p, "line": entries[p]} for p in parents if p in entries]


def check_legitimate(name, hosts):
    for host in REGRESSIONS.read_text().splitlines():
        if host and not host.startswith("#") and (found := matches(host, hosts)):
            raise ValueError(f"Regression in {name}: {host} matched {found}")


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument("--base", default="HEAD", help="Git revision before the list change")
    cli.add_argument("--candidate", type=Path, default=DATA, help="Staged data directory; unstaged lists inherit packaged data")
    cli.add_argument("--trace", help="Hostname to look up in all three sources")
    cli.add_argument("--output", type=Path)
    args = cli.parse_args()
    if not args.candidate.is_dir() or not any((args.candidate/n).is_file() for n in FILES):
        cli.error("Candidate directory must contain a source list")
    if args.trace and not re.fullmatch(HOST, args.trace.lower().rstrip(".")):
        cli.error("Supply a hostname, without a URL or path")
    report = {}
    regressions = []
    notice_path = args.candidate/"NOTICE.md"
    notice = (notice_path if notice_path.exists() else DATA/"NOTICE.md").read_text(encoding="utf-8")
    for name in FILES:
        path = args.candidate/name
        path = path if path.is_file() else DATA/name
        candidate = path.read_text(encoding="utf-8")
        before = subprocess.check_output(["git","show",f"{args.base}:data/{name}"], cwd=DATA.parent).decode()
        current, previous = entries(name, candidate), entries(name, before)
        pattern = (r"AdGuardSDNSFilter/blob/([0-9a-f]{40})/" if name == FILES[2]
                   else r"HaGeZi DNS Blocklists, revision ([0-9a-f]{40})")
        revision = re.search(pattern, notice if path.parent == args.candidate else (DATA/"NOTICE.md").read_text(encoding="utf-8"))
        if not revision:
            raise ValueError("Missing pinned source revision for " + name)
        repo_path = (f"AdguardTeam/AdGuardSDNSFilter/blob/{revision[1]}/Filters/adguard_popup_filter.txt"
                     if name == FILES[2] else f"hagezi/dns-blocklists/blob/{revision[1]}/wildcard/{name}")
        report[name] = dict(source="https://github.com/"+repo_path, count=len(current),
            sha256_lf=hashlib.sha256(candidate.encode()).hexdigest(),
            added=sorted(current.keys()-previous.keys()), removed=sorted(previous.keys()-current.keys()))
        if args.trace:
            report[name]["matches"] = matches(args.trace, current)
        try:
            check_legitimate(name, current)
        except ValueError as error:
            regressions.append(str(error))
    output = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    else:
        print(output, end="")
    if regressions:
        raise SystemExit("\n".join(regressions))


if __name__ == "__main__":
    main()
