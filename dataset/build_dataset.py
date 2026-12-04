"""Step 2. Check every project found in step 1 and make a sheet to label by hand.

    python dataset/build_dataset.py                 # reads dataset/found_repos.csv (or repos_list.txt), writes dataset/dataset.csv
Only workflow files that really contain SBOM steps are kept. The columns human_label and human_note are empty:
open dataset.csv in Excel, read each workflow on GitHub (link column), and write `correct` or `mistake`.
"""
import argparse
import csv
import datetime
import os
import shutil
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from sbompath import remote                      # noqa: E402
from sbompath.config import Config               # noqa: E402
from sbompath.parser import parse_file           # noqa: E402
from sbompath.scanner import collect_files, scan_workflow  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def projects(path):
    if path.endswith(".csv"):
        with open(path, newline="", encoding="utf-8") as fh:
            return [r["repository"] for r in csv.DictReader(fh)]
    with open(path, encoding="utf-8") as fh:
        return [x.strip() for x in fh if x.strip()]


def main() -> int:
    ap = argparse.ArgumentParser()
    default_in = os.path.join(HERE, "found_repos.csv")
    ap.add_argument("--repos", default=default_in if os.path.exists(default_in) else os.path.join(HERE, "repos_list.txt"))
    ap.add_argument("--out", default=os.path.join(HERE, "dataset.csv"))
    ap.add_argument("--token", default=os.environ.get("GITHUB_TOKEN"))
    a = ap.parse_args()
    cfg = Config()
    rows, skipped, today = [], [], datetime.date.today().isoformat()
    for spec in projects(a.repos):
        try:
            folder, t, ref = remote.fetch(spec, a.token)
        except remote.RemoteError as exc:
            skipped.append((spec, str(exc)))
            print(f"skipped {spec}: {exc}")
            continue
        try:
            for fp in collect_files([folder]):
                try:
                    findings, active = scan_workflow(parse_file(fp), cfg, folder)
                except Exception:
                    continue
                if not active:
                    continue
                rel = os.path.relpath(fp, folder).replace("\\", "/")
                bad = [f for f in findings if f.severity in ("error", "warning")]
                rows.append([f"{t.owner}/{t.repo}", rel, f"https://github.com/{t.owner}/{t.repo}/blob/{ref}/{rel}", ref, today,
                             "PROBLEMS" if bad else "CORRECT", ", ".join(sorted({f.rule_id for f in bad})),
                             " | ".join(f"line {f.line}: {f.message}" for f in bad)[:800], "", ""])
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        print(f"{spec}: {sum(1 for r in rows if r[0] == spec)} workflow(s) with SBOM steps")
    with open(a.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["repository", "file", "link", "branch", "checked_on", "tool_result", "tool_rules", "tool_message",
                    "human_label", "human_note"])
        w.writerows(rows)
    print(f"{len(rows)} workflow files with SBOM steps from {len({r[0] for r in rows})} projects -> {a.out}; {len(skipped)} projects skipped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
