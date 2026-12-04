"""Scan every downloaded repository and write all findings to one JSON file.

Usage: python dataset/scan_repos.py [repos_folder] [output_json]
"""
import collections
import json
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "repos")
out_file = sys.argv[2] if len(sys.argv) > 2 else os.path.join(here, "findings.json")
project = os.path.dirname(here)

findings, stats, per_rule = [], collections.Counter(), collections.Counter()
for name in sorted(os.listdir(root)):
    path = os.path.join(root, name)
    if not os.path.isdir(os.path.join(path, ".github")):
        stats["repositories without .github"] += 1
        continue
    run = subprocess.run([sys.executable, "-m", "sbompath", "scan", path, "--format", "json", "--fail-on", "never"],
                         cwd=project, capture_output=True, text=True)
    try:
        report = json.loads(run.stdout)
    except ValueError:
        stats["scan failed"] += 1
        print("scan failed:", name, run.stderr[-200:])
        continue
    stats["repositories scanned"] += 1
    stats["workflow files"] += report["summary"].get("files", 0)
    for f in report["findings"]:
        f["repo"] = name
        findings.append(f)
        per_rule[(f["rule"], f["severity"])] += 1

with open(out_file, "w") as fh:
    json.dump(findings, fh, indent=1)
print(dict(stats))
print({"%s %s" % k: v for k, v in per_rule.items()})
