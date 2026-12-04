"""Step 1. Find real GitHub projects whose workflows use SBOM tools (GitHub code search).

Needs a GitHub access token (code search is not open to anonymous users):
    set GITHUB_TOKEN=ghp_xxx            (Windows)        export GITHUB_TOKEN=ghp_xxx   (Mac/Linux)
    python dataset/find_sbom_workflows.py --max-repos 300
Writes dataset/found_repos.csv (one row per project, with the queries that matched).
"""
import argparse
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = os.environ.get("SBOMPATH_GITHUB_API", "https://api.github.com")
QUERIES = [
    "anchore/sbom-action", "anchore/scan-action", "aquasecurity/trivy-action", "microsoft/sbom-tool",
    "actions/attest-sbom", "CycloneDX/gh-node-module-generate-sbom", "CycloneDX/gh-python-generate-sbom",
    "syft -o cyclonedx", "syft -o spdx", "grype sbom:", "trivy sbom", "cdxgen -o", "osv-scanner --sbom",
    "cyclonedx-py", "cyclonedx-npm", "cyclonedx-gomod", "docker sbom", "npm sbom", "cosign attest --type cyclonedx",
]


def search(q: str, token: str, page: int):
    url = f"{API}/search/code?" + urllib.parse.urlencode({"q": f"{q} path:.github/workflows", "per_page": 100, "page": page})
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                               "User-Agent": "sbom-path-guard"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429):
                wait = int(exc.headers.get("Retry-After") or 30) * (attempt + 1)
                print(f"  rate limit, waiting {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            if exc.code == 422:   # past the last page
                return {"items": []}
            raise
    return {"items": []}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-repos", type=int, default=300)
    ap.add_argument("--pages", type=int, default=5, help="pages of 100 results per query (GitHub allows 10)")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "found_repos.csv"))
    a = ap.parse_args()
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("Set GITHUB_TOKEN first (a GitHub personal access token; no special permissions are needed).", file=sys.stderr)
        return 2
    repos = {}
    for q in QUERIES:
        for page in range(1, a.pages + 1):
            data = search(q, token, page)
            items = data.get("items", [])
            for it in items:
                name = it["repository"]["full_name"]
                repos.setdefault(name, set()).add(q)
            print(f"{q!r} page {page}: {len(items)} results, {len(repos)} projects so far")
            if len(items) < 100 or len(repos) >= a.max_repos:
                break
            time.sleep(2)
        if len(repos) >= a.max_repos:
            break
    with open(a.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["repository", "matched_queries"])
        for r, qs in sorted(repos.items()):
            w.writerow([r, "; ".join(sorted(qs))])
    print(f"Wrote {len(repos)} projects to {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
