"""Module 7 - Command line interface.

Exit codes: 0 = nothing at or above the failure level, 1 = findings found, 2 = usage / input error.
"""
from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .config import load_config
from .reporters import RENDERERS, render_text
from .rules import RULES
from .scanner import ScanResult, scan_paths
from . import remote


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sbompath",
                                description="Detect SBOM path inconsistencies in GitHub Actions workflows.")
    p.add_argument("--version", action="version", version=f"sbom-path-guard {__version__}")
    sub = p.add_subparsers(dest="command")
    s = sub.add_parser("scan", help="scan workflow files or a repository")
    s.add_argument("paths", nargs="*", default=["."], help="workflow file(s), a project folder, or a GitHub project such as github:owner/name (default: .)")
    s.add_argument("--format", "-f", choices=["text", "json", "sarif", "markdown", "github"], default="text")
    s.add_argument("--output", "-o", help="write the report to this file instead of stdout")
    s.add_argument("--fail-on", choices=["error", "warning", "info", "never"], help="lowest severity that fails the run")
    s.add_argument("--config", "-c", help="path to .sbompath.yml")
    s.add_argument("--repo-root", help="repository root (to detect committed SBOM files)")
    s.add_argument("--token", help="GitHub access token for private projects or a higher rate limit (or set GITHUB_TOKEN)")
    s.add_argument("--no-color", action="store_true")
    sub.add_parser("rules", help="list all rules")
    g = sub.add_parser("gui", help="open the web interface")
    g.add_argument("--port", type=int, default=8765)
    g.add_argument("--no-browser", action="store_true")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        for rid, (name, sev, desc) in RULES.items():
            print(f"{rid}  {name:<20} {sev:<8} {desc}")
        return 0
    if args.command == "gui":
        from .gui.server import serve
        return serve(args.port, "final", not args.no_browser)
    if args.command != "scan":
        build_parser().print_help()
        return 2
    try:
        local = [p for p in args.paths if not remote.is_remote(p)]
        cfg = load_config(args.config, local[0] if len(local) == 1 and not local[0].endswith((".yml", ".yaml")) else ".")
        if args.fail_on:
            cfg.fail_on = args.fail_on
        res = ScanResult()
        if local:
            _merge(res, scan_paths(local, cfg, args.repo_root))
        for spec in [p for p in args.paths if remote.is_remote(p)]:
            _merge(res, _scan_remote(spec, cfg, args.token))
    except (FileNotFoundError, ValueError, remote.RemoteError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not res.files:
        print("error: no workflow files found", file=sys.stderr)
        return 2
    text = render_text(res, color=sys.stdout.isatty() and not args.no_color and not args.output) \
        if args.format == "text" else RENDERERS[args.format](res)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    return 1 if cfg.should_fail([f.severity for f in res.findings]) else 0


def _merge(total: ScanResult, part: ScanResult) -> None:
    total.findings.extend(part.findings)
    total.files.extend(part.files)
    total.errors.extend(part.errors)
    total.sbom_workflows.extend(part.sbom_workflows)


def _scan_remote(spec: str, cfg, token: Optional[str]) -> ScanResult:
    """Read a GitHub project's workflows straight from GitHub and scan them (nothing to download by hand)."""
    import shutil
    folder, target, ref = remote.fetch(spec, token)
    try:
        res = scan_paths([folder], cfg, folder)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    label = f"{target.owner}/{target.repo}@{ref}"
    prefix = folder.rstrip("/\\")

    def rename(p: str) -> str:
        return label + "/" + p[len(prefix):].lstrip("/\\").replace("\\", "/") if p.startswith(prefix) else p

    for f in res.findings:
        f.file = rename(f.file)
    res.files = [rename(p) for p in res.files]
    res.sbom_workflows = [rename(p) for p in res.sbom_workflows]
    return res
