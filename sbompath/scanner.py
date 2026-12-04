"""Module 5 - Scanner: finds workflow files, runs the analyzer, applies config and suppressions."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from .config import Config
from .engine import Analyzer
from .model import Finding, SEVERITY_ORDER, Workflow
from .parser import WorkflowParseError, parse_file

IGNORE_RE = re.compile(r"sbompath\s*:\s*ignore(?:\s+([Rr0-9,\s]+))?")


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    files: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    sbom_workflows: List[str] = field(default_factory=list)   # workflows that generate or consume SBOMs

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)


def collect_files(paths: List[str]) -> List[str]:
    out: List[str] = []
    for p in paths:
        if os.path.isfile(p):
            out.append(p)
            continue
        if not os.path.isdir(p):
            raise FileNotFoundError(p)
        wf_dir = os.path.join(p, ".github", "workflows")
        roots = []
        if os.path.isdir(wf_dir):
            roots = [wf_dir]
        else:
            for dp, dn, _ in os.walk(p):
                dn[:] = [d for d in dn if d not in (".git", "node_modules")]
                if dp.replace("\\", "/").endswith(".github/workflows"):
                    roots.append(dp)
            if not roots:
                roots = [p]
        for r in roots:
            for name in sorted(os.listdir(r)):
                if name.endswith((".yml", ".yaml")):
                    out.append(os.path.join(r, name))
    return sorted(set(out))


def find_repo_root(path: str) -> Optional[str]:
    cur = os.path.dirname(os.path.abspath(path))
    while True:
        if os.path.basename(cur) == "workflows" and os.path.basename(os.path.dirname(cur)) == ".github":
            return os.path.dirname(os.path.dirname(cur))
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent


def _suppressed(wf: Workflow, f: Finding) -> bool:
    for line in wf.lines[max(f.line - 1, 0): max(f.end_line, f.line)]:
        m = IGNORE_RE.search(line)
        if m:
            ids = m.group(1)
            if not ids or not ids.strip():
                return True
            if f.rule_id in {x.strip().upper() for x in ids.replace(",", " ").split()}:
                return True
    return False


def scan_workflow(wf: Workflow, config: Config, repo_root: Optional[str] = None) -> Tuple[List[Finding], bool]:
    an = Analyzer(wf, config.custom_tools, repo_root)
    findings = an.run()
    active = any(f.role in ("generate", "consume") for fs in an.facts.values() for f in fs)
    kept: List[Finding] = []
    for f in findings:
        if f.rule_id in config.ignore_rules or _suppressed(wf, f):
            continue
        if f.rule_id in config.severity_overrides and config.severity_overrides[f.rule_id] in SEVERITY_ORDER:
            f.severity = config.severity_overrides[f.rule_id]
        kept.append(f)
    return kept, active


def scan_paths(paths: List[str], config: Config, repo_root: Optional[str] = None) -> ScanResult:
    res = ScanResult()
    for fp in collect_files(paths):
        if config.path_ignored(fp):
            continue
        try:
            wf = parse_file(fp)
        except WorkflowParseError as exc:
            res.errors.append(str(exc))
            continue
        res.files.append(fp)
        findings, active = scan_workflow(wf, config, repo_root or find_repo_root(fp))
        res.findings.extend(findings)
        if active:
            res.sbom_workflows.append(fp)
    return res
