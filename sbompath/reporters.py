"""Module 6 - Reporters: text, JSON, SARIF 2.1.0 and Markdown output."""
from __future__ import annotations

import json
import os
from typing import List

from . import __version__
from .model import ERROR, INFO, WARNING, Finding
from .rules import RULES
from .scanner import ScanResult

COLORS = {ERROR: "\033[31m", WARNING: "\033[33m", INFO: "\033[36m"}
RESET = "\033[0m"


def _rel(path: str) -> str:
    try:
        return os.path.relpath(path)
    except ValueError:
        return path


def render_text(res: ScanResult, color: bool = False) -> str:
    out: List[str] = []
    for f in res.findings:
        sev = f.severity.upper()
        tag = f"{COLORS[f.severity]}{sev}{RESET}" if color else sev
        title = RULES[f.rule_id][0]
        out.append(f"{_rel(f.file)}:{f.line}: {tag} {f.rule_id} {title}")
        out.append(f"    job '{f.job}', step '{f.step}'")
        out.append(f"    {f.message}")
        if f.related_line:
            out.append(f"    related: step '{f.related_step}' at line {f.related_line}")
        if f.suggestion:
            out.append(f"    fix: {f.suggestion}")
        out.append("")
    out.extend(verdict_lines(res))
    out.append("")
    out.append(summary_line(res))
    for e in res.errors:
        out.append(f"warning: skipped {e}")
    return "\n".join(out)


def verdict_lines(res: ScanResult) -> List[str]:
    """One line per file: CORRECT, PROBLEMS or NOTHING TO CHECK."""
    out = ["Result for each file:"]
    for fp in res.files:
        mine = [f for f in res.findings if f.file == fp]
        e = sum(1 for f in mine if f.severity == ERROR)
        w = sum(1 for f in mine if f.severity == WARNING)
        n = sum(1 for f in mine if f.severity == INFO)
        if e or w:
            parts = ([f"{e} error(s)"] if e else []) + ([f"{w} warning(s)"] if w else [])
            verdict = "PROBLEMS FOUND  (" + ", ".join(parts) + ")"
        elif fp in res.sbom_workflows and n:
            verdict = f"NO PROBLEMS FOUND  ({n} path(s) could not be verified)"
        elif fp in res.sbom_workflows:
            verdict = "CORRECT  (the file written is the file read)"
        else:
            verdict = "NOTHING TO CHECK  (no SBOM steps in this file)"
        out.append(f"  {verdict:<52} {_rel(fp)}")
    if res.files:
        bad = sum(1 for fp in res.files if any(f.file == fp and f.severity in (ERROR, WARNING) for f in res.findings))
        out.append("")
        notes = res.count(INFO)
        if bad:
            overall = f"{bad} of {len(res.files)} file(s) have problems"
        elif notes:
            overall = f"NO PROBLEMS FOUND ({notes} path(s) could not be verified)"
        else:
            overall = "ALL CORRECT"
        out.append("OVERALL: " + overall)
    return out


def summary_line(res: ScanResult) -> str:
    return (f"Scanned {len(res.files)} workflow file(s), {len(res.sbom_workflows)} with SBOM steps: "
            f"{res.count(ERROR)} error(s), {res.count(WARNING)} warning(s), {res.count(INFO)} note(s).")


def _esc_data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _esc_prop(s: str) -> str:
    return _esc_data(s).replace(":", "%3A").replace(",", "%2C")


def render_github(res: ScanResult) -> str:
    """GitHub workflow commands: each finding appears as an annotation on the exact line in the pull request."""
    cmd = {ERROR: "error", WARNING: "warning", INFO: "notice"}
    out: List[str] = []
    for f in res.findings:
        title = f"{f.rule_id} {RULES[f.rule_id][0]}"
        msg = f.message + (f" Fix: {f.suggestion}" if f.suggestion else "")
        end = f",endLine={f.end_line}" if f.end_line and f.end_line > f.line else ""
        out.append(f"::{cmd[f.severity]} file={_esc_prop(_rel(f.file).replace(chr(92), '/'))},line={max(f.line, 1)}{end},"
                   f"title={_esc_prop(title)}::{_esc_data(msg)}")
    out.extend(verdict_lines(res))
    out.append("")
    out.append(summary_line(res))
    return "\n".join(out)


def render_json(res: ScanResult) -> str:
    return json.dumps({
        "tool": "sbom-path-guard", "version": __version__,
        "summary": {"files": len(res.files), "sbom_workflows": len(res.sbom_workflows),
                    "errors": res.count(ERROR), "warnings": res.count(WARNING), "notes": res.count(INFO)},
        "findings": [{"rule": f.rule_id, "name": RULES[f.rule_id][0], "severity": f.severity, "message": f.message,
                      "file": _rel(f.file), "line": f.line, "job": f.job, "step": f.step,
                      "suggestion": f.suggestion, "related_line": f.related_line} for f in res.findings],
        "skipped": res.errors}, indent=2)


def render_sarif(res: ScanResult) -> str:
    level = {ERROR: "error", WARNING: "warning", INFO: "note"}
    rules = [{"id": rid, "name": name, "shortDescription": {"text": name.replace("_", " ").title()},
              "fullDescription": {"text": desc}, "defaultConfiguration": {"level": level[sev]}}
             for rid, (name, sev, desc) in RULES.items()]
    results = []
    for f in res.findings:
        r = {"ruleId": f.rule_id, "level": level[f.severity],
             "message": {"text": f.message + (f" Fix: {f.suggestion}" if f.suggestion else "")},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": _rel(f.file).replace("\\", "/")},
                                                 "region": {"startLine": max(f.line, 1)}}}]}
        if f.related_line:
            r["relatedLocations"] = [{"id": 1, "message": {"text": f"related step: {f.related_step}"},
                                      "physicalLocation": {"artifactLocation": {"uri": _rel(f.file).replace("\\", "/")},
                                                           "region": {"startLine": f.related_line}}}]
        results.append(r)
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "SBOM-Path-Guard", "version": __version__,
                                                     "informationUri": "https://github.com/", "rules": rules}},
                                 "results": results}]}, indent=2)


def render_markdown(res: ScanResult) -> str:
    lines = ["## SBOM-Path-Guard report", "", summary_line(res), ""]
    if not res.findings:
        lines.append("No SBOM path inconsistencies found.")
        return "\n".join(lines)
    lines += ["| Severity | Rule | Location | Problem |", "|---|---|---|---|"]
    for f in res.findings:
        msg = f.message.replace("|", "\\|")
        if f.suggestion:
            msg += f" **Fix:** {f.suggestion}".replace("|", "\\|")
        lines.append(f"| {f.severity} | {f.rule_id} {RULES[f.rule_id][0]} | `{_rel(f.file)}:{f.line}` | {msg} |")
    return "\n".join(lines)


RENDERERS = {"json": render_json, "sarif": render_sarif, "markdown": render_markdown, "github": render_github}
