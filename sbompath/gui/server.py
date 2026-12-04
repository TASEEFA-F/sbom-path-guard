"""Module 8 - Web interface (local, standard library only).

Run:  python -m sbompath gui          (opens http://127.0.0.1:8765)
The server listens on 127.0.0.1 only and never executes workflow files; it only reads them.
"""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from .. import __version__
from .. import remote
from ..config import Config
from ..extractor import extract_workflow
from ..normalizer import paths_match
from ..parser import WorkflowParseError, parse_text
from ..reporters import RENDERERS, render_text
from ..rules import RULES
from ..scanner import ScanResult, collect_files, scan_workflow
from ..shell import parse_script

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
STATIC = os.path.join(HERE, "static")
MAX_BODY = 20_000_000


def _config(raw: Optional[dict]) -> Config:
    raw = raw or {}
    cfg = Config()
    fo = str(raw.get("fail_on", "error")).lower()
    cfg.fail_on = fo if fo in ("error", "warning", "info", "never") else "error"
    cfg.ignore_rules = [str(r).upper() for r in raw.get("ignore_rules", [])]
    return cfg


def analyze(text: str, name: str, cfg: Config, repo_root: Optional[str] = None) -> dict:
    wf = parse_text(text, name)
    findings, active = scan_workflow(wf, cfg, repo_root)
    facts = extract_workflow(wf, cfg.custom_tools)
    line_key = {}
    jobs = []
    for jid, job in wf.jobs.items():
        steps = []
        for s in job.steps:
            line_key[s.line] = f"{jid}:{s.index}"
            stm = []
            if s.run:
                for st in parse_script(s.run):
                    stm.append({"command": " ".join(st.tokens), "redirect": st.redirect, "masked": st.masked})
            steps.append({"key": f"{jid}:{s.index}", "index": s.index, "line": s.line, "end_line": s.end_line,
                          "label": s.label, "uses": s.uses, "run": s.run, "with": s.with_,
                          "working_directory": s.working_directory, "continue_on_error": s.continue_on_error,
                          "env": s.env, "statements": stm})
        jobs.append({"id": jid, "name": job.name, "needs": job.needs, "uses": job.uses, "line": job.line, "steps": steps})
    flist = []
    for jid, fs in facts.items():
        for f in fs:
            flist.append({"key": f"{jid}:{f.step.index}", "job": jid, "line": f.step.line, "step": f.step.label,
                          "tool": f.tool, "role": f.role, "implicit": f.implicit, "masked": f.masked,
                          "artifact": f.artifact_name,
                          "paths": [{"raw": p.raw, "norm": p.norm, "dynamic": p.dynamic, "wd": p.working_directory} for p in f.paths]})
    # flow edges
    edges = []
    gens = [f for jid, fs in facts.items() for f in fs if f.role in ("generate", "derive") and f.paths]
    for jid, fs in facts.items():
        for f in fs:
            if f.role != "consume":
                continue
            bad = [x for x in findings if x.line == f.step.line and x.rule_id in ("R1", "R2", "R3", "R4", "R5") and x.job == jid]
            ck = f"{jid}:{f.step.index}"
            for p in f.paths:
                matched = False
                for g in gens:
                    gp = g.paths[-1]
                    if paths_match(gp, p) or (g.step.job_id == jid and paths_match(p, gp)):
                        if not bad:
                            src = f"{g.step.job_id}:{g.step.index}"
                            if g.step.job_id != jid:  # cross-job: show the download step as the source
                                dl = [d for d in fs if d.role == "download" and d.step.index < f.step.index]
                                if dl:
                                    src = f"{jid}:{dl[-1].step.index}"
                            edges.append({"from": src, "to": ck, "path": p.raw, "kind": "ok"})
                            matched = True
                if not matched:
                    for b in bad:
                        if b.related_line and b.related_line in line_key:
                            edges.append({"from": line_key[b.related_line], "to": ck, "path": p.raw, "kind": "broken", "rule": b.rule_id})
    ups = [(jid, f) for jid, fs in facts.items() for f in fs if f.role == "upload" and f.artifact_name]
    for jid, fs in facts.items():
        for f in fs:
            if f.role == "download" and f.artifact_name:
                for ujid, u in ups:
                    if u.artifact_name == f.artifact_name:
                        edges.append({"from": f"{ujid}:{u.step.index}", "to": f"{jid}:{f.step.index}", "path": f.artifact_name, "kind": "artifact"})
    fl = [{"rule": x.rule_id, "name": RULES[x.rule_id][0], "severity": x.severity, "message": x.message, "line": x.line,
           "end_line": x.end_line or x.line, "job": x.job, "step": x.step, "suggestion": x.suggestion,
           "related_line": x.related_line, "related_step": x.related_step} for x in findings]
    res = ScanResult(findings=findings, files=[name], sbom_workflows=[name] if active else [])
    exit_code = 1 if cfg.should_fail([x.severity for x in findings]) else 0
    return {"name": name, "jobs": jobs, "facts": flist, "edges": edges, "findings": fl, "active": active,
            "summary": {"errors": res.count("error"), "warnings": res.count("warning"), "notes": res.count("info")},
            "exit_code": exit_code, "fail_on": cfg.fail_on}


def render(text: str, name: str, fmt: str, cfg: Config) -> str:
    wf = parse_text(text, name)
    findings, active = scan_workflow(wf, cfg)
    res = ScanResult(findings=findings, files=[name], sbom_workflows=[name] if active else [])
    return render_text(res) if fmt == "text" else RENDERERS[fmt](res)


def scan_many(files: List[dict], cfg: Config, repo_root: Optional[str] = None) -> dict:
    rows, skipped = [], []
    for f in files:
        try:
            r = analyze(f["text"], f["name"], cfg, repo_root)
            rows.append({"name": f["name"], "active": r["active"], "summary": r["summary"], "findings": r["findings"],
                         "text": f["text"], "analysis": r})
        except WorkflowParseError as exc:
            skipped.append({"name": f["name"], "error": str(exc)})
    return {"files": rows, "skipped": skipped}


def scan_github(spec: str, token: Optional[str], cfg: Config) -> dict:
    """Read a project's workflows straight from GitHub (no manual download) and check them."""
    import shutil
    folder, target, ref = remote.fetch(spec, token or None)
    try:
        label = f"{target.owner}/{target.repo}@{ref}"
        files = []
        for fp in collect_files([folder]):
            with open(fp, encoding="utf-8", errors="replace") as fh:
                files.append({"name": label + "/" + os.path.relpath(fp, folder).replace("\\", "/"), "text": fh.read()})
        out = scan_many(files, cfg, folder)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    out["project"] = label
    return out


def read_folder(path: str) -> dict:
    path = os.path.abspath(os.path.expanduser(path.strip().strip('"')))
    if not os.path.exists(path):
        raise ValueError("That folder does not exist.")
    files = []
    for fp in collect_files([path])[:200]:
        try:
            with open(fp, encoding="utf-8") as fh:
                files.append({"name": os.path.relpath(fp, path) if os.path.isdir(path) else os.path.basename(fp), "text": fh.read()})
        except OSError:
            continue
    if not files:
        raise ValueError("No workflow files (.github/workflows/*.yml) found in that folder.")
    return {"files": files}


class Handler(BaseHTTPRequestHandler):
    stage = "final"
    server_version = "SBOMPathGuard/" + __version__

    def log_message(self, *a):  # quiet
        pass

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            with open(os.path.join(STATIC, "index.html"), "rb") as fh:
                return self._send(200, fh.read(), "text/html; charset=utf-8")
        if path == "/api/meta":
            return self._json({"version": __version__,
                               "rules": [{"id": k, "name": v[0], "severity": v[1], "description": v[2]} for k, v in RULES.items()]})
        self._send(404, b"not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            return self._json({"error": "File is too large."}, 413)
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
            path = urlparse(self.path).path
            cfg = _config(data.get("config"))
            if path == "/api/analyze":
                return self._json(analyze(data.get("text", ""), data.get("name") or "workflow.yml", cfg))
            if path == "/api/report":
                fmt = data.get("format", "text")
                if fmt not in ("text", "json", "sarif", "markdown"):
                    return self._json({"error": "Unknown format"}, 400)
                return self._json({"report": render(data.get("text", ""), data.get("name") or "workflow.yml", fmt, cfg)})
            if path == "/api/scan_files":
                return self._json(scan_many(data.get("files", []), cfg))
            if path == "/api/github":
                return self._json(scan_github(data.get("url", ""), data.get("token") or None, cfg))
            if path == "/api/folder":
                fp = os.path.abspath(os.path.expanduser(str(data.get("path", "")).strip().strip('"')))
                return self._json(scan_many(read_folder(fp)["files"], cfg, fp if os.path.isdir(fp) else None))
        except WorkflowParseError as exc:
            return self._json({"error": f"This is not a valid GitHub Actions workflow: {exc}"}, 422)
        except (ValueError, remote.RemoteError) as exc:
            return self._json({"error": str(exc)}, 400)
        except Exception as exc:  # keep the demo alive
            return self._json({"error": f"Unexpected error: {exc}"}, 500)
        self._send(404, b"not found", "text/plain")


def serve(port: int = 8765, stage: str = "final", open_browser: bool = True) -> int:
    Handler.stage = stage
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError:
        print(f"error: port {port} is busy. Try: python -m sbompath gui --port {port + 1}", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{port}/"
    print(f"SBOM-Path-Guard interface running at {url}  (press Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0
