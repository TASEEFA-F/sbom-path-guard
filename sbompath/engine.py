"""Module 4 - Consistency engine.

Builds, for every job, the list of SBOM files that exist at each point (generated, copied,
downloaded from an artifact) and checks every consumer against it. Findings are produced for
rules R1-R8 (see rules.py).
"""
from __future__ import annotations

import os
import posixpath
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .extractor import extract_workflow
from .model import ERROR, INFO, WARNING, Fact, Finding, PathRef, Workflow
from .normalizer import basename, has_glob, paths_match


@dataclass
class Avail:
    """An SBOM file that is available to the steps that follow."""
    path: PathRef
    producer: Fact            # the generator step
    job: str                  # job in which it is available
    gen_job: str              # job that created it
    used: bool = False
    via_artifact: bool = False


@dataclass
class Entry:
    """One file inside a published artifact."""
    rel: str
    avail: Avail


def _topo(wf: Workflow) -> List[str]:
    order, seen, tmp = [], set(), set()

    def visit(j: str) -> None:
        if j in seen or j not in wf.jobs:
            return
        if j in tmp:                # cycle: ignore
            return
        tmp.add(j)
        for n in wf.jobs[j].needs:
            visit(n)
        tmp.discard(j)
        seen.add(j)
        order.append(j)

    for j in wf.jobs:
        visit(j)
    return order


def _ancestors(wf: Workflow, job: str) -> Set[str]:
    out: Set[str] = set()
    stack = list(wf.jobs[job].needs)
    while stack:
        n = stack.pop()
        if n in wf.jobs and n not in out:
            out.add(n)
            stack.extend(wf.jobs[n].needs)
    return out


def _join(dest: str, rel: str) -> str:
    p = posixpath.normpath(posixpath.join(dest or ".", rel))
    return "" if p == "." else p


def _rel_in_artifact(pattern: PathRef, file: PathRef) -> str:
    pn, fn = pattern.norm, file.norm
    if has_glob(pn):
        parts, prefix = pn.split("/"), []
        for part in parts:
            if has_glob(part):
                break
            prefix.append(part)
        pre = "/".join(prefix[:-1] if prefix and prefix[-1] == parts[-1] else prefix)
        if pre and fn.startswith(pre + "/"):
            return fn[len(pre) + 1:]
        return basename(fn)
    if pn.endswith("/") or (not posixpath.splitext(pn)[1] and fn.startswith(pn.rstrip("/") + "/")):
        return fn[len(pn.rstrip("/")) + 1:] if fn.startswith(pn.rstrip("/") + "/") else basename(fn)
    return basename(fn)


class Analyzer:
    def __init__(self, wf: Workflow, custom_tools: Optional[dict] = None, repo_root: Optional[str] = None) -> None:
        self.wf = wf
        self.facts = extract_workflow(wf, custom_tools)
        self.repo_root = repo_root
        self.findings: List[Finding] = []
        self.avail_by_job: Dict[str, List[Avail]] = {}
        self.published: Dict[str, Dict[str, List[Entry]]] = {}     # job -> artifact name -> entries
        self.all_gens: List[Avail] = []
        self.implicit_gen_jobs: Set[str] = set()
        self.opaque_jobs: Set[str] = {j for j, job in wf.jobs.items() if job.uses}
        self.uploaded_paths: List[Avail] = []
        self.blamed: Set[tuple] = set()           # generator steps already explained by a mismatch finding

    # ------------------------------------------------------------------ helpers
    def _add(self, rule: str, severity: str, fact: Fact, message: str, suggestion: str = "",
             related: Optional[Fact] = None) -> None:
        s = fact.step
        if related is not None and rule in ("R1", "R2", "R3", "R4"):
            self.blamed.add((related.step.job_id, related.step.line))
        self.findings.append(Finding(
            rule_id=rule, severity=severity, message=message, file=self.wf.path, line=s.line, job=s.job_id,
            step=s.label, suggestion=suggestion,
            related_line=related.step.line if related else 0,
            related_step=related.step.label if related else "", end_line=s.end_line))

    def _opaque_before(self, job: str, fact_index: int) -> bool:
        if any(f.role == "opaque" for f in self.facts[job][:fact_index]):
            return True
        for a in _ancestors(self.wf, job):
            if a in self.opaque_jobs or any(f.role == "opaque" for f in self.facts.get(a, [])):
                return True
        return False

    def _opaque_after(self, job: str, fact_index: int) -> bool:
        if any(f.role == "opaque" for f in self.facts[job][fact_index + 1:]):
            return True
        for j in self.wf.jobs:
            if job in _ancestors(self.wf, j) and (j in self.opaque_jobs
                                                  or any(f.role == "opaque" for f in self.facts.get(j, []))):
                return True
        return False

    # ------------------------------------------------------------------ main
    def run(self) -> List[Finding]:
        for job in _topo(self.wf):
            self._analyze_job(job)
        self._orphans()
        return sorted(self.findings, key=lambda f: (f.line, f.rule_id))

    def _analyze_job(self, job: str) -> None:
        avail: List[Avail] = []
        self.avail_by_job[job] = avail
        facts = self.facts[job]
        ancestors = _ancestors(self.wf, job)
        gens_after: Dict[int, List[Fact]] = {}

        for i, f in enumerate(facts):
            if f.role == "generate":
                if f.implicit or not f.paths:
                    self.implicit_gen_jobs.add(job)
                    continue
                for p in f.paths:
                    a = Avail(p, f, job, job)
                    avail.append(a)
                    self.all_gens.append(a)

            elif f.role == "derive":
                src, dst = f.paths
                for a in list(avail):
                    if paths_match(src, a.path):
                        target = dst
                        if dst.norm.endswith("/") or not posixpath.splitext(dst.norm)[1]:
                            target = PathRef(dst.raw, _join(dst.norm, basename(a.path.norm)), dst.dynamic or a.path.dynamic)
                        a.used = True
                        avail.append(Avail(target, a.producer, job, a.gen_job))

            elif f.role == "upload":
                entries: List[Entry] = []
                for a in avail:
                    for p in f.paths:
                        if p.dynamic or paths_match(p, a.path):
                            rel = _rel_in_artifact(p, a.path) if not p.dynamic else basename(a.path.norm)
                            entries.append(Entry(rel, a))
                            a.used = True
                            break
                if f.artifact_name is not None:
                    self.published.setdefault(job, {}).setdefault(f.artifact_name, []).extend(entries)

            elif f.role == "download":
                self._download(job, f, ancestors, avail)

            elif f.role == "consume":
                self._check_consumer(job, i, f, avail, ancestors)

    # ------------------------------------------------------------------ download
    def _download(self, job: str, f: Fact, ancestors: Set[str], avail: List[Avail]) -> None:
        name = f.artifact_name
        dest = f.paths[0].norm if f.paths else ""
        merge = f.flags.get("merge", "false").lower() == "true"
        found = False
        for aj in ancestors:
            for art, entries in self.published.get(aj, {}).items():
                if name is not None and art != name:
                    continue
                if name is None and f.flags.get("pattern") and not _fnm(art, f.flags["pattern"]):
                    continue
                found = True
                for e in entries:
                    base = _join(dest, e.rel if (name is not None or merge) else posixpath.join(art, e.rel))
                    avail.append(Avail(PathRef(base, base, e.avail.path.dynamic), e.avail.producer, job,
                                       e.avail.gen_job, via_artifact=True))
                    e.avail.used = True
        f.flags["found"] = "1" if found else "0"

    # ------------------------------------------------------------------ consumers
    def _check_consumer(self, job: str, idx: int, c: Fact, avail: List[Avail], ancestors: Set[str]) -> None:
        if c.masked and c.role == "consume":
            # a scanner that cannot fail silently checks nothing (warning); a step that only publishes or signs the
            # file matters less (note)
            publishes = any(w in c.tool.lower() for w in ("release", "upload", "attest", "cosign", "curl"))
            self._add("R6", INFO if publishes else WARNING, c,
                      f"`{c.tool}` reads an SBOM but its failure is ignored (for example continue-on-error); "
                      + ("the file may silently not be published or signed." if publishes
                         else "a missing or wrong file would pass silently."),
                      "Remove the failure-masking so the step fails when the SBOM cannot be read.")
        for p in c.paths:
            hits = [a for a in avail if paths_match(p, a.path) or (p.dynamic and p.raw == a.path.raw)]
            if hits:
                for a in hits:
                    a.used = True
                continue
            self._explain_miss(job, idx, c, p, avail, ancestors)

    def _explain_miss(self, job: str, idx: int, c: Fact, p: PathRef, avail: List[Avail], ancestors: Set[str]) -> None:
        later = [g for g in self.facts[job][idx + 1:] if g.role == "generate" and any(paths_match(p, q) for q in g.paths)]
        if later:
            g = later[0]
            self._add("R3", ERROR, c,
                      f"`{p.raw}` is read here but only generated later (step '{g.step.label}', line {g.step.line}).",
                      "Move the scanner step after the generator step.", g)
            return

        # same SBOM is generated in another job
        for a in self.all_gens:
            if a.job == job or not paths_match(p, a.path):
                continue
            other = a.gen_job
            if other in ancestors:
                self._add("R4", ERROR, c,
                          f"`{p.raw}` is generated in job '{other}' but this job never receives it "
                          "(jobs run on separate runners; no matching upload-artifact / download-artifact).",
                          "In the generating job add actions/upload-artifact, and in this job actions/download-artifact "
                          "with the same artifact name and a path that contains the file.", a.producer)
            else:
                self._add("R4", ERROR, c,
                          f"`{p.raw}` is generated in job '{other}', but this job has no `needs: {other}` and no artifact handoff.",
                          f"Add `needs: [{other}]` and pass the file with upload-artifact / download-artifact.", a.producer)
            return

        # a download that found nothing although SBOM artifacts exist under other names
        for f in self.facts[job][:idx]:
            if f.role == "download" and f.artifact_name and f.flags.get("found") == "0" and "run-id" not in f.step.with_:
                names = [n for aj in ancestors for n in self.published.get(aj, {})]
                if names:
                    self._add("R4", ERROR, f,
                              f"Downloads artifact '{f.artifact_name}' but upstream jobs only upload: {', '.join(sorted(set(names)))}.",
                              "Use the same artifact name in upload-artifact and download-artifact.")
                    return

        # explicit generators with a different path (same job first, then upstream)
        cands = [a for a in avail if a.path.norm and not a.path.dynamic]
        dyn = [a for a in avail if a.path.dynamic]
        implicit_somewhere = job in self.implicit_gen_jobs or any(a in self.implicit_gen_jobs for a in ancestors)
        if p.dynamic:
            self._add("R8", INFO, c, f"Path `{p.raw}` depends on a run-time value; cannot verify it matches the generator.")
            return
        if cands:
            if dyn:
                self._add("R8", INFO, c, f"Generator path `{dyn[0].path.raw}` is dynamic; `{p.raw}` cannot be verified.")
                return
            best = _closest(p, cands)
            same_name = basename(best.path.norm) == basename(p.norm)
            rule = "R2" if same_name and best.path.working_directory != p.working_directory else "R1"
            sev = ERROR if not best.via_artifact else WARNING
            msg = (f"Scanner reads `{p.norm}` but the SBOM was generated at `{best.path.norm}` "
                   f"(step '{best.producer.step.label}', line {best.producer.step.line}).")
            if rule == "R2":
                msg += (f" Same file name, different working-directory ('{best.path.working_directory or '.'}' vs "
                        f"'{p.working_directory or '.'}').")
            self._add(rule, sev, c, msg, f"Use the same path in both steps, for example `{best.path.norm}`.", best.producer)
            return
        if dyn:
            self._add("R8", INFO, c, f"Generator path `{dyn[0].path.raw}` is dynamic; `{p.raw}` cannot be verified.")
            return
        elsewhere = [a for a in self.all_gens if a.job != job and not a.path.dynamic]
        if elsewhere and not implicit_somewhere:
            best = _closest(p, elsewhere)
            self._add("R1", WARNING, c,
                      f"Scanner reads `{p.norm}`, but the only SBOM(s) generated in this workflow are written elsewhere, e.g. "
                      f"`{best.path.norm}` in job '{best.gen_job}' (line {best.producer.step.line}); no artifact handoff matches.",
                      f"Make the paths agree and hand the file over with upload-artifact / download-artifact.", best.producer)
            return
        if implicit_somewhere:
            self._add("R8", INFO, c, f"The generator step declares no output path, so `{p.raw}` cannot be verified.")
            return
        if self.repo_root and not has_glob(p.norm) and not p.dynamic and \
                os.path.exists(os.path.join(self.repo_root, p.norm)):
            return                                              # committed SBOM file
        if self._opaque_before(job, idx):
            self._add("R8", INFO, c,
                      f"`{p.raw}` may be created by an earlier script / build tool; cannot be verified statically.")
            return
        self._add("R5", WARNING, c,
                  f"`{p.raw}` is read here, but no step in this workflow generates it and it is not found in the repository.",
                  "Generate the SBOM earlier in the pipeline or fix the path.")

    # ------------------------------------------------------------------ orphans
    def _orphans(self) -> None:
        used_steps = {(a.producer.step.job_id, a.producer.step.line) for a in self.all_gens if a.used}
        for a in self.all_gens:
            key = (a.producer.step.job_id, a.producer.step.line)
            if a.used or key in self.blamed or key in used_steps:   # a sibling output (json/xml) was used
                continue
            f = a.producer
            idx = self.facts[a.gen_job].index(f)
            if self._opaque_after(a.gen_job, idx):
                continue
            self._add("R7", INFO, f, f"SBOM written to `{a.path.norm}` is never scanned, uploaded, signed or published in this workflow.")


def _fnm(name: str, pattern: str) -> bool:
    from fnmatch import fnmatch
    return fnmatch(name, pattern)


def _closest(p: PathRef, cands: List[Avail]) -> Avail:
    bn = basename(p.norm)
    for a in reversed(cands):
        if basename(a.path.norm) == bn:
            return a
    ext = posixpath.splitext(bn)[1]
    for a in reversed(cands):
        if posixpath.splitext(a.path.norm)[1] == ext:
            return a
    return cands[-1]


def analyze(wf: Workflow, custom_tools: Optional[dict] = None, repo_root: Optional[str] = None) -> List[Finding]:
    return Analyzer(wf, custom_tools, repo_root).run()
