"""Module 1 - Workflow parser.

Reads a GitHub Actions workflow YAML file and returns a `Workflow` made of jobs and steps,
including line numbers (needed for precise reports) and merged environment variables.
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

import yaml

from .model import Job, Step, Workflow


class WorkflowParseError(Exception):
    """Raised when a file is not valid YAML."""


def _scalar_map(node) -> Dict[str, yaml.Node]:
    out: Dict[str, yaml.Node] = {}
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            if isinstance(k, yaml.ScalarNode):
                out[str(k.value)] = v
    return out


def _s(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _str_map(value: Any) -> Dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): _s(v) for k, v in value.items()}


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() == "true"


def parse_text(text: str, path: str = "<memory>") -> Workflow:
    try:
        data = yaml.safe_load(text)
        root = yaml.compose(text)
    except yaml.YAMLError as exc:  # pragma: no cover - message text depends on PyYAML
        raise WorkflowParseError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("jobs"), dict):
        raise WorkflowParseError(f"{path}: not a GitHub Actions workflow (no 'jobs' mapping)")

    wf_env = _str_map(data.get("env"))
    wf_default_wd = ((data.get("defaults") or {}).get("run") or {}).get("working-directory")
    root_map = _scalar_map(root)
    jobs_nodes = _scalar_map(root_map.get("jobs"))

    jobs: Dict[str, Job] = {}
    for job_id, jdata in data["jobs"].items():
        job_id = str(job_id)
        if not isinstance(jdata, dict):
            continue
        jnode = jobs_nodes.get(job_id)
        jmap = _scalar_map(jnode)
        needs_raw = jdata.get("needs") or []
        needs = [str(n) for n in (needs_raw if isinstance(needs_raw, list) else [needs_raw])]
        job_env = dict(wf_env)
        job_env.update(_str_map(jdata.get("env")))
        job_wd = ((jdata.get("defaults") or {}).get("run") or {}).get("working-directory", wf_default_wd)

        steps: List[Step] = []
        step_nodes: List[Optional[yaml.Node]] = []
        snode = jmap.get("steps")
        if isinstance(snode, yaml.SequenceNode):
            step_nodes = list(snode.value)
        for idx, sdata in enumerate(jdata.get("steps") or []):
            if not isinstance(sdata, dict):
                continue
            node = step_nodes[idx] if idx < len(step_nodes) else None
            env = dict(job_env)
            env.update(_str_map(sdata.get("env")))
            wd = sdata.get("working-directory", job_wd)
            steps.append(Step(
                job_id=job_id, index=idx,
                name=_s(sdata.get("name")),
                uses=_s(sdata.get("uses")) or None,
                run=_s(sdata.get("run")) if sdata.get("run") is not None else None,
                with_=_str_map(sdata.get("with")),
                env=env,
                working_directory=_s(wd) if wd is not None else None,
                continue_on_error=_truthy(sdata.get("continue-on-error", False)),
                line=node.start_mark.line + 1 if node is not None else 0,
                end_line=node.end_mark.line + 1 if node is not None else 0,
                step_id=_s(sdata.get("id")) or None,
            ))
        jobs[job_id] = Job(
            job_id=job_id, needs=needs, steps=steps,
            uses=_s(jdata.get("uses")) or None,
            line=(jnode.start_mark.line + 1) if jnode is not None else 0,
            name=_s(jdata.get("name")),
        )
    return Workflow(path=path, name=_s(data.get("name")) or os.path.basename(path), jobs=jobs,
                    lines=text.splitlines())


def parse_file(path: str) -> Workflow:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return parse_text(fh.read(), path)
