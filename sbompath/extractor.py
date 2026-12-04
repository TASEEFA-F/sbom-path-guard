"""Module 2b - Path extractor.

Walks every step of a workflow, recognises SBOM-related tools (see catalogue.py) and turns
them into `Fact` objects: which file a step generates, consumes, uploads, downloads, or may
create in a way we cannot see (opaque).
"""
from __future__ import annotations

from typing import Callable, Dict, List, Optional

from . import catalogue as cat
from .model import Fact, PathRef, Step, Workflow
from .normalizer import expand, normalize
from .shell import command_of, get_flag, parse_script, positionals


def build_handlers(custom: Optional[dict] = None) -> Dict[str, Callable]:
    """Built-in command handlers plus user-defined tools from the config file."""
    handlers = dict(cat.COMMAND_HANDLERS)
    custom = custom or {}
    for spec in custom.get("generators", []) or []:
        flags = list(spec.get("output_flags", []))
        default = spec.get("default_output")
        tool = spec["command"]

        def gen(args, redirect, _f=flags, _d=default, _t=tool):
            outs = get_flag(args, _f)
            if outs:
                return [("generate", outs[-1], _t, False)]
            if _d:
                return [("generate", _d, _t, False)]
            return [("generate", redirect, _t, False)] if redirect else []
        handlers[tool] = gen
    for spec in custom.get("consumers", []) or []:
        flags = list(spec.get("input_flags", []))
        positional = bool(spec.get("positional", False))
        tool = spec["command"]

        def con(args, redirect, _f=flags, _p=positional, _t=tool):
            hits = [("consume", v, _t, False) for v in get_flag(args, _f)]
            if _p:
                pos = positionals(args)
                if pos:
                    hits.append(("consume", pos[-1], _t, False))
            return hits
        handlers[tool] = con
    return handlers


def _lines(value: str) -> List[str]:
    return [x.strip() for x in (value or "").replace(",", "\n").splitlines() if x.strip()]


def _ref(raw: str, step: Step, local: Optional[Dict[str, str]] = None, wd: Optional[str] = None) -> PathRef:
    return normalize(raw, step.env, wd if wd is not None else step.working_directory, local)


def extract_step(step: Step, handlers: Dict[str, Callable]) -> List[Fact]:
    facts: List[Fact] = []
    if step.uses:
        name = step.uses.split("@")[0].lower()
        with_ = {k: expand(v, step.env) for k, v in step.with_.items()}
        if name == "actions/upload-artifact":
            paths = [_ref(p, step, wd="") for p in _lines(with_.get("path", "")) if not p.startswith("!")]
            facts.append(Fact("upload", step, "upload-artifact", paths,
                              artifact_name=with_.get("name", "artifact"), masked=step.continue_on_error))
        elif name == "actions/download-artifact":
            facts.append(Fact("download", step, "download-artifact", [_ref(with_.get("path", "."), step, wd="")],
                              artifact_name=with_.get("name"), masked=step.continue_on_error,
                              flags={"merge": with_.get("merge-multiple", "false"), "pattern": with_.get("pattern", "")}))
        elif name in cat.ACTION_HANDLERS:
            for role, raw, tool, implicit in cat.ACTION_HANDLERS[name](with_):
                if implicit:
                    facts.append(Fact(role, step, tool, [], implicit=True, masked=step.continue_on_error))
                else:
                    facts.append(Fact(role, step, tool, [_ref(raw, step, wd="")], masked=step.continue_on_error))
        elif any(name.startswith(p) for p in cat.OPAQUE_ACTIONS) or step.uses.startswith("./"):
            facts.append(Fact("opaque", step, step.uses))
        return facts

    if step.run is None:
        return facts
    local: Dict[str, str] = {}
    for st in parse_script(step.run):
        if st.only_assign:
            for k, v in st.assigns.items():
                local[k] = expand(v, step.env, local)
            continue
        scope = dict(local)
        scope.update({k: expand(v, step.env, local) for k, v in st.assigns.items()})
        cmd, args = command_of(st.tokens)
        if not cmd:
            continue
        # `docker`, `gh`, `cosign` etc. keep their sub-command in args; handlers deal with it
        handler = handlers.get(cmd)
        hits = handler(args, st.redirect) if handler else []
        masked = st.masked or step.continue_on_error
        for role, raw, tool, implicit in hits:
            if role == "derive":
                src, dst = raw.split("\0")
                facts.append(Fact("derive", step, tool, [_ref(src, step, scope), _ref(dst, step, scope)], masked=masked))
            elif implicit or raw == "":
                facts.append(Fact(role, step, tool, [], implicit=True, masked=masked))
            else:
                facts.append(Fact(role, step, tool, [_ref(raw, step, scope)], masked=masked))
        if not hits and (cmd in cat.OPAQUE_COMMANDS or (st.tokens and ("/" in st.tokens[0] and st.tokens[0].startswith((".", "/", "~"))))
                         or (cmd == "docker" and any("--sbom" in a or a == "bake" for a in args))):
            facts.append(Fact("opaque", step, cmd))
    return facts


def extract_workflow(wf: Workflow, custom: Optional[dict] = None) -> Dict[str, List[Fact]]:
    handlers = build_handlers(custom)
    return {jid: [f for s in job.steps for f in extract_step(s, handlers)] for jid, job in wf.jobs.items()}
