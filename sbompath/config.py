"""Configuration file support (.sbompath.yml)."""
from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import yaml

from .model import ERROR, INFO, SEVERITY_ORDER, WARNING

DEFAULT_NAMES = (".sbompath.yml", ".sbompath.yaml")


@dataclass
class Config:
    fail_on: str = ERROR                       # error | warning | info | never
    ignore_rules: List[str] = field(default_factory=list)
    ignore_paths: List[str] = field(default_factory=list)
    severity_overrides: Dict[str, str] = field(default_factory=dict)
    custom_tools: dict = field(default_factory=dict)

    def path_ignored(self, path: str) -> bool:
        norm = path.replace("\\", "/")
        return any(fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(os.path.basename(norm), pat)
                   for pat in self.ignore_paths)

    def should_fail(self, severities: List[str]) -> bool:
        if self.fail_on == "never":
            return False
        limit = SEVERITY_ORDER[self.fail_on]
        return any(SEVERITY_ORDER[s] >= limit for s in severities)


def load_config(path: Optional[str] = None, search_dir: Optional[str] = None) -> Config:
    candidates = [path] if path else [os.path.join(search_dir or ".", n) for n in DEFAULT_NAMES]
    for c in candidates:
        if c and os.path.isfile(c):
            with open(c, encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            cfg = Config(
                fail_on=str(data.get("fail_on", ERROR)).lower(),
                ignore_rules=[str(r).upper() for r in data.get("ignore_rules", [])],
                ignore_paths=[str(p) for p in data.get("ignore_paths", [])],
                severity_overrides={str(k).upper(): str(v).lower() for k, v in (data.get("severity_overrides") or {}).items()},
                custom_tools=data.get("custom_tools") or {},
            )
            if cfg.fail_on not in ("error", "warning", "info", "never"):
                raise ValueError(f"{c}: fail_on must be error, warning, info or never")
            return cfg
    if path:
        raise FileNotFoundError(path)
    return Config()
