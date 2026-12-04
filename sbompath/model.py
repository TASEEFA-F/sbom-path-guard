"""Data model shared by all SBOM-Path-Guard modules."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

# Severity levels, ordered from least to most serious.
INFO, WARNING, ERROR = "info", "warning", "error"
SEVERITY_ORDER = {INFO: 0, WARNING: 1, ERROR: 2}


@dataclass
class Step:
    """One step of a GitHub Actions job (after YAML parsing)."""
    job_id: str
    index: int
    name: str
    uses: Optional[str]
    run: Optional[str]
    with_: Dict[str, str]
    env: Dict[str, str]             # workflow env + job env + step env, merged
    working_directory: Optional[str]
    continue_on_error: bool
    line: int                       # 1-based first line in the YAML file
    end_line: int
    step_id: Optional[str] = None

    @property
    def label(self) -> str:
        return self.name or self.uses or (self.run or "").strip().splitlines()[0][:50] or f"step {self.index + 1}"


@dataclass
class Job:
    job_id: str
    needs: List[str]
    steps: List[Step]
    uses: Optional[str]             # reusable workflow call (job-level `uses`)
    line: int
    name: str = ""


@dataclass
class Workflow:
    path: str
    name: str
    jobs: Dict[str, Job]
    lines: List[str] = field(default_factory=list)   # raw source lines (for inline suppressions)


@dataclass
class PathRef:
    """A file path found in a step, in raw and normalised form."""
    raw: str            # exactly what the workflow says
    norm: str           # normalised, relative to the workspace root
    dynamic: bool       # contains something we cannot resolve statically
    working_directory: str = ""   # directory the step ran in (normalised, "" = workspace root)


@dataclass
class Fact:
    """Something a step does with an SBOM-related file."""
    role: str           # generate | consume | upload | download | opaque
    step: Step
    tool: str
    paths: List[PathRef] = field(default_factory=list)
    implicit: bool = False        # generator whose output path is not declared (cannot be checked)
    masked: bool = False          # failure of this step is swallowed (|| true, continue-on-error)
    artifact_name: Optional[str] = None
    flags: Dict[str, str] = field(default_factory=dict)


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    file: str
    line: int
    job: str
    step: str
    suggestion: str = ""
    related_line: int = 0         # e.g. line of the generator step
    related_step: str = ""
    end_line: int = 0             # last line of the offending step (for inline suppressions)
