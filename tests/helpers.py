import os
import sys
import textwrap

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sbompath.engine import analyze  # noqa: E402
from sbompath.parser import parse_text  # noqa: E402


def check(yaml_text: str, repo_root=None):
    wf = parse_text(textwrap.dedent(yaml_text), "test.yml")
    return analyze(wf, repo_root=repo_root)


def rules(findings, min_sev=None):
    order = {"info": 0, "warning": 1, "error": 2}
    return sorted(f.rule_id for f in findings if min_sev is None or order[f.severity] >= order[min_sev])
