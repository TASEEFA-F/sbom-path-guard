import json
import os

import pytest

from helpers import check
from sbompath import cli
from sbompath.catalogue import sbom_like
from sbompath.normalizer import expand, glob_match, normalize, paths_match
from sbompath.parser import WorkflowParseError, parse_text
from sbompath.shell import command_of, get_flag, parse_script


# ---- shell reader ---------------------------------------------------------
def test_script_splits_operators():
    st = parse_script("syft . -o spdx-json=a.json && grype sbom:a.json; echo done")
    assert [s.tokens[0] for s in st] == ["syft", "grype", "echo"]


def test_line_continuation_joined():
    st = parse_script("syft . \\\n  -o cyclonedx-json=a.json")
    assert get_flag(st[0].tokens[1:], ["-o"]) == ["cyclonedx-json=a.json"]


def test_redirect_detected():
    st = parse_script("npm sbom > out/sbom.json")
    assert st[0].redirect == "out/sbom.json"


def test_stderr_redirect_not_stdout():
    st = parse_script("trivy image x 2> err.log")
    assert st[0].redirect is None


def test_command_of_unwraps_npx_and_python_m():
    assert command_of(["npx", "-y", "@cyclonedx/cyclonedx-npm", "--output-file", "b.json"])[0] == "cyclonedx-npm"
    assert command_of(["python", "-m", "cyclonedx_py", "environment"])[0] == "cyclonedx-py"
    assert command_of(["sudo", "./bin/syft", "."])[0] == "syft"


def test_github_expression_kept_in_token():
    st = parse_script("grype sbom:${{ env.OUT }}/sbom.json")
    assert st[0].tokens[1] == "sbom:${{ env.OUT }}/sbom.json"


# ---- normaliser -----------------------------------------------------------
def test_expand_env_and_default():
    assert expand("${{ env.A }}/x", {"A": "dir"}) == "dir/x"
    assert expand("${B:-fallback}/x", {}) == "fallback/x"


def test_normalize_relative_with_workdir():
    p = normalize("./out/../sbom.json", {}, wd="app")
    assert p.norm == "app/sbom.json" and not p.dynamic


def test_normalize_workspace_prefix():
    p = normalize("${{ github.workspace }}/sbom.json", {})
    assert p.norm == "sbom.json"
    q = normalize("$GITHUB_WORKSPACE/sbom.json", {})
    assert q.norm == "sbom.json"


def test_dynamic_flag():
    assert normalize("${{ matrix.x }}.json", {}).dynamic
    assert not normalize("a.json", {}).dynamic


def test_glob_and_directory_matching():
    assert glob_match("**/bom.json", "a/b/bom.json")
    assert glob_match("*.spdx.json", "x.spdx.json")
    assert not glob_match("*.spdx.json", "dir/x.spdx.json")
    a, b = normalize("out/", {}), normalize("out/s.json", {})
    assert paths_match(a, b)
    assert not paths_match(normalize("a.json", {}), normalize("b.json", {}))


def test_sbom_name_heuristic():
    assert sbom_like("sbom.json") and sbom_like("app.spdx.json") and sbom_like("bom.xml")
    assert not sbom_like("results.json") and not sbom_like("bomb.json")


# ---- parser ---------------------------------------------------------------
def test_parser_line_numbers_and_env_merge():
    wf = parse_text("name: x\non: push\nenv:\n  A: '1'\njobs:\n  j:\n    env:\n      B: '2'\n    steps:\n      - run: echo hi\n        env:\n          C: '3'\n", "w.yml")
    s = wf.jobs["j"].steps[0]
    assert s.line == 10 and s.env == {"A": "1", "B": "2", "C": "3"}


def test_parser_rejects_non_workflow():
    with pytest.raises(WorkflowParseError):
        parse_text("foo: bar", "x.yml")
    with pytest.raises(WorkflowParseError):
        parse_text("jobs: [unclosed", "x.yml")


def test_parser_handles_needs_string_and_list():
    wf = parse_text("jobs:\n  a:\n    steps: []\n  b:\n    needs: a\n    steps: []\n  c:\n    needs: [a, b]\n    steps: []\n", "x.yml")
    assert wf.jobs["b"].needs == ["a"] and wf.jobs["c"].needs == ["a", "b"]


# ---- CLI + reporters ------------------------------------------------------
BAD = """name: t
on: push
jobs:
  a:
    steps:
      - run: syft . -o cyclonedx-json=sbom.json
      - run: grype sbom:wrong.json
"""


@pytest.fixture
def bad_repo(tmp_path):
    d = tmp_path / ".github" / "workflows"
    d.mkdir(parents=True)
    (d / "ci.yml").write_text(BAD)
    return tmp_path


def test_cli_exit_codes(bad_repo, tmp_path, capsys):
    assert cli.main(["scan", str(bad_repo)]) == 1
    assert cli.main(["scan", str(bad_repo), "--fail-on", "never"]) == 0
    assert cli.main(["scan", str(tmp_path / "nowhere")]) == 2


def test_cli_json_and_sarif(bad_repo, capsys):
    cli.main(["scan", str(bad_repo), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["errors"] == 1 and data["findings"][0]["rule"] == "R1"
    cli.main(["scan", str(bad_repo), "--format", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"][0]["ruleId"] == "R1"


def test_cli_markdown(bad_repo, capsys):
    cli.main(["scan", str(bad_repo), "--format", "markdown"])
    assert "| error | R1 PATH_MISMATCH" in capsys.readouterr().out


def test_config_ignore_and_custom_tool(bad_repo, capsys):
    (bad_repo / ".sbompath.yml").write_text("ignore_rules: [R1]\n")
    assert cli.main(["scan", str(bad_repo)]) == 0
    (bad_repo / ".sbompath.yml").write_text(
        "custom_tools:\n  generators:\n    - {command: mygen, output_flags: ['--out']}\n"
        "  consumers:\n    - {command: myscan, input_flags: ['--sbom']}\n")
    wf = bad_repo / ".github" / "workflows" / "ci.yml"
    wf.write_text("name: t\non: push\njobs:\n  a:\n    steps:\n      - run: mygen --out a.json\n      - run: myscan --sbom b.json\n")
    assert cli.main(["scan", str(bad_repo)]) == 1


def test_cli_rules_listing(capsys):
    assert cli.main(["rules"]) == 0
    assert "PATH_MISMATCH" in capsys.readouterr().out


def test_invalid_yaml_is_reported_not_crash(tmp_path, capsys):
    d = tmp_path / ".github" / "workflows"
    d.mkdir(parents=True)
    (d / "broken.yml").write_text("jobs: [")
    (d / "ok.yml").write_text(BAD)
    assert cli.main(["scan", str(tmp_path)]) == 1
    assert "skipped" in capsys.readouterr().out


def test_verdict_lines_for_each_file(tmp_path):
    from sbompath.cli import main
    import io, contextlib
    good = tmp_path / "good.yml"; bad = tmp_path / "bad.yml"; none = tmp_path / "none.yml"
    good.write_text("name: t\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: syft . -o cyclonedx-json=s.json\n      - run: grype sbom:s.json\n")
    bad.write_text("name: t\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: syft . -o cyclonedx-json=s.json\n      - run: grype sbom:other.json\n")
    none.write_text("name: t\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: npm test\n")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = main(["scan", str(good), str(bad), str(none), "--no-color"])
    out = buf.getvalue()
    assert code == 1
    assert "CORRECT" in out and "PROBLEMS FOUND" in out and "NOTHING TO CHECK" in out
    assert "OVERALL: 1 of 3 file(s) have problems" in out


def test_unverified_paths_are_not_called_correct(tmp_path, capsys):
    from sbompath.cli import main
    f = tmp_path / "w.yml"
    f.write_text("name: t\non: push\njobs:\n  gen:\n    uses: ./.github/workflows/make.yml\n  scan:\n    needs: gen\n"
                 "    runs-on: x\n    steps:\n      - run: grype sbom:sbom.json\n")
    main(["scan", str(f), "--no-color"])
    out = capsys.readouterr().out
    assert "NO PROBLEMS FOUND" in out and "could not be verified" in out
    assert "CORRECT" not in out
