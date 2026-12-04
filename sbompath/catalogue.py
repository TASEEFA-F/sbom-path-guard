"""Module 2 - Tool catalogue.

Knowledge about how popular SBOM generators and consumers declare their file paths.
Each handler gets the arguments of one command and returns a list of `Hit` tuples:

    (role, raw_path, tool, implicit)

role is "generate" (the command writes an SBOM file), "consume" (it reads / uploads / signs one)
or "derive" (cp / mv: raw_path is "src\\0dst").

The catalogue is data-driven: users can add their own tools in .sbompath.yml (see config.py).
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple

from .shell import get_flag, positionals

Hit = Tuple[str, str, str, bool]

_SBOM_EXT_RE = re.compile(r"\.(json|xml|spdx|cdx|txt|yaml|yml|tag|rdf|jsonld)$")
_SBOM_WORD_RE = re.compile(r"(^|[^a-z])s?bom([^a-z]|$)|cyclonedx|spdx|\.cdx\.")


def sbom_like(path: str) -> bool:
    """Heuristic: does this file name look like an SBOM (sbom.json, bom.xml, app.spdx.json ...)?"""
    base = path.strip("\"'").lower().rsplit("/", 1)[-1]
    return bool(_SBOM_EXT_RE.search(base) and _SBOM_WORD_RE.search(base))


def sbom_format(fmt: str) -> bool:
    f = fmt.lower()
    return f.startswith(("cyclonedx", "spdx", "syft-json", "github"))


# ---------------------------------------------------------------------------
# Command handlers (run: steps)
# ---------------------------------------------------------------------------
def _syft(args: List[str], redirect: Optional[str]) -> List[Hit]:
    pos = positionals(args, {"-o", "--output", "-c", "--config", "--file", "-s", "--scope", "-q", "--select-catalogers",
                             "--platform", "--name", "-t", "--template", "--source-name", "--source-version"})
    sub = pos[0] if pos else ""
    if sub in {"version", "login", "config", "completion", "cataloger", "help", "attest"}:
        return []
    hits: List[Hit] = []
    outs = get_flag(args, ["-o", "--output"])
    if sub == "convert":
        if len(pos) > 1:
            hits.append(("consume", pos[1], "syft convert", False))
    for v in outs:
        if "=" in v:
            fmt, path = v.split("=", 1)
            if sbom_format(fmt):
                hits.append(("generate", path, "syft", False))
        elif sbom_format(v) and redirect:
            hits.append(("generate", redirect, "syft", False))
    for v in get_flag(args, ["--file"]):
        hits.append(("generate", v, "syft", False))
    if not outs and redirect:
        pass  # default output is a table, not an SBOM
    return hits


def _grype(args: List[str], redirect: Optional[str]) -> List[Hit]:
    value_flags = {"-o", "--output", "-c", "--config", "--fail-on", "-f", "--scope", "-s", "--file", "--name",
                   "--platform", "-t", "--template", "--distro", "--exclude", "--vex", "--ignore-states"}
    hits: List[Hit] = []
    for p in positionals(args, value_flags):
        if p.startswith("sbom:"):
            hits.append(("consume", p[5:], "grype", False))
        elif "://" not in p and not re.match(r"^(dir|docker|registry|oci-dir|oci-archive|podman|docker-archive|singularity|file):", p) \
                and sbom_like(p):
            hits.append(("consume", p, "grype", False))
    return hits


def _trivy(args: List[str], redirect: Optional[str]) -> List[Hit]:
    value_flags = {"-f", "--format", "-o", "--output", "--severity", "-s", "--scanners", "--exit-code", "--cache-dir",
                   "-c", "--config", "--timeout", "--input", "--template", "-t", "--ignorefile", "--skip-dirs",
                   "--skip-files", "--pkg-types", "--vuln-type", "--db-repository"}
    pos = positionals(args, value_flags)
    sub = pos[0] if pos else ""
    hits: List[Hit] = []
    if sub == "sbom" and len(pos) > 1:
        hits.append(("consume", pos[-1], "trivy sbom", False))
    elif sub in {"fs", "filesystem", "image", "repo", "repository", "rootfs", "vm", "k8s", "kubernetes", "config"}:
        fmts = get_flag(args, ["-f", "--format"])
        if fmts and sbom_format(fmts[-1]):
            outs = get_flag(args, ["-o", "--output"])
            if outs:
                hits.append(("generate", outs[-1], "trivy", False))
            elif redirect:
                hits.append(("generate", redirect, "trivy", False))
    elif sub == "convert" and len(pos) > 1:
        hits.append(("consume", pos[-1], "trivy convert", False))
        fmts = get_flag(args, ["-f", "--format"])
        outs = get_flag(args, ["-o", "--output"])
        if fmts and sbom_format(fmts[-1]) and outs:
            hits.append(("generate", outs[-1], "trivy convert", False))
    return hits


def _cdxgen(args: List[str], redirect: Optional[str]) -> List[Hit]:
    outs = get_flag(args, ["-o", "--output"])
    return [("generate", outs[-1] if outs else "bom.json", "cdxgen", False)]


def _explicit_output(tool: str, flags: List[str]) -> Callable[[List[str], Optional[str]], List[Hit]]:
    def handler(args: List[str], redirect: Optional[str]) -> List[Hit]:
        outs = get_flag(args, flags)
        if outs:
            return [("generate", outs[-1], tool, False)]
        if redirect:
            return [("generate", redirect, tool, False)]
        return []
    return handler


def _cyclonedx_cli(args: List[str], redirect: Optional[str]) -> List[Hit]:
    pos = positionals(args, {"--input-file", "--output-file", "--input-format", "--output-format", "--input-version",
                             "--output-version"})
    sub = pos[0] if pos else ""
    hits: List[Hit] = []
    if sub in {"validate", "analyze", "convert", "diff", "merge", "sign", "verify"}:
        for v in get_flag(args, ["--input-file"]):
            hits.append(("consume", v, "cyclonedx-cli", False))
        if "--input-files" in args:
            i = args.index("--input-files") + 1
            while i < len(args) and not args[i].startswith("-"):
                hits.append(("consume", args[i], "cyclonedx-cli", False))
                i += 1
        for v in get_flag(args, ["--output-file"]):
            hits.append(("generate", v, "cyclonedx-cli", False))
    return hits


def _sbom_tool(args: List[str], redirect: Optional[str]) -> List[Hit]:
    pos = positionals(args, {"-b", "-bc", "-pn", "-pv", "-ps", "-m", "-nsb", "-V", "-D", "-pm", "-cd", "-li", "-ep"})
    if pos and pos[0] == "generate":
        root = (get_flag(args, ["-m", "--ManifestDirPath"]) or get_flag(args, ["-b", "--BuildDropPath"]) or [""])[-1]
        if root:
            return [("generate", f"{root}/_manifest/spdx_2.2/manifest.spdx.json", "sbom-tool", False)]
    return []


def _bom(args: List[str], redirect: Optional[str]) -> List[Hit]:
    pos = positionals(args, {"-o", "--output", "-d", "--dirs", "--image", "-i", "--format", "-f", "-n", "--namespace"})
    if pos and pos[0] == "generate":
        return _explicit_output("bom", ["-o", "--output"])(args, redirect)
    return []


def _docker(args: List[str], redirect: Optional[str]) -> List[Hit]:
    pos = positionals(args, {"--format", "-o", "--output", "--platform"})
    if pos and pos[0] == "sbom":
        return _explicit_output("docker sbom", ["-o", "--output"])(args, redirect)
    return []


def _npm(args: List[str], redirect: Optional[str]) -> List[Hit]:
    pos = positionals(args, {"--sbom-format", "--sbom-type", "-w", "--workspace"})
    if pos and pos[0] == "sbom" and redirect:
        return [("generate", redirect, "npm sbom", False)]
    return []


def _maven(args: List[str], redirect: Optional[str]) -> List[Hit]:
    if any("cyclonedx" in a.lower() for a in args):
        return [("generate", "target/bom.json", "cyclonedx-maven-plugin", False),
                ("generate", "target/bom.xml", "cyclonedx-maven-plugin", False)]
    return []


def _gradle(args: List[str], redirect: Optional[str]) -> List[Hit]:
    if any(a == "cyclonedxBom" or a.endswith(":cyclonedxBom") for a in args):
        return [("generate", "build/reports/bom.json", "cyclonedx-gradle-plugin", False),
                ("generate", "build/reports/bom.xml", "cyclonedx-gradle-plugin", False)]
    return []


def _pip_audit(args: List[str], redirect: Optional[str]) -> List[Hit]:
    fmts = get_flag(args, ["-f", "--format"])
    if fmts and fmts[-1].lower().startswith("cyclonedx"):
        return _explicit_output("pip-audit", ["-o", "--output"])(args, redirect)
    return []


def _osv(args: List[str], redirect: Optional[str]) -> List[Hit]:
    return [("consume", v, "osv-scanner", False) for v in get_flag(args, ["--sbom", "-sbom"])]


def _last_positional(tool: str, subs: set, value_flags: set) -> Callable[[List[str], Optional[str]], List[Hit]]:
    def handler(args: List[str], redirect: Optional[str]) -> List[Hit]:
        pos = positionals(args, value_flags)
        if len(pos) >= 2 and pos[0] in subs:
            return [("consume", pos[-1], tool, False)]
        return []
    return handler


def _sbom_utility(args: List[str], redirect: Optional[str]) -> List[Hit]:
    return [("consume", v, "sbom-utility", False) for v in get_flag(args, ["-i", "--input-file"])]


def _cosign(args: List[str], redirect: Optional[str]) -> List[Hit]:
    pos = positionals(args, {"--predicate", "--type", "--key", "--yes", "--certificate", "--output-signature",
                             "--output-certificate", "--oidc-issuer", "--bundle"})
    if not pos or pos[0] not in {"attest", "attest-blob"}:
        return []
    types = get_flag(args, ["--type"])
    hits = []
    for v in get_flag(args, ["--predicate"]):
        if (types and types[-1].lower().startswith(("cyclonedx", "spdx"))) or sbom_like(v):
            hits.append(("consume", v, "cosign attest", False))
    return hits


def _curl(args: List[str], redirect: Optional[str]) -> List[Hit]:
    hits: List[Hit] = []
    for v in get_flag(args, ["-F", "--form"]):
        m = re.match(r"^(\w*bom\w*)=@(.+?)(;.*)?$", v, re.I)
        if m:
            hits.append(("consume", m.group(2).strip("\"'"), "curl upload", False))
    if any("/api/v1/bom" in a for a in args):
        for v in get_flag(args, ["-d", "--data", "--data-binary", "--data-raw"]):
            if v.startswith("@"):
                hits.append(("consume", v[1:], "curl upload", False))
    return hits


def _gh(args: List[str], redirect: Optional[str]) -> List[Hit]:
    pos = positionals(args, {"-t", "--title", "-n", "--notes", "-F", "--notes-file", "--repo", "-R", "--target",
                             "-p", "--pattern", "-D", "--dir", "-O", "--output", "-A", "--archive"})
    if len(pos) >= 2 and pos[0] == "release" and pos[1] == "download":
        # downloading release assets places them in the workspace: acts as a producer
        d = (get_flag(args, ["-D", "--dir"]) or [""])[0]
        hits: List[Hit] = []
        for f in get_flag(args, ["-O", "--output"]) + get_flag(args, ["-p", "--pattern"]):
            if sbom_like(f):
                hits.append(("generate", (d.rstrip("/") + "/" if d else "") + f, "gh release download", False))
        return hits
    if len(pos) >= 4 and pos[0] == "release" and pos[1] in {"upload", "create"}:
        return [("consume", f.split("#")[0], "gh release", False) for f in pos[3:] if sbom_like(f.split("#")[0])]
    return []


def _cp(args: List[str], redirect: Optional[str]) -> List[Hit]:
    pos = positionals(args, {"-t", "--target-directory"})
    if len(pos) == 2:
        return [("derive", pos[0] + "\0" + pos[1], "cp/mv", False)]
    return []


COMMAND_HANDLERS: Dict[str, Callable[[List[str], Optional[str]], List[Hit]]] = {
    "syft": _syft, "grype": _grype, "trivy": _trivy, "cdxgen": _cdxgen,
    "cyclonedx-py": _explicit_output("cyclonedx-py", ["-o", "--outfile", "--output-file", "--output"]),
    "cyclonedx-npm": _explicit_output("cyclonedx-npm", ["-o", "--output-file", "--output"]),
    "cyclonedx-bom": _explicit_output("cyclonedx-bom", ["-o", "--output", "--output-file"]),
    "cyclonedx-gomod": _explicit_output("cyclonedx-gomod", ["-output", "--output", "-o"]),
    "cyclonedx": _cyclonedx_cli, "sbom-tool": _sbom_tool, "bom": _bom, "docker": _docker, "npm": _npm,
    "mvn": _maven, "mvnw": _maven, "gradle": _gradle, "gradlew": _gradle,
    "pip-audit": _pip_audit, "osv-scanner": _osv,
    "bomber": _last_positional("bomber", {"scan"}, {"--output", "--ignore-file", "--provider", "--token"}),
    "sbomqs": _last_positional("sbomqs", {"score", "compliance", "list"}, {"--category", "--feature", "--reportFormat",
                                                                           "--basic", "--json", "--spdx", "--cdx"}),
    "sbom-utility": _sbom_utility, "cosign": _cosign, "curl": _curl, "gh": _gh, "cp": _cp, "mv": _cp,
}

# Commands that may create SBOM files in ways we cannot see (scripts, build tools, release tools)
OPAQUE_COMMANDS = {"make", "just", "task", "tox", "nox", "mage", "goreleaser", "bash", "sh", "zsh", "python",
                   "python3", "py", "node", "ruby", "pwsh", "powershell", "perl", "yarn", "pnpm", "bun", "cargo",
                   "dotnet", "go", "ant", "sbt", "bazel", "bazelisk", "earthly", "dagger", "nix", "invoke", "pdm", "poetry", "uv", "hatch"}
OPAQUE_ACTIONS = ("goreleaser/goreleaser-action", "docker/bake-action", "./")

# ---------------------------------------------------------------------------
# Action handlers (uses: steps).  Each returns hits using the step's `with:` values.
# ---------------------------------------------------------------------------


def _anchore_sbom(w: Dict[str, str]) -> List[Hit]:
    if w.get("output-file"):
        return [("generate", w["output-file"], "anchore/sbom-action", False)]
    return [("generate", "", "anchore/sbom-action", True)]


def _anchore_scan(w: Dict[str, str]) -> List[Hit]:
    return [("consume", w["sbom"], "anchore/scan-action", False)] if w.get("sbom") else []


def _trivy_action(w: Dict[str, str]) -> List[Hit]:
    if w.get("scan-type", "").strip().lower() == "sbom":
        ref = w.get("scan-ref") or w.get("input")
        return [("consume", ref, "aquasecurity/trivy-action", False)] if ref else []
    fmt = w.get("format", "")
    if fmt and sbom_format(fmt):
        if w.get("output"):
            return [("generate", w["output"], "aquasecurity/trivy-action", False)]
        return [("generate", "", "aquasecurity/trivy-action", True)]
    return []


def _cyclonedx_action(w: Dict[str, str]) -> List[Hit]:
    out = w.get("output") or w.get("out")
    return [("generate", out, "CycloneDX action", False)] if out else [("generate", "", "CycloneDX action", True)]


def _spdx_submit(w: Dict[str, str]) -> List[Hit]:
    if w.get("filePath"):
        pat = w.get("filePattern", "*")
        return [("consume", w["filePath"].rstrip("/") + "/" + pat, "spdx-dependency-submission-action", False)]
    return []


def _attest_sbom(w: Dict[str, str]) -> List[Hit]:
    return [("consume", w["sbom-path"], "actions/attest-sbom", False)] if w.get("sbom-path") else []


def _gh_release_action(w: Dict[str, str]) -> List[Hit]:
    hits: List[Hit] = []
    for line in re.split(r"[\n,]", w.get("files", "")):
        line = line.strip()
        if line and sbom_like(line):
            hits.append(("consume", line, "action-gh-release", False))
    return hits


ACTION_HANDLERS: Dict[str, Callable[[Dict[str, str]], List[Hit]]] = {
    "anchore/sbom-action": _anchore_sbom,
    "anchore/scan-action": _anchore_scan,
    "aquasecurity/trivy-action": _trivy_action,
    "cyclonedx/gh-node-module-generate-sbom": _cyclonedx_action,
    "cyclonedx/gh-python-generate-sbom": _cyclonedx_action,
    "cyclonedx/gh-dotnet-generate-sbom": _cyclonedx_action,
    "cyclonedx/gh-gomod-generate-sbom": _cyclonedx_action,
    "advanced-security/spdx-dependency-submission-action": _spdx_submit,
    "actions/attest-sbom": _attest_sbom,
    "softprops/action-gh-release": _gh_release_action,
}
