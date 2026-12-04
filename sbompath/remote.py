"""Scan a GitHub repository directly, with nothing to download by hand.

Accepted forms:  github:owner/repo   github:owner/repo@branch   https://github.com/owner/repo   owner/repo

The workflow files are read from GitHub (API first, then `git` if the API cannot be used) into a temporary folder.
Empty placeholder files are also made for every committed file that looks like an SBOM, so a workflow that reads a
committed SBOM is not reported as missing it.  Nothing in the repository is ever run.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .catalogue import sbom_like

API = os.environ.get("SBOMPATH_GITHUB_API", "https://api.github.com")
RAW = os.environ.get("SBOMPATH_GITHUB_RAW", "https://raw.githubusercontent.com")
MAX_WORKFLOWS = 300
_TARGET = re.compile(r"^(?:github:|https?://(?:www\.)?github\.com/)?([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/tree/([^\s]+?))?(?:@([^\s]+))?/?$")


class RemoteError(Exception):
    """A problem the user can understand and act on. `try_git` says that `git` may still work."""

    def __init__(self, message: str, try_git: bool = False) -> None:
        super().__init__(message)
        self.try_git = try_git


@dataclass
class Target:
    owner: str
    repo: str
    ref: Optional[str] = None

    @property
    def label(self) -> str:
        return f"{self.owner}/{self.repo}" + (f"@{self.ref}" if self.ref else "")


def is_remote(spec: str) -> bool:
    s = spec.strip()
    if s.startswith(("github:", "http://github.com/", "https://github.com/", "https://www.github.com/")):
        return True
    return False


def parse_target(spec: str) -> Target:
    m = _TARGET.match(spec.strip())
    if not m:
        raise RemoteError("Give a GitHub project as owner/name, github:owner/name or its web address.")
    owner, repo, tree_ref, at_ref = m.groups()
    return Target(owner, repo, at_ref or tree_ref)


def _get(url: str, token: Optional[str], accept: str = "application/vnd.github+json", timeout: int = 20) -> bytes:
    headers = {"User-Agent": "sbom-path-guard", "Accept": accept}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
            return r.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise RemoteError("Project not found. If it is private, give an access token that can read it.")
        if exc.code == 401:
            raise RemoteError("GitHub did not accept the access token.")
        if exc.code in (403, 429):
            raise RemoteError("GitHub stopped the request (rate limit). Wait, or give an access token to raise the limit.", try_git=True)
        raise RemoteError(f"GitHub answered with error {exc.code}.", try_git=True)
    except (urllib.error.URLError, OSError):
        raise RemoteError("Could not reach GitHub. Check the internet connection.", try_git=True)


def _api_listing(t: Target, token: Optional[str]) -> Tuple[str, List[str]]:
    """Return (ref used, every file path in the repository)."""
    ref = t.ref
    if not ref:
        info = json.loads(_get(f"{API}/repos/{t.owner}/{t.repo}", token))
        ref = info.get("default_branch") or "HEAD"
    tree = json.loads(_get(f"{API}/repos/{t.owner}/{t.repo}/git/trees/{urllib.parse.quote(ref, safe='')}?recursive=1", token))
    return ref, [e["path"] for e in tree.get("tree", []) if e.get("type") == "blob"]


def _is_workflow(path: str) -> bool:
    return bool(re.match(r"^\.github/workflows/[^/]+\.ya?ml$", path))


def _fetch_api(t: Target, token: Optional[str], dest: str) -> str:
    ref, paths = _api_listing(t, token)
    wfs = [p for p in paths if _is_workflow(p)][:MAX_WORKFLOWS]
    if not wfs:
        raise RemoteError("This project has no workflow files in .github/workflows, so there is nothing to check.")
    for p in wfs:
        if token:
            url = f"{API}/repos/{t.owner}/{t.repo}/contents/{urllib.parse.quote(p)}?ref={urllib.parse.quote(ref, safe='')}"
            data = _get(url, token, accept="application/vnd.github.raw")
        else:
            data = _get(f"{RAW}/{t.owner}/{t.repo}/{urllib.parse.quote(ref, safe='')}/{urllib.parse.quote(p)}", None, accept="*/*")
        _write(dest, p, data)
    _placeholders(dest, paths)
    return ref


def _fetch_git(t: Target, token: Optional[str], dest: str) -> str:
    if not shutil.which("git"):
        raise RemoteError("Could not use the GitHub web service and git is not installed.")
    auth = f"{token}@" if token else ""
    url = f"https://{auth}github.com/{t.owner}/{t.repo}.git"
    tmp = tempfile.mkdtemp(prefix="sbompath-git-")
    try:
        cmd = ["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse"] + (["--branch", t.ref] if t.ref else []) + [url, tmp]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
        if r.returncode:
            raise RemoteError("Could not download the project with git (not found, private, or no access).")
        subprocess.run(["git", "-C", tmp, "sparse-checkout", "set", ".github"], capture_output=True, timeout=60)
        paths = subprocess.run(["git", "-C", tmp, "ls-tree", "-r", "--name-only", "HEAD"], capture_output=True, text=True).stdout.splitlines()
        ref = t.ref or subprocess.run(["git", "-C", tmp, "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True).stdout.strip()
        wfs = [p for p in paths if _is_workflow(p)][:MAX_WORKFLOWS]
        if not wfs:
            raise RemoteError("This project has no workflow files in .github/workflows, so there is nothing to check.")
        for p in wfs:
            with open(os.path.join(tmp, p), "rb") as fh:
                _write(dest, p, fh.read())
        _placeholders(dest, paths)
        return ref
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _write(dest: str, rel: str, data: bytes) -> None:
    full = os.path.join(dest, *rel.split("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "wb") as fh:
        fh.write(data)


def _placeholders(dest: str, paths: List[str]) -> None:
    """Empty stand-ins for committed SBOM-looking files, so 'file exists in the repository' can be answered."""
    for p in paths:
        if not _is_workflow(p) and sbom_like(p):
            full = os.path.join(dest, *p.split("/"))
            if not os.path.exists(full):
                os.makedirs(os.path.dirname(full), exist_ok=True)
                open(full, "wb").close()


def fetch(spec: str, token: Optional[str] = None) -> Tuple[str, Target, str]:
    """Download one project's workflows into a new temporary folder. Returns (folder, target, ref used)."""
    t = parse_target(spec)
    token = token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None
    dest = tempfile.mkdtemp(prefix="sbompath-")
    try:
        try:
            ref = _fetch_api(t, token, dest)
        except RemoteError as api_err:
            if not api_err.try_git:
                raise
            try:
                ref = _fetch_git(t, token, dest)
            except RemoteError as git_err:
                raise RemoteError(f"{api_err} ({git_err})")
        return dest, t, ref
    except Exception:
        shutil.rmtree(dest, ignore_errors=True)
        raise
