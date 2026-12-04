"""Module 3 - Path normaliser.

Turns the raw path strings found in workflows into comparable values:
  * expands ${{ env.X }}, $X, ${X}, ${X:-default} when the value is known,
  * maps the workspace variables (github.workspace, $GITHUB_WORKSPACE) to the workspace root,
  * joins relative paths with the step's working-directory,
  * cleans "./", "..", duplicate slashes,
  * flags paths that still contain something unresolvable ("dynamic").

Two dynamic strings that are textually identical are still treated as equal by the engine,
but a difference involving a dynamic path is never reported as a definite error.
"""
from __future__ import annotations

import posixpath
import re
from typing import Dict, Optional

from .model import PathRef

EXPR_RE = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
BRACE_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}")
PLAIN_VAR_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")

WS, TEMP = "<WS>", "<TEMP>"
WORKSPACE_VARS = {"GITHUB_WORKSPACE": WS, "RUNNER_TEMP": TEMP}
WORKSPACE_EXPR = {"github.workspace": WS, "runner.temp": TEMP}


def _lookup(name: str, env: Dict[str, str], local: Dict[str, str]) -> Optional[str]:
    if name in local:
        return local[name]
    if name in env:
        return env[name]
    return WORKSPACE_VARS.get(name)


def expand(value: str, env: Dict[str, str], local: Optional[Dict[str, str]] = None, depth: int = 6) -> str:
    """Expand variables as far as they are statically known."""
    local = local or {}

    def expr(m: re.Match) -> str:
        e = m.group(1)
        if e in WORKSPACE_EXPR:
            return WORKSPACE_EXPR[e]
        if e.startswith("env.") and e[4:] in env:
            return env[e[4:]]
        return m.group(0)

    def brace(m: re.Match) -> str:
        v = _lookup(m.group(1), env, local)
        if v is None or v == "":
            return m.group(2) if m.group(2) is not None else m.group(0)
        return v

    def plain(m: re.Match) -> str:
        v = _lookup(m.group(1), env, local)
        return v if v is not None else m.group(0)

    for _ in range(depth):
        new = PLAIN_VAR_RE.sub(plain, BRACE_VAR_RE.sub(brace, EXPR_RE.sub(expr, value)))
        if new == value:
            break
        value = new
    return value


def is_dynamic(value: str) -> bool:
    return "${{" in value or "$(" in value or "`" in value or bool(PLAIN_VAR_RE.search(value)) \
        or bool(BRACE_VAR_RE.search(value))


def _strip_quotes(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1]
    return s


def _clean(path: str) -> str:
    """Normalise a workspace-relative or absolute path without touching trailing slash meaning."""
    trailing = path.endswith("/") and len(path) > 1
    path = path.replace("\\", "/")
    out = posixpath.normpath(path) if path else ""
    if out == ".":
        out = ""
    if trailing and out and not out.endswith("/"):
        out += "/"
    return out


def normalize_wd(wd: Optional[str], env: Dict[str, str], local: Optional[Dict[str, str]] = None) -> PathRef:
    if not wd:
        return PathRef(raw="", norm="", dynamic=False)
    raw = _strip_quotes(wd)
    s = expand(raw, env, local)
    dyn = is_dynamic(s)
    if s.startswith(WS):
        s = s[len(WS):].lstrip("/")
    s = _clean(s.lstrip("./") if s.startswith("./") else s)
    return PathRef(raw=raw, norm=s.rstrip("/"), dynamic=dyn)


def normalize(raw: str, env: Dict[str, str], wd: Optional[str] = None,
              local: Optional[Dict[str, str]] = None) -> PathRef:
    """Normalise one path as seen by a step running in `wd`."""
    raw = _strip_quotes(raw)
    s = expand(raw, env, local)
    dyn = is_dynamic(s)
    wdref = normalize_wd(wd, env, local)
    dyn = dyn or wdref.dynamic

    if s.startswith(WS):
        s = s[len(WS):].lstrip("/")
        norm = _clean(s)
    elif s.startswith(TEMP) or s.startswith("/") or s.startswith("~"):
        norm = _clean(s) if not s.startswith("~") else s
    else:
        if wdref.norm and not wdref.norm.startswith(("/", "<")):
            s = wdref.norm + "/" + s
        elif wdref.norm:
            s = wdref.norm + "/" + s
        norm = _clean(s)
    return PathRef(raw=raw, norm=norm, dynamic=dyn, working_directory=wdref.norm)


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------
GLOB_CHARS = set("*?[")


def has_glob(p: str) -> bool:
    return any(c in p for c in GLOB_CHARS)


def glob_to_regex(pattern: str) -> "re.Pattern[str]":
    i, out = 0, []
    while i < len(pattern):
        c = pattern[i]
        if c == "*":
            if pattern[i:i + 3] == "**/":
                out.append("(?:.*/)?")
                i += 3
                continue
            if pattern[i:i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = pattern.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
            else:
                out.append("[" + pattern[i + 1:j].replace("\\", "\\\\") + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def glob_match(pattern: str, path: str) -> bool:
    return bool(glob_to_regex(pattern).match(path))


def paths_match(a: PathRef, b: PathRef) -> bool:
    """True if the two paths certainly refer to the same file (or one contains the other)."""
    x, y = a.norm, b.norm
    if not x or not y:
        return False
    if x == y or x.rstrip("/") == y.rstrip("/"):
        return True
    if has_glob(x) and glob_match(x, y):
        return True
    if has_glob(y) and glob_match(y, x):
        return True
    xs, ys = x.rstrip("/"), y.rstrip("/")
    # one is a directory that contains the other
    if (x.endswith("/") or not posixpath.splitext(xs)[1]) and ys.startswith(xs + "/"):
        return True
    if (y.endswith("/") or not posixpath.splitext(ys)[1]) and xs.startswith(ys + "/"):
        return True
    return False


def basename(p: str) -> str:
    return posixpath.basename(p.rstrip("/"))
