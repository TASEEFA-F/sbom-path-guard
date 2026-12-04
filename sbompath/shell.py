"""Lightweight shell-script reader for `run:` blocks.

It does not execute anything. It only splits a script into simple commands, keeps quoting right,
tracks `NAME=value` assignments and `export`, detects stdout redirects (`> file`) and detects
commands whose failure is swallowed (`|| true`, `set +e`).
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

OPERATORS = {";", "&&", "||", "|", "&", "|&", "(", ")", ";;", "&;"}
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.S)
SUBST_RE = re.compile(r"\$\([^()]*\)|`[^`]*`")
MASK_RE = re.compile(r"\|\|\s*(true\b|:|exit\s+0\b|echo\b)")
PREFIXES = {"sudo", "time", "env", "nohup", "command", "exec", "builtin", "then", "do", "else"}


@dataclass
class Statement:
    tokens: List[str]
    redirect: Optional[str] = None       # file receiving stdout, if any
    masked: bool = False                 # failure is ignored
    assigns: Dict[str, str] = field(default_factory=dict)   # leading VAR=value words
    only_assign: bool = False            # statement consisted only of assignments


def _strip_heredocs(script: str) -> str:
    out, lines, i = [], script.splitlines(), 0
    while i < len(lines):
        line = lines[i]
        m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
        out.append(line)
        i += 1
        if m:
            tag = m.group(1)
            while i < len(lines) and lines[i].strip() != tag:
                i += 1
            i += 1
    return "\n".join(out)


def _join_continuations(script: str) -> List[str]:
    return re.sub(r"\\\r?\n", " ", script).splitlines()


def _tokenise(line: str) -> List[str]:
    # protect GitHub expressions and command substitutions from the tokenizer
    store: List[str] = []

    def keep(m: re.Match) -> str:
        store.append(m.group(0))
        return f"__KEEP{len(store) - 1}__"

    safe = SUBST_RE.sub(keep, EXPR_RE.sub(keep, line))
    lex = shlex.shlex(safe, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = "#"
    try:
        toks = list(lex)
    except ValueError:
        toks = safe.split()
    return [re.sub(r"__KEEP(\d+)__", lambda m: store[int(m.group(1))], t) for t in toks]


def parse_script(script: str) -> List[Statement]:
    statements: List[Statement] = []
    errexit_off = False
    for line in _join_continuations(_strip_heredocs(script)):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^set\s+(\+e|\+o\s+errexit)\b", stripped):
            errexit_off = True
        line_masked = bool(MASK_RE.search(stripped))
        toks = _tokenise(stripped)
        cur: List[str] = []
        redirect: Optional[str] = None
        line_stmts: List[Statement] = []

        def flush(after_or: bool = False) -> None:
            nonlocal cur, redirect
            if cur or redirect:
                assigns: Dict[str, str] = {}
                body = list(cur)
                while body and ASSIGN_RE.match(body[0]):
                    k, v = body.pop(0).split("=", 1)
                    assigns[k] = v
                if body and body[0] == "export" and len(body) > 1 and ASSIGN_RE.match(body[1]):
                    k, v = body[1].split("=", 1)
                    assigns[k] = v
                    body = []
                only = not body
                line_stmts.append(Statement(tokens=body, redirect=redirect, masked=errexit_off,
                                            assigns=assigns, only_assign=only))
            cur, redirect = [], None

        i = 0
        while i < len(toks):
            t = toks[i]
            if t in OPERATORS:
                flush()
            elif t in (">", ">>", ">|"):
                prev = cur[-1] if cur else ""
                if prev == "2":
                    cur.pop()
                    i += 1               # skip stderr target
                else:
                    if prev == "1":
                        cur.pop()
                    if i + 1 < len(toks) and toks[i + 1] not in OPERATORS:
                        redirect = toks[i + 1]
                        i += 1
            elif t in ("&>", "&>>", ">&", "<", "<<", "<<<", "2>&1", ">&2"):
                if t == ">&" and cur and cur[-1] in ("1", "2"):
                    cur.pop()
                if t in ("&>", "&>>", "<", ">&") and i + 1 < len(toks):
                    i += 1
            else:
                cur.append(t)
            i += 1
        flush()
        if line_masked:
            # everything before the first `||` on this line is masked
            for s in line_stmts[:-1] or line_stmts:
                s.masked = True
        statements.extend(line_stmts)
    return statements


def _pkg_name(token: str) -> str:
    """'@cyclonedx/cyclonedx-npm@1.2' -> 'cyclonedx-npm'; './bin/syft' -> 'syft'."""
    name = token.split("/")[-1]
    if "@" in name:
        name = name.split("@")[0]
    return name


def command_of(tokens: List[str]) -> Tuple[str, List[str]]:
    """Return (command-name, args), skipping wrappers such as sudo, npx, pipx run, python -m."""
    t = list(tokens)
    while t and (t[0] in PREFIXES or ASSIGN_RE.match(t[0])):
        t.pop(0)
    if not t:
        return "", []
    head, rest = _pkg_name(t[0]), t[1:]
    if head in ("npx", "bunx", "uvx"):
        while rest and rest[0].startswith("-"):
            rest.pop(0)
        return (_pkg_name(rest[0]), rest[1:]) if rest else ("", [])
    if head in ("pnpm", "yarn") and rest and rest[0] in ("dlx", "exec"):
        rest = rest[1:]
        while rest and rest[0].startswith("-"):
            rest.pop(0)
        return (_pkg_name(rest[0]), rest[1:]) if rest else ("", [])
    if head == "pipx" and rest and rest[0] == "run":
        rest = rest[1:]
        while rest and rest[0].startswith("-"):
            rest.pop(0)
        return (_pkg_name(rest[0]), rest[1:]) if rest else ("", [])
    if head in ("python", "python3", "py") and len(rest) >= 2 and rest[0] == "-m":
        return rest[1].replace("_", "-"), rest[2:]
    return head, rest


# ---------------------------------------------------------------------------
# Argument helpers used by tool handlers
# ---------------------------------------------------------------------------
def get_flag(args: List[str], names: List[str]) -> List[str]:
    """All values given to any of `names` (supports `--f v`, `--f=v`, `-f v`)."""
    vals: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        for n in names:
            if a == n and i + 1 < len(args):
                vals.append(args[i + 1])
                i += 1
                break
            if a.startswith(n + "="):
                vals.append(a[len(n) + 1:])
                break
        i += 1
    return vals


def positionals(args: List[str], value_flags: Optional[set] = None) -> List[str]:
    value_flags = value_flags or set()
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("-") and a != "-":
            if a in value_flags:
                skip = True
            continue
        out.append(a)
    return out
