"""Shell command analysis: turn one command string into the simple commands it would run.

A hook that only greps the raw string misses `echo ok && vercel deploy --prod`
and flags `echo "--prod"`. This module splits on unquoted operators, pulls out
`$(...)` and backtick substitutions, unwraps `sudo`/`env`/`timeout`-style
prefixes, and recurses into `bash -c "..."` and `eval`, so rules can look at
real argv lists.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field

MAX_DEPTH = 4
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
# wrapper -> number of leading positional args it consumes before the real command
WRAPPERS = {"sudo": 0, "doas": 0, "env": 0, "command": 0, "nohup": 0, "time": 0, "exec": 0,
            "builtin": 0, "stdbuf": 0, "nice": 0, "ionice": 0, "timeout": 1, "xargs": 0}
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


@dataclass
class Cmd:
    argv: list[str]
    sep: str = ""            # operator that preceded this command: '', '|', '&&', '||', ';', '&'
    sudo: bool = False
    redirects: list[str] = field(default_factory=list)  # file targets of > and >>


class Unparseable(Exception):
    pass


def _split(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Split on unquoted operators. Returns ([(segment, preceding_sep)], substitutions)."""
    segs: list[tuple[str, str]] = []
    subs: list[str] = []
    buf: list[str] = []
    sep = ""
    quote = None
    i, n = 0, len(text)

    def flush(next_sep: str) -> None:
        nonlocal buf, sep
        segs.append(("".join(buf), sep))
        buf, sep = [], next_sep

    def grab(start: int, close: str, opener: str | None) -> int:
        """Collect a substitution body starting at `start`; returns index after the closer."""
        depth, j = 1, start
        while j < n:
            if opener and text.startswith(opener, j):
                depth += 1
            elif text[j] == close:
                depth -= 1
                if depth == 0:
                    subs.append(text[start:j])
                    return j + 1
            j += 1
        raise Unparseable("unterminated substitution")

    while i < n:
        ch = text[i]
        if quote == "'":
            buf.append(ch)
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if text[i + 1] == "\n":
                buf.append(" ")
            else:
                buf.append(text[i:i + 2])
            i += 2
            continue
        if text.startswith("$(", i):
            i = grab(i + 2, ")", "$(")
            buf.append(" __SUBST__ ")
            continue
        if ch == "`":
            i = grab(i + 1, "`", None)
            buf.append(" __SUBST__ ")
            continue
        if quote == '"':
            buf.append(ch)
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        two = text[i:i + 2]
        if two in ("&&", "||"):
            flush(two); i += 2; continue
        if ch in ";|\n":
            flush("|" if ch == "|" else ";"); i += 1; continue
        if ch == "&":
            prev = text[i - 1] if i else ""
            nxt = text[i + 1] if i + 1 < n else ""
            if prev in "<>" or nxt == ">":   # 2>&1, &>file: part of a redirect
                buf.append(ch); i += 1; continue
            flush("&"); i += 1; continue
        buf.append(ch)
        i += 1
    if quote:
        raise Unparseable("unterminated quote")
    flush("")
    return [(s, p) for s, p in segs if s.strip()], subs


RUNNERS = {"npx", "bunx", "pnpx"}
RUNNER_SUBCOMMANDS = {("pnpm", "dlx"), ("yarn", "dlx"), ("npm", "exec"), ("pnpm", "exec"), ("bun", "x")}


def _drop_runner(words: list[str]) -> list[str] | None:
    """npx/pnpm dlx/npm exec: drop the runner and its options so the tool it runs is visible."""
    name = os.path.basename(words[0])
    if name in RUNNERS:
        rest = words[1:]
    elif len(words) > 1 and (name, words[1]) in RUNNER_SUBCOMMANDS:
        rest = words[2:]
    else:
        return None
    while rest and rest[0].startswith("-"):
        flag = rest[0]
        rest = rest[1:]
        if flag in ("-p", "--package", "-c", "--call") and rest:
            rest = rest[1:]
        if flag == "--":
            break
    return rest


def _unwrap(words: list[str]) -> tuple[list[str], bool]:
    sudo = False
    while words:
        while words and _ENV_ASSIGN.match(words[0]):
            words = words[1:]
        if not words:
            break
        dropped = _drop_runner(words)
        if dropped is not None:
            words = dropped
            continue
        name = os.path.basename(words[0])
        if name not in WRAPPERS:
            break
        if name in ("sudo", "doas"):
            sudo = True
        arity = WRAPPERS[name]
        words = words[1:]
        # drop the wrapper's own options (and the value of -n for nice, -u/-g for sudo)
        while words and words[0].startswith("-"):
            flag = words[0]
            words = words[1:]
            if flag in ("-n", "-u", "-g", "-C", "-p", "-s", "-i", "-I") and words and name in ("nice", "sudo", "doas", "ionice", "xargs"):
                words = words[1:]
        while words and _ENV_ASSIGN.match(words[0]):
            words = words[1:]
        for _ in range(arity):
            if words:
                words = words[1:]
    return words, sudo


def _redirects(words: list[str]) -> tuple[list[str], list[str]]:
    """Separate `> file` / `>> file` / `>file` from the argv. Returns (argv, targets)."""
    out, targets, i = [], [], 0
    while i < len(words):
        w = words[i]
        m = re.match(r"^\d*(>>?|&>>?)(.*)$", w)
        if m and not w.startswith(">&") and "=" not in w.split(">")[0]:
            target = m.group(2) or (words[i + 1] if i + 1 < len(words) else "")
            if m.group(2) == "" and i + 1 < len(words):
                i += 1
            if target and not target.startswith("&"):
                targets.append(target)
        else:
            out.append(w)
        i += 1
    return out, targets


def parse(command: str, depth: int = 0) -> list[Cmd]:
    """All simple commands `command` would run, including nested ones. Raises Unparseable."""
    if depth > MAX_DEPTH:
        raise Unparseable("nesting too deep")
    segs, subs = _split(command)
    cmds: list[Cmd] = []
    for text, sep in segs:
        try:
            words = shlex.split(text, posix=True)
        except ValueError as e:
            raise Unparseable(str(e)) from e
        words, targets = _redirects(words)
        if words and os.path.basename(words[0]) == "env" and len(words) == 1:
            cmds.append(Cmd(["env"], sep))   # a bare `env` dumps the environment
            continue
        words, sudo = _unwrap(words)
        if not words:
            continue
        name = os.path.basename(words[0])
        # bash -c "..." / sh -lc "..." / eval "..."
        if name in SHELLS:
            for k, w in enumerate(words[1:], 1):
                if re.match(r"^-[a-zA-Z]*c[a-zA-Z]*$", w) and k + 1 < len(words):
                    cmds.extend(parse(words[k + 1], depth + 1))
                    break
        elif name == "eval":
            cmds.extend(parse(" ".join(words[1:]), depth + 1))
        cmds.append(Cmd(words, sep, sudo, targets))
    for inner in subs:
        cmds.extend(parse(inner, depth + 1))
    return cmds
