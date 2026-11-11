"""Entry point: a Claude Code PreToolUse hook.

Claude Code runs this before a tool call and passes the call as JSON on stdin.
We answer with JSON on stdout (always exit 0):

    {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                            "permissionDecision": "deny" | "ask",
                            "permissionDecisionReason": "..."}}

No output means "no objection": normal permission handling continues.
If the guard itself errors, it fails toward the human ("ask"), never silently open.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time

if __package__:
    from . import rules as R
    from .shell import Unparseable, parse
else:   # run by file path, which is how a hook command invokes it: there is no parent package yet
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from ccguard import rules as R
    from ccguard.shell import Unparseable, parse

FILE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}


def _ctx(payload: dict) -> dict:
    cfg = {}
    path = os.environ.get("CCGUARD_CONFIG")
    if path and os.path.exists(path):
        with open(path) as f:
            cfg = json.load(f)
    return cfg


def _worse(cur: R.Decision, new) -> R.Decision:
    return new if new is not None and new.stronger_than(cur) else cur


def decide_bash(command: str, cwd, ctx) -> R.Decision:
    try:
        cmds = parse(command)
    except Unparseable as e:
        return R.Decision(R.ASK, f"could not safely parse this command ({e}); a human should look", "unparseable")
    best = R.Decision(R.ALLOW)
    best = _worse(best, R.check_pipelines(cmds))
    if re.search(r"(?:^|[\s;&|(])(?:sh|bash|zsh|source|\.)\s+<\(\s*(?:curl|wget)\b", command):   # bash <(curl ...)
        best = _worse(best, R.Decision(R.DENY, "running a script straight from the network via process substitution", "pipe-to-shell"))
    for c in cmds:
        for rule in R.BASH_RULES:
            best = _worse(best, rule(c, ctx))
        for target in c.redirects:   # `echo x > .env`
            best = _worse(best, R.path_decision(target, cwd, ctx))
        name = os.path.basename(c.argv[0])
        if name in ("tee", "cp", "mv", "ln", "install", "touch", "truncate"):
            for t in [a for a in c.argv[1:] if not a.startswith("-")][-2:] if name in ("cp", "mv", "ln", "install") else [a for a in c.argv[1:] if not a.startswith("-")]:
                best = _worse(best, R.path_decision(t, cwd, ctx))
        if name in ("sed", "perl") and any(re.match(r"^-[a-zA-Z]*i", a) for a in c.argv[1:]):
            for t in [a for a in c.argv[1:] if not a.startswith("-")][1:]:
                best = _worse(best, R.path_decision(t, cwd, ctx))
        if name == "dd":
            for a in c.argv[1:]:
                if a.startswith("of="):
                    best = _worse(best, R.path_decision(a[3:], cwd, ctx))
    best = _worse(best, R.content_secret(command))
    return best


def decide(payload: dict) -> R.Decision:
    tool = payload.get("tool_name", "")
    inp = payload.get("tool_input") or {}
    cwd = payload.get("cwd")
    ctx = _ctx(payload)
    disabled = set(ctx.get("disable", []))
    if tool == "Bash":
        d = decide_bash(inp.get("command", ""), cwd, ctx)
    elif tool in FILE_TOOLS:
        d = R.Decision(R.ALLOW)
        path = inp.get("file_path") or inp.get("notebook_path") or ""
        if path:
            d = _worse(d, R.path_decision(path, cwd, ctx))
        texts = [inp.get("content"), inp.get("new_string"), inp.get("new_source")]
        texts += [e.get("new_string") for e in inp.get("edits", []) if isinstance(e, dict)]
        for t in texts:
            if isinstance(t, str):
                d = _worse(d, R.content_secret(t))
    else:
        d = R.mcp_decision(tool, ctx) or R.Decision(R.ALLOW)
    if d.rule in disabled:
        return R.Decision(R.ALLOW)
    return d


def _redact(text: str) -> str:
    return R.SECRET_VALUE.sub("[redacted-secret]", text)[:160]


def audit(payload: dict, d: R.Decision) -> None:
    log = os.environ.get("CCGUARD_LOG")
    if not log or d.action == R.ALLOW:
        return
    inp = payload.get("tool_input") or {}
    subject = inp.get("command") or inp.get("file_path") or payload.get("tool_name", "")
    rec = {"ts": round(time.time(), 3), "tool": payload.get("tool_name"), "action": d.action, "rule": d.rule,
           "subject": _redact(str(subject))}
    with open(log, "a") as f:
        f.write(json.dumps(rec) + "\n")


def main(stdin=None, stdout=None) -> int:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    try:
        payload = json.load(stdin)
        d = decide(payload)
        audit(payload, d)
    except Exception as e:  # fail toward the human, never silently open
        d = R.Decision(R.ASK, f"ccguard error ({type(e).__name__}); asking a human to review this call", "guard-error")
    if d.action != R.ALLOW:
        stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": d.action,
                                                        "permissionDecisionReason": f"[ccguard:{d.rule}] {d.reason}"}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
