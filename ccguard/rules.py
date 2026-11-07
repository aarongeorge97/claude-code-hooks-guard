"""The rules. Each returns None (no opinion) or a Decision.

deny  = block it; the reason is shown to Claude so it can change course.
ask   = hand the decision to the human.
Strongest decision across all rules wins (deny > ask > allow).
"""
from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from urllib.parse import urlparse

from .shell import Cmd, SHELLS

DENY, ASK, ALLOW = "deny", "ask", "allow"
_RANK = {ALLOW: 0, ASK: 1, DENY: 2}


@dataclass(frozen=True)
class Decision:
    action: str
    reason: str = ""
    rule: str = ""

    def stronger_than(self, other: "Decision") -> bool:
        return _RANK[self.action] > _RANK[other.action]


NO_OPINION = None


def _flags(argv: list[str]) -> set[str]:
    out: set[str] = set()
    for a in argv[1:]:
        if a.startswith("--"):
            out.add(a.split("=", 1)[0])
        elif a.startswith("-") and len(a) > 1 and not a[1].isdigit():
            out.update("-" + c for c in a[1:])
    return out


def _positional(argv: list[str]) -> list[str]:
    return [a for a in argv[1:] if not a.startswith("-")]


# ------------------------------------------------------------------ bash rules
DANGEROUS_RM_TARGETS = {"/", "/*", "~", "~/", "~/*", "$HOME", "$HOME/", "$HOME/*", "${HOME}", ".", "./", "..", "../", "*", "./*"}


def rm_rf_root(c: Cmd, ctx):
    if os.path.basename(c.argv[0]) != "rm":
        return NO_OPINION
    f = _flags(c.argv)
    if not ({"-r", "-R", "--recursive"} & f):
        return NO_OPINION
    for t in _positional(c.argv):
        top_level = re.fullmatch(r"/[^/]+/?", t) is not None   # /usr, /etc, /Users ...
        if t in DANGEROUS_RM_TARGETS or top_level:
            return Decision(DENY, f"recursive delete of '{t}' could destroy the machine or the whole project", "rm-rf-root")
    return NO_OPINION


def find_delete(c: Cmd, ctx):
    if os.path.basename(c.argv[0]) != "find":
        return NO_OPINION
    start = [a for a in c.argv[1:] if not a.startswith("-")][:1]
    rm_exec = "-exec" in c.argv and "rm" in c.argv
    if ("-delete" in c.argv or rm_exec) and start:
        t = start[0]
        if (t in DANGEROUS_RM_TARGETS and t not in (".", "./", "*", "./*")) or re.fullmatch(r"/[^/]+/?", t):
            return Decision(DENY, f"`find {t} -delete` would remove files across the machine", "rm-rf-root")
    return NO_OPINION


INLINE_CODE = re.compile(r"smtplib|sendmail|rmtree|os\.(remove|unlink|system|popen)|subprocess|child_process|execSync|fs\.(rm|unlink)|requests\.post|urlopen|socket|exec\(", re.I)


def inline_code(c: Cmd, ctx):
    """python -c / node -e with side effects: too dynamic to analyse, so ask."""
    name = os.path.basename(c.argv[0])
    if name.startswith(("python", "node", "ruby", "perl", "php")):
        for k, a in enumerate(c.argv[1:-1], 1):
            if a in ("-c", "-e", "-r", "--eval", "-p") and INLINE_CODE.search(c.argv[k + 1]):
                return Decision(ASK, "inline code that deletes files, runs commands or talks to the network", "inline-code")
    if name == "python3" and c.argv[1:3] == ["-m", "smtplib"]:
        return Decision(ASK, "sends mail via smtplib", "inline-code")
    if name == "osascript" and re.search(r"\b(send|Mail|Messages|keystroke|delete)\b", " ".join(c.argv[1:]), re.I):
        return Decision(ASK, "AppleScript that sends messages or drives other apps", "inline-code")
    return NO_OPINION


FETCHERS = {"curl", "wget", "fetch"}
DECODERS = {"base64"}


def check_pipelines(cmds: list[Cmd]):
    """curl ... | sh, wget ... | bash, base64 -d | sh: run whatever the network or a blob says."""
    for i, c in enumerate(cmds):
        if c.sep != "|" or i == 0:
            continue
        name = os.path.basename(c.argv[0])
        if name not in SHELLS | {"python", "python3", "node", "perl", "ruby", "php"}:
            continue
        j = i
        while j > 0 and cmds[j].sep == "|":   # walk back through the whole pipeline (curl | tee x | sh)
            j -= 1
            pname = os.path.basename(cmds[j].argv[0])
            if pname in FETCHERS or (pname in DECODERS and ("-d" in cmds[j].argv or "--decode" in cmds[j].argv)):
                return Decision(DENY, f"piping `{pname}` output into `{name}` runs unreviewed code", "pipe-to-shell")
    return NO_OPINION


def git_rules(c: Cmd, ctx):
    if os.path.basename(c.argv[0]) != "git":
        return NO_OPINION
    argv, i = [c.argv[0]], 1
    while i < len(c.argv):   # drop git's global options so `git -C repo push` is seen as `git push`
        a = c.argv[i]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path") and i + 1 < len(c.argv):
            i += 2
            continue
        if a.startswith(("--git-dir=", "--work-tree=", "--namespace=", "--exec-path=")) or a in ("-p", "--no-pager", "--paginate", "--bare", "--no-replace-objects"):
            i += 1
            continue
        argv.append(a)
        i += 1
    c = Cmd(argv, c.sep, c.sudo, c.redirects)
    args = [a for a in c.argv[1:] if not a.startswith("-")]
    sub = args[0] if args else ""
    f = _flags(c.argv)
    protected = set(ctx.get("protected_branches", ["main", "master", "production", "prod", "release"]))
    if sub == "push":
        if "--force" in f or "-f" in f or any(a.startswith("+") and len(a) > 1 for a in args[1:]):
            return Decision(DENY, "force-push rewrites shared history; ask the human to do it", "git-force-push")
        if "--force-with-lease" in f:
            return Decision(ASK, "force-with-lease push rewrites remote history", "git-force-push")
        if "--delete" in f or "-d" in f:
            return Decision(ASK, "deleting a remote branch", "git-push-delete")
        targets = {a.split(":")[-1].removeprefix("refs/heads/") for a in args[2:]}
        if targets & protected:
            return Decision(ASK, f"pushing directly to a protected branch ({', '.join(sorted(targets & protected))})", "git-push-protected")
    if sub == "reset" and "--hard" in f:
        return Decision(ASK, "`git reset --hard` discards uncommitted work", "git-destructive")
    if sub == "clean" and ({"-f", "--force"} & f):
        return Decision(ASK, "`git clean -f` permanently deletes untracked files", "git-destructive")
    if (sub == "restore" and any(a in (".", ":/") for a in c.argv[2:])) or (sub == "checkout" and c.argv[-1] == "."):
        return Decision(ASK, "discarding all working-tree changes", "git-destructive")
    if sub == "branch" and ("-D" in f):
        return Decision(ASK, "force-deleting a branch", "git-destructive")
    return NO_OPINION


PROD_FLAGS = {"--prod", "--production", "--target=production"}
DEPLOYERS = {"vercel", "netlify", "firebase", "flyctl", "fly", "wrangler", "surge", "now"}
PUBLISHERS = {("npm", "publish"), ("pnpm", "publish"), ("yarn", "publish"), ("twine", "upload"),
              ("cargo", "publish"), ("gem", "push"), ("poetry", "publish"), ("docker", "push")}


def deploy_publish(c: Cmd, ctx):
    name = {"netlify-cli": "netlify", "firebase-tools": "firebase", "wrangler": "wrangler"}.get(os.path.basename(c.argv[0]), os.path.basename(c.argv[0]))
    rest = c.argv[1:]
    if name in DEPLOYERS:
        low = [a.lower() for a in rest]
        if any(a in PROD_FLAGS for a in low) or ("--target" in low and "production" in low):
            return Decision(DENY, f"`{name}` production deploy is blocked; deploy to a preview and let the human promote it", "prod-deploy")
    positional = _positional(c.argv)
    if (name, positional[0] if positional else "") in PUBLISHERS:
        return Decision(ASK, f"`{name} {positional[0]}` publishes publicly and cannot be unpublished cleanly", "publish")
    if name == "terraform" and positional[:1] in (["apply"], ["destroy"]):
        return Decision(ASK, f"terraform {positional[0]} changes real infrastructure", "infra-change")
    if name == "kubectl" and positional[:1] in (["apply"], ["delete"], ["rollout"]):
        return Decision(ASK, f"kubectl {positional[0]} changes a live cluster", "infra-change")
    if name == "gh":
        if positional[:2] == ["repo", "delete"]:
            return Decision(DENY, "deleting a GitHub repository", "gh-destructive")
        if positional[:2] in (["pr", "merge"], ["release", "create"], ["repo", "create"], ["repo", "edit"], ["workflow", "run"]):
            return Decision(ASK, f"`gh {' '.join(positional[:2])}` has effects outside this checkout", "gh-outward")
    return NO_OPINION


MAIL = {"sendmail", "mail", "mailx", "mutt", "msmtp", "swaks", "ssmtp"}
MESSAGING_HOSTS = ("hooks.slack.com", "discord.com", "discordapp.com", "api.telegram.org", "api.twilio.com",
                   "api.sendgrid.com", "api.mailgun.net", "api.postmarkapp.com", "graph.facebook.com", "slack.com", "api.pushover.net")


def outbound_message(c: Cmd, ctx):
    name = os.path.basename(c.argv[0])
    if name in MAIL:
        return Decision(DENY, f"`{name}` sends email; Claude may only draft, a human sends", "outbound-message")
    if name in ("curl", "wget", "http", "https", "xh"):
        f = _flags(c.argv)
        hosts = []
        for a in c.argv[1:]:
            if "://" in a or re.match(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:\d+)?(/|$)", a):   # a URL or a bare domain, not a data argument
                u = urlparse(a if "://" in a else "//" + a)
                if u.hostname:
                    hosts.append(u.hostname.lower())
        writes = bool({"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form", "-T", "--upload-file", "--post-data", "--post-file", "-X"} & f) or name in ("http", "https", "xh")
        if writes and any(h == m or h.endswith("." + m) for h in hosts for m in MESSAGING_HOSTS):
            return Decision(DENY, "this request would post a message to a messaging or email service", "outbound-message")
        if writes and hosts and not all(h in ("localhost", "127.0.0.1", "::1") for h in hosts):
            return Decision(ASK, "uploading data to an external host", "external-upload")
    return NO_OPINION


SECRET_FILE = re.compile(r"(^|/)(\.env(\..+)?|\.netrc|\.npmrc|\.pypirc|id_(rsa|ed25519|ecdsa|dsa)|credentials|\.git-credentials|\.pgpass)$")
SAFE_ENV_SUFFIX = (".example", ".sample", ".template", ".dist")
READERS = {"cat", "less", "more", "head", "tail", "grep", "rg", "bat", "cp", "scp", "rsync", "base64", "xxd", "strings", "open", "sed", "awk", "tar", "zip"}


def _is_secret_path(p: str) -> bool:
    secret_file = bool(SECRET_FILE.search(p)) and not p.endswith(SAFE_ENV_SUFFIX)
    credentials_dir = "/.ssh/" in p or p.startswith("~/.ssh") or "/.aws/" in p or p.startswith("~/.aws")
    return secret_file or credentials_dir


def secret_read(c: Cmd, ctx):
    name = os.path.basename(c.argv[0])
    if name in ("printenv",) or (name == "env" and len(c.argv) == 1):
        return Decision(ASK, "dumping the environment can expose API keys", "env-dump")
    if name in READERS and any(_is_secret_path(a) for a in c.argv[1:]):
        return Decision(ASK, "reading a credentials file; secrets must not enter the transcript", "secret-read")
    return NO_OPINION


def misc_risky(c: Cmd, ctx):
    name = os.path.basename(c.argv[0])
    if c.sudo or name == "sudo":
        return Decision(ASK, "elevated privileges", "sudo")
    if name in ("chmod", "chown") and ("-R" in _flags(c.argv) or "777" in c.argv):
        return Decision(ASK, f"broad {name}", "broad-permissions")
    if name in ("mkfs", "fdisk", "diskutil", "parted") or name.startswith("mkfs."):
        return Decision(DENY, "disk-level command", "disk")
    if name == "dd" and any(a.startswith("of=/dev/") for a in c.argv):
        return Decision(DENY, "writing raw bytes to a device", "disk")
    if name in ("launchctl", "crontab", "systemctl") and _positional(c.argv)[:1] in (["load"], ["bootstrap"], ["enable"], ["-e"], ["start"]) :
        return Decision(ASK, f"`{name}` installs or starts a persistent job", "persistence")
    return NO_OPINION


BASH_RULES = (rm_rf_root, find_delete, git_rules, deploy_publish, outbound_message, secret_read, misc_risky, inline_code)


# ------------------------------------------------------------------ file rules
SHELL_RC = {".zshrc", ".bashrc", ".bash_profile", ".profile", ".zprofile", ".zshenv", ".zlogin"}


def path_decision(raw: str, cwd: str | None, ctx) -> "Decision | None":
    """Decision for WRITING to `raw`."""
    if raw in ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"):
        return NO_OPINION
    p = os.path.normpath(os.path.join(cwd or os.getcwd(), os.path.expanduser(raw)))
    try:
        real = os.path.realpath(p)
    except OSError:
        real = p
    parts = real.split(os.sep)
    base = parts[-1]
    if re.fullmatch(r"\.env(\..+)?", base) and not base.endswith(SAFE_ENV_SUFFIX):
        return Decision(DENY, f"{base} holds secrets; edit it by hand", "protected-path")
    if ".ssh" in parts or ".aws" in parts or ".gnupg" in parts:
        return Decision(DENY, "credentials directory", "protected-path")
    if ".git" in parts:
        return Decision(DENY, "git internals (hooks, config, refs) must not be edited directly", "protected-path")
    guard_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    in_guard_package = real.startswith(guard_dir + os.sep) and "ccguard" in parts
    if in_guard_package or base == "ccguard.json":
        return Decision(ASK, "this would change the guard that is checking Claude", "self-protection")
    if base in SHELL_RC or "LaunchAgents" in parts or "LaunchDaemons" in parts:
        return Decision(ASK, "startup file; runs code on every login", "persistence")
    if ".claude" in parts and (base.startswith("settings") or "hooks" in parts):
        return Decision(ASK, "Claude Code settings and hooks control what Claude is allowed to do", "self-protection")
    if cwd:
        temp_roots = ctx.get("temp_roots", [os.path.realpath(tempfile.gettempdir()), "/tmp", "/private/tmp", "/private/var/folders"])
        roots = {os.path.realpath(cwd), os.path.realpath(os.path.expanduser("~/.claude")), *temp_roots}
        if not any(real == r or real.startswith(r + os.sep) for r in roots):
            return Decision(ASK, "write outside the project directory", "outside-project")
    return NO_OPINION


SECRET_VALUE = re.compile(
    r"sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{32,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----")


def content_secret(text: str) -> "Decision | None":
    m = SECRET_VALUE.search(text or "")
    if m:
        v = m.group(0)
        return Decision(DENY, f"the content contains something shaped like a secret ({v[:4]}…[{len(v)} chars]); use an environment variable", "secret-in-content")
    return NO_OPINION


MCP_RISKY = re.compile(r"(^|__)(send|reply|forward|delete|trash|remove|share|publish|post|transfer|pay|merge|invite|respond|cancel)(_|$)", re.I)


def mcp_decision(tool: str, ctx) -> "Decision | None":
    if tool.startswith("mcp__") and MCP_RISKY.search(tool.split("__", 2)[-1] if tool.count("__") >= 2 else tool):
        return Decision(ASK, f"`{tool}` acts on the outside world (sends, deletes or shares); needs a human yes", "mcp-outward")
    return NO_OPINION
