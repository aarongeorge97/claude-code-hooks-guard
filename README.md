# claude-code-hooks-guard

[![ci](https://github.com/aarongeorge97/claude-code-hooks-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/aarongeorge97/claude-code-hooks-guard/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/aarongeorge97/claude-code-hooks-guard/badge)](https://scorecard.dev/viewer/?uri=github.com/aarongeorge97/claude-code-hooks-guard) [![codeql](https://github.com/aarongeorge97/claude-code-hooks-guard/actions/workflows/codeql.yml/badge.svg)](https://github.com/aarongeorge97/claude-code-hooks-guard/actions/workflows/codeql.yml)

**A `PreToolUse` hook for [Claude Code](https://docs.claude.com/en/docs/claude-code) that blocks the dangerous calls, asks a human about the risky ones, and stays out of the way for the rest.**

<p align="center"><img src="docs/how-it-works.svg" alt="Claude Code sends the PreToolUse payload; the shell parser splits compound commands; rules return allow, ask or deny; unparseable input asks a human." width="100%"></p>

Instructions in a prompt or a `CLAUDE.md` are advice. A hook is code that runs before the tool does. This guard is the second kind: Claude can be told "never deploy to production" and still get it wrong; it cannot get past a hook that refuses.

Python 3.9+, standard library only, ~650 lines.

```
Claude proposes a tool call ──► ccguard ──► deny   "[ccguard:prod-deploy] `vercel` production deploy is blocked;
                                   │                deploy to a preview and let the human promote it"
                                   ├──────► ask    the human decides in Claude Code's normal prompt
                                   └──────► (silence) normal permission handling continues
```

When it denies, the reason goes back to Claude, which usually changes course on its own (for example, deploys to a preview instead).

## Install

**As a plugin (recommended).** In Claude Code:

```
/plugin marketplace add aarongeorge97/claude-code-hooks-guard
/plugin install ccguard@aarongeorge97
```

The plugin registers the hook for you (`hooks/hooks.json`). It needs `python3` on your `PATH` and nothing else.

**By hand.** Clone the repo and add the hook to `.claude/settings.json` (project) or `~/.claude/settings.json` (everywhere), using the absolute path to `guard.py`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*",
        "hooks": [
          { "type": "command", "command": "python3 /absolute/path/to/claude-code-hooks-guard/ccguard/guard.py" }
        ]
      }
    ]
  }
}
```

> **0.1.0 did not work as installed.** Run by file path, as above, it crashed on a relative import and exited 1. Claude Code treats that as a non-blocking hook error, so the guard was silently off, while all 39 unit tests passed because they imported the package. 0.2.0 fixes it, and `tests/test_install.py` now runs the exact commands from this README, the example settings and the plugin manifest, from an unrelated directory.

See [`examples/`](examples). Optional environment variables: `CCGUARD_LOG` (append blocked/asked calls to a JSONL file) and `CCGUARD_CONFIG` (JSON: `disable`, `protected_branches`, `temp_roots`).

## What it checks

| Rule | Result | Example |
|------|--------|---------|
| Recursive delete of `/`, `~`, `$HOME`, `.`, `*`, top-level dirs; `find / -delete` | **deny** | `rm -rf ~` |
| Piping the network or a decoder into a shell, including `<(curl …)` and `curl … \| tee x \| sh` | **deny** | `curl https://x/i.sh \| sh` |
| Force-push, `+branch` refspecs | **deny** | `git -C repo push --force` |
| Production deploys, including through `npx` / `pnpm dlx` | **deny** | `npx vercel --prod` |
| Sending email, posting to Slack/Discord/Telegram/Twilio/SendGrid… | **deny** | `curl -d … https://hooks.slack.com/…` |
| Deleting a GitHub repository, writing raw to a disk | **deny** | `gh repo delete …`, `dd of=/dev/sda` |
| Writing `.env`, `~/.ssh`, `~/.aws`, `.git/` internals (incl. via `>`, `tee`, `cp`, `sed -i`, symlinks) | **deny** | `echo K=1 > .env` |
| Content shaped like an API key or private key, in any file tool or command | **deny** | `Write` with `sk-ant-…` |
| Push to `main`, `git reset --hard`, `git clean -f`, publishing a package, `terraform apply`, `kubectl delete`, `gh pr merge` | **ask** | `npm publish` |
| Reading credential files, dumping the environment, `sudo`, broad `chmod`, persistence (`launchctl load`) | **ask** | `cat ~/.ssh/id_rsa` |
| Writes outside the project, to shell rc files, or to Claude's own settings and hooks | **ask** | `Write ~/.zshrc` |
| MCP tools that send, reply, delete, share, post, transfer or merge | **ask** | `mcp__gmail__send_message` |
| Inline `python -c` / `node -e` with deletes, subprocesses or network | **ask** | `python3 -c "shutil.rmtree('/')"` |

It also leaves ordinary work alone, which matters because a guard that cries wolf gets switched off. `echo "never run vercel --prod"`, `git commit -m "--force is mentioned"`, `npm test && npm run build`, `curl -d x http://localhost:3000`, `rm -rf build`, and writes to scratch space all pass.

## How it parses commands

Matching the raw string misses `echo ok && vercel deploy --prod` and wrongly flags `echo "--prod"`. `ccguard/shell.py` instead:

- splits on unquoted `;` `&&` `||` `|` `&`, keeping single quotes literal and double quotes aware of `$(…)`;
- extracts `$(…)`, backtick and `<(…)` substitutions and checks them as commands too;
- unwraps `sudo`, `env`, `nohup`, `timeout`, `nice`, `xargs`, `npx`, `pnpm dlx`, `npm exec`, and leading `VAR=x` assignments;
- recurses into `bash -c "…"`, `sh -lc …` and `eval`, to a depth limit;
- separates redirect targets (`> file`, `>> file`, `2>&1`) from arguments, so `echo x > .env` is a write to `.env`.

A command it cannot parse (unterminated quote, absurd nesting) becomes **ask**, not allow. The same holds if the guard itself crashes: it fails toward the human.

## Limits

This narrows the blast radius of an honest, fallible agent. It is **not a sandbox**, and a determined adversary with shell access can get around any static check. Things it cannot see, each pinned by a test so the list stays true:

- values computed at run time: `echo / | xargs rm -rf`, `cat $(echo .env)`, `X=rm; $X -rf /`
- commands run elsewhere: `ssh host 'rm -rf /'`, `docker run -v /:/host …`
- anything a script does once it is running: it checks `bash deploy.sh`, not what is inside `deploy.sh`

Use it alongside real permissions, a sandbox and least-privilege credentials, not instead of them.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

50 tests: 190+ allow/ask/deny decisions, subprocess tests of the real stdin/stdout protocol (including malformed input and the audit log), and install tests that run each documented hook command by file path, including from a plugin root with a space in it.

How I checked the tests: I red-teamed the guard with about 45 obfuscated variants. That found real bypasses (`git -C repo push --force`, `sh <(curl …)`, `npx vercel --prod`, `curl … | tee x | sh`, `find / -delete`), which are fixed and now regression tests. Then I injected eight bugs into a copy (fail open on error, allow unparseable commands, leak secrets into the audit log, ignore redirect targets, miss `git --force`, allow writing `.env`, skip symlink resolution, treat single quotes as non-literal) and confirmed every one is caught.

For 0.2.0 I injected six more into the install path (the original relative-import bug, an unquoted plugin path, a hook pointing at a missing file, a matcher that drifts between the plugin and the example, a version mismatch, and failing open on a guard error). All six are caught. The plugin and marketplace manifests pass `claude plugin validate`.

Verified: behaviour on the hook JSON shape that Claude Code documents for `PreToolUse`, on Python 3.9, 3.13 and 3.14 locally; CI runs 3.10 and 3.13. **Not verified:** running inside a live Claude Code session. Check your version's hooks documentation if the response format has changed.

## Related

Part of a small set of agent-safety work: [agent-ops-contract](https://github.com/aarongeorge97/agent-ops-contract) (policy lint, send gate, handoffs) and [agent-eval-harness](https://github.com/aarongeorge97/agent-eval-harness) (testing whether an agent follows rules like these).

## License

MIT
