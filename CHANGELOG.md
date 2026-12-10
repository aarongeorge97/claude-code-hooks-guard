# Changelog

## 0.2.1 (2026-12-10)

- **Supply-chain hardening.** Every GitHub Action is pinned to a commit SHA; workflows default to read-only tokens; Dependabot keeps the pins current.
- **OpenSSF Scorecard** runs weekly and on every push to `main`, and publishes its score (badge in the README).
- **CodeQL** scans the Python code and the workflows themselves (`security-extended` queries).
- **Ruff** lint in CI (`ruff.toml`): pyflakes, bugbear, pyupgrade, import order, and pylint errors.
- **Signed build provenance.** Each release builds the wheel and sdist in CI and attests them; verify with `gh attestation verify <file> --repo aarongeorge97/claude-code-hooks-guard`.

## 0.2.0 (2026-12-10)

Fixed: run by file path, the hook crashed on a relative import and the guard was silently off. Added: Claude Code plugin and marketplace manifests; 11 install-path tests; six more injected bugs, all caught (50 tests).
