# Security policy

This project is a safety layer, so a bypass is the most useful bug you can report.

## Reporting

Please open a [private security advisory](https://github.com/aarongeorge97/claude-code-hooks-guard/security/advisories/new) rather than a public issue. Include the smallest input that gets past the check and what you expected to happen. I aim to reply within 7 days.

## In scope

- An input that should be denied or asked about but is allowed.
- A crash or hang on any input (a crash can turn a guard off).
- Anything that writes a secret, a personal detail or a matched value into output or logs.

## Out of scope

The README lists what this project does not claim to stop. A report against one of those limits is still welcome as an issue, so the limit can be documented better.
