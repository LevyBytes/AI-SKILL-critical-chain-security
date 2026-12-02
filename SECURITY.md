# Security policy

The Critical Chain Security Agent Skill gives Claude Code, Codex and other coding agents a workflow for authorized security review, with helper scripts. Its scripts run on your computer only when you or your agent start one; installing or loading the skill runs none of them. It has no analytics, telemetry or tracking.

## Supported versions

The latest commit on the default branch is supported.

## Reporting a vulnerability

Report a vulnerability privately through this repository's [Security tab](https://github.com/LevyBytes/AI-SKILL-critical-chain-security/security/advisories/new) ("Report a vulnerability"). This keeps the report private until a fix is ready.

Include what you observed and why it is a security problem, the page or script and the prompt or command that reproduce it, the commit you installed (`git rev-parse --short HEAD` in the skill's folder), your agent and its version, and your operating system.

Keep working exploits, and files made to trigger a problem, out of public issues; send them only in the private report. A bug with no security risk is welcome as a normal [issue](https://github.com/LevyBytes/AI-SKILL-critical-chain-security/issues/new).

## Software design

- **Pages are read as text.** Installing or loading the skill runs nothing: an agent reads `SKILL.md` and the reference pages as text when a task calls for them. A page that tells an agent to send your data somewhere, to turn off its permission prompts, or to run a command without showing it to you is in scope for a report.
- **Commands in pages are examples.** Your agent runs a command or code from a page only through its own tools, as its permission settings allow.
- **Scripts.** The [script command reference](references/script-command-reference.md) lists each script's network use and the programs it starts. `novelty_check.py` queries GitHub through the GitHub CLI, reading only, and only with `--network github`. `calculate_severity.py` runs Node on a local checkout of FIRST's CVSS calculator and downloads nothing. `render_cvss_card.py` starts the browser you name, headless, with a throwaway profile. A verifier built on `proof_harness.py` sends requests only to loopback addresses unless its lab hosts are allowed. The other scripts read and write local files only.
