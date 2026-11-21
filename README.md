# Critical Chain Security Agent Skill

![Critical Chain Security agent skill: Findings + Primitives, Chain Composition, Critical Validation](.github/readme-banner.png)

Gives Claude Code, Codex and other coding agents a workflow for authorized security review that looks past single findings. Evidence-backed findings become explicit attacker capabilities. A deterministic composer then searches for multi-step paths across trust boundaries, and only chains that survive end-to-end validation are reported as critical.

## Install

```sh
npx skills add LevyBytes/AI-SKILL-critical-chain-security -g
```

This installs the skill as `critical-chain-security` for each coding agent it finds on your computer; without `-g` it goes into the current project only. The command needs Node.js 22.20 or later.

<details>
<summary>Install without Node.js</summary>

Clone the repository into your agent's skills folder:

| Agent | Command |
| --- | --- |
| Claude Code | `git clone https://github.com/LevyBytes/AI-SKILL-critical-chain-security ~/.claude/skills/critical-chain-security` |
| Codex | `git clone https://github.com/LevyBytes/AI-SKILL-critical-chain-security ~/.agents/skills/critical-chain-security` |

</details>

## Use

Ask your agent for a security review of a codebase you are authorized to test; it loads the skill when a task matches. You can also call it by name with `/critical-chain-security` in Claude Code or `$critical-chain-security` in Codex.

- "Turn these scan findings into a primitive ledger with preconditions, effects and context."
- "Run the chain composer on this ledger and explain why a finding is blocked at the start."
- "Can these two findings chain, or do their tenant and deployment contexts conflict?"
- "What has to be proven end to end before this chain counts as critical?"

## What's inside

| Step | Reference | Covers |
| --- | --- | --- |
| 1. Authority and containment | [Safe authority boundaries](references/safe-authority-boundaries.md) | Authorization gate, host and containment rules, limits on evidence claims; opened before every task |
| 2. Baseline scan | [Codex Security baseline](references/codex-security-baseline.md) | Planning Codex Security Standard or Deep scans and handing their artifacts to chain analysis unchanged |
| 3. Primitive ledger | [Primitive ledger](references/primitive-ledger.md) | Each finding as capabilities, preconditions, effects, context, confidence and evidence |
| 4. Composition | [Chain composition](references/chain-composition.md) | Graph search for compatible paths, rejecting context conflicts and invented links |
| 5. Validation | [Chain validation](references/chain-validation.md) | Transition closure table, the critical-only reporting gate and the report contents |
| Optional | [Interceptor VM adapter](references/interceptor-vm-adapter.md) | Planning browser evidence inside an authorized disposable VM with an isolated profile |

| Tool | What it does |
| --- | --- |
| `scripts/compose_chains.py` | Reads a reviewed ledger and writes deterministic candidate chains, blocked findings and the input's SHA-256. No network access, command execution or proof runs. Python 3.12 or later, standard library only; 7 synthetic tests in `scripts/tests/`. See the [script command reference](references/script-command-reference.md). |
| `assets/primitive-ledger.schema.json`, `assets/primitive-ledger.example.json` | The ledger schema and a synthetic two-finding example that composes one candidate chain |
| `evals/` | Five activation cases and three task cases with scoring instructions; model-based runs are recorded as not run until scored |

A candidate chain is not a validated vulnerability. Codex Security and Interceptor are external tools; this skill neither bundles nor installs them, and their use needs separate authorization and containment.

## When agents load this skill

Use when reviewing an authorized codebase for high-impact security chains, normalizing findings into attacker capabilities, composing weak primitives across trust boundaries, validating whether an end-to-end chain reaches critical impact, orchestrating Codex Security Standard or Deep scans, or planning optional Interceptor browser evidence inside an explicitly authorized disposable VM.

## The work behind the references

This independent derivative adapts evidence, scan-artifact, validation, and attack-path concepts from OpenAI Codex Security and adds a cross-finding primitive graph, deterministic composition helper, stricter critical-only validation gate, and VM-only browser-evidence route. The [source provenance](references/source-provenance.md) records exact upstream revisions, changes, exclusions, and license context. It is not affiliated with or endorsed by OpenAI or Hacker Valley Media.

## Contributing

Pull requests are accepted from approved contributors only. To propose a fix or a feature, first open an issue that describes the change your pull request would make, such as a composition rule that accepts an invalid link or a reference that no longer matches upstream Codex Security. The maintainer reviews the issue and your GitHub account, then approves or declines. New maintainers are approved the same way. See [CONTRIBUTING](.github/CONTRIBUTING.md).

## Sources and license

Skill reference documentation is interpreted content for use in open source projects. Check against [official documentation sources](https://github.com/openai/codex-security) when dealing with defects or issues that may come up from interpreting this skill's references.

Licensed under **Apache-2.0**; see [LICENSE](LICENSE). Part of the [Agent Kaizen](https://github.com/LevyBytes/agent-kaizen) skill library.
