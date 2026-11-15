# Critical Chain Security

```mermaid
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart LR
    brand["KAIZEN<br/>SKILL LIBRARY"]:::brand
    skill("Critical Chain Security"):::skill
    first(["Deep Scan Baseline"]):::topic
    second(["Primitive Graph"]):::topic
    third(["VM Browser Evidence"]):::accent
    brand --- skill
    skill --- first
    skill --- second
    skill --- third
    classDef brand fill:#0f172a,color:#67e8f9,stroke:#22d3ee,stroke-width:2px,font-family:monospace
    classDef skill fill:#172554,color:#eff6ff,stroke:#60a5fa,stroke-width:2px,font-size:20px
    classDef topic fill:#0c4a6e,color:#bae6fd,stroke:#38bdf8,stroke-width:1px
    classDef accent fill:#1e293b,color:#fcd34d,stroke:#f59e0b,stroke-width:1px
    linkStyle default stroke:#38bdf8,stroke-width:1px
```

Turn evidence-backed source findings into explicit attacker capabilities, search for compatible multi-step paths, and validate only the chains that survive trust-boundary and context checks.

Use when reviewing an authorized codebase for high-impact security chains, normalizing findings into attacker capabilities, composing weak primitives across trust boundaries, validating whether an end-to-end chain reaches critical impact, orchestrating Codex Security Standard or Deep scans, or planning optional Interceptor browser evidence inside an explicitly authorized disposable VM.

## What this skill helps with

- Establish [safe authority and containment boundaries](references/safe-authority-boundaries.md) before source review or dynamic proof.
- Preserve Codex Security's evidence-backed [source-scan baseline](references/codex-security-baseline.md) without altering its sealed results.
- Normalize findings into a deterministic [primitive ledger](references/primitive-ledger.md).
- Search for compatible multi-finding paths with [critical-chain composition](references/chain-composition.md) and the bundled standard-library Python helper.
- Require [end-to-end validation](references/chain-validation.md) before calling a chain critical or reportable.
- Plan optional [Interceptor browser evidence](references/interceptor-vm-adapter.md) only inside a disposable VM and isolated profile.

## The work behind the references

This independent derivative adapts evidence, scan-artifact, validation, and attack-path concepts from OpenAI Codex Security and adds a cross-finding primitive graph, deterministic composition helper, stricter critical-only validation gate, and VM-only browser-evidence route. The [source provenance](references/source-provenance.md) records exact upstream revisions, changes, exclusions, and license context. It is not affiliated with or endorsed by OpenAI or Hacker Valley Media.

## Start here

Start with [SKILL.md](SKILL.md) and follow its context routes.

The bundled chain composer requires Python 3.12 or newer and only the standard library. Codex Security and Interceptor are external tools: this skill neither bundles nor installs them. Their use requires separate authorization, current upstream review, and appropriate containment.

## Sources and license

Skill reference documentation is interpreted content for use in open source projects. Check against [official documentation sources](https://github.com/openai/codex-security) when dealing with defects or issues that may come up from interpreting this skill's references.

Licensed under **Apache-2.0**; see [LICENSE](LICENSE). Part of the [Agent Kaizen](https://github.com/LevyBytes/agent-kaizen) skill library.
