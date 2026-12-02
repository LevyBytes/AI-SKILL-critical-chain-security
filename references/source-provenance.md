# Source provenance

This skill is an independent derivative and companion workflow. It is not an OpenAI, Hacker Valley Media, Microsoft or FIRST product and is not endorsed by any of them.

Codex Security, Interceptor, OpenVMM and FIRST's CVSS 4.0 calculator are approved dependencies, used directly; each entry gives only the upstream source, plus FIRST's credit for CVSS. Codex Security, Interceptor and the FIRST calculator run only inside an OpenVMM guest, never on the host.

## Codex Security

- Upstream source: [openai/codex-security](https://github.com/openai/codex-security)

Reused concepts include source-first scanning, threat-model context, evidence-backed findings, repeated Deep audits, candidate validation, attack-path facts, explicit proof gaps, deterministic scan artifacts, deduplication, and fix verification.

The skill rewrites those concepts as portable guidance and does not bundle the Codex Security CLI, SDK, MCP service, schemas, or complete upstream skill text.

## Modifications in this skill

- Adds a primitive ledger with explicit preconditions, effects, context, confidence, evidence and deployment conditions.
- Adds deterministic cross-finding graph search for candidate chains, including one-step and conditional paths.
- Adds an end-to-end transition closure table, a critical-only reporting gate, and rules for synthetic stand-ins and trusted-component conditions.
- Adds a novelty and design-intent receipt, a proof harness standard, an affected-range procedure, commit-pinned evidence links, severity cases and cards, a private report template and a vendor-response record.
- Defaults to owner-controlled, evidence-bounded operation with no implicit execution, deployment, publication, or Git mutation.
- Runs every scanner, build, harness, stand-in and browser tool only inside an OpenVMM guest.
- Excludes a mixed-model ensemble and automatic learned-skill generation.

## FIRST CVSS v4.0 calculator

- Upstream source: [FIRSTdotorg/cvss-v4-calculator](https://github.com/FIRSTdotorg/cvss-v4-calculator), revision [`c5b0d409ae9f57c44264c6ce5f27d89298e1d32a`](https://github.com/FIRSTdotorg/cvss-v4-calculator/commit/c5b0d409ae9f57c44264c6ce5f27d89298e1d32a)
- CVSS credit: the Common Vulnerability Scoring System is a standard of FIRST.Org, Inc.

## OpenVMM

- Upstream source: [microsoft/openvmm](https://github.com/microsoft/openvmm)

## Interceptor

- Upstream source: [Hacker-Valley-Media/Interceptor](https://github.com/Hacker-Valley-Media/Interceptor)

The skill does not bundle Interceptor; the researcher installs and runs it only inside an OpenVMM guest, as the [adapter](interceptor-vm-adapter.md) describes.

## License and marks

The derivative skill is distributed under Apache-2.0. OpenAI, Codex, Hacker Valley Media, Interceptor, Microsoft, OpenVMM, FIRST and CVSS names identify their respective owners and projects; no trademark license or affiliation is claimed.
