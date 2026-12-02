---
name: critical-chain-security
description: "Use when reviewing an authorized codebase for high-impact security chains, screening candidate targets and checking prior reports and documented design intent before lab work, normalizing findings into attacker capabilities and deployment conditions, composing weak primitives across trust boundaries, validating whether a single finding or an end-to-end chain reaches critical impact, writing deterministic proof harnesses with fixed-release checks, repeated trials and loopback stand-ins for third-party components, bracketing affected version ranges, scoring CVSS 4.0 with reproducible receipts and severity cards, preparing private vulnerability reports, following up on a vendor's response, publishing research disclosures, orchestrating Codex Security Standard or Deep scans, or planning optional Interceptor browser evidence, with every scanner, build, harness, stand-in and browser tool inside an OpenVMM guest, never on the host."
license: Apache-2.0
metadata:
  last-updated: "2026-11-24"
---

# Context Router

Run every security testing tool and all vulnerability testing inside an OpenVMM guest, never on the host.

- Open when starting any task, or when establishing authorization, containment, host limits or evidence claims. [Safe authority boundaries](references/safe-authority-boundaries.md).
- Open when checking published advisories, issues, release notes, documentation and recent commits for prior reports and documented design intent before lab work or submission. [Novelty check](references/novelty-check.md).
- Open when planning a Codex Security source scan or Deep Scan inside the OpenVMM guest, or handing its artifacts into chain analysis. [Codex Security baseline](references/codex-security-baseline.md).
- Open when translating findings into capabilities, deployment conditions, preconditions, effects, contexts and evidence. [Primitive ledger](references/primitive-ledger.md).
- Open when searching reviewed primitives for compatible paths, including single findings and conditional paths, while rejecting invented links. [Chain composition](references/chain-composition.md).
- Open when deciding whether a single finding or a composed path is reproducible, critical and reportable. [Chain validation](references/chain-validation.md).
- Open when ordering the OpenVMM guest lab's acquisition, pinning, scanning, tracing, range, proof, scoring and export with the network state of each phase. [Lab phases](references/lab-phases.md).
- Open when writing or reviewing a verifier's result block, exit codes, controls, assertions, redirect handling and hidden child processes. [Proof harness standard](references/proof-harness-standard.md).
- Open when a transition depends on a third-party service the operator trusts and the proof needs a synthetic loopback version of it. [Stand-in components](references/stand-in-components.md).
- Open when bracketing which releases, branches and commits contain a root cause. [Affected version range](references/affected-version-range.md).
- Open when planning browser evidence inside an explicitly authorized OpenVMM guest with an isolated profile. [OpenVMM-only Interceptor adapter](references/interceptor-vm-adapter.md).
- Open when scoring CVSS 4.0, making a severity card, drafting a private vulnerability report, handling the vendor's reply or publishing the research disclosure. [Reporting](references/reporting/INDEX.md).
- Open when running a bundled script or interpreting its output, network use and exit codes. [Script command reference](references/script-command-reference.md).
- Open when checking upstream sources, reused concepts, modifications, exclusions, licensing or affiliation boundaries. [Source provenance](references/source-provenance.md).
- Open when looking for a topic by name instead of by task. [Reference index](references/INDEX.md).

# Context For Open Source

Skill reference documentation is interpreted content for use in open source projects. Check against [official documentation sources](https://github.com/openai/codex-security) when dealing with defects or issues that may come up from interpreting this skill's references.
