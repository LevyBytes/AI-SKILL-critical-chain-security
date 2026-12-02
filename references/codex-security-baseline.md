# Codex Security baseline

Use OpenAI Codex Security as an evidence-producing source-review baseline, not as proof that every finding or chain is valid.

## Before scanning

1. Read [Safe Authority Boundaries](safe-authority-boundaries.md).
2. Install and run Codex Security only inside the OpenVMM guest that holds the target's source, never on the host. Open the guest's egress only to the endpoints the scan needs, such as its model provider, for the scan's duration, and keep the scanner's credential inside the guest and out of exported evidence.
3. Pin and record the Codex Security version, target revision, selected paths, policy, knowledge documents, model, effort, mode, and output directory.
4. Keep the output directory inside the guest, outside the target repository and its Git metadata.
5. Review the effective configuration without starting a scan when the installed version supports a dry run.
6. Obtain explicit owner authorization before any Standard or Deep scan; this skill does not make installation or execution implicit.

## Mode choice

- Use Standard for a bounded first audit or when concurrency is not authorized.
- Use Deep only when repeated audits are worth the added time and cost.
- Do not add a mixed-model ensemble; one recorded model/provider configuration governs the run.
- The owner's no-subagent boundary remains controlling. If Deep is authorized but delegated subagents are not, set `--subagents 0`; choose the worker count the owner approved.
- Treat scan workers as autonomous execution requiring explicit authorization even when their source access is read-only.

Example owner-run command, inside the guest, after reviewing current CLI help:

```powershell
cs scan <REPOSITORY> --mode deep --workers 1 --subagents 0 --output-dir <OUTPUT_DIRECTORY>
```

## Retained baseline

Preserve the completed `scan-manifest.json`, `findings.json`, `report.md`, threat model when present, scan ID, version, configuration, and coverage limits. Do not edit sealed upstream results to fit the chain model. Close the guest's egress after the scan, and export these artifacts only after checking them for secrets.

For each finding entering chain analysis, retain its stable identity, root control, entry point, attacker-controlled data, sensitive operation, prerequisites, counterevidence, severity rationale, confidence, and exact code evidence.

## Handoff to chain analysis

1. Read every retained finding and its proof gaps.
2. Translate only source-supported facts into the [Primitive Ledger](primitive-ledger.md).
3. Keep original finding IDs and artifact paths as provenance.
4. Run deterministic composition only after the ledger is manually reviewed.
5. Validate every surviving path through [End-to-End Chain Validation](chain-validation.md).

Deep repetition increases search coverage; it does not itself compose distinct findings into a new exploit path or prove critical impact.
