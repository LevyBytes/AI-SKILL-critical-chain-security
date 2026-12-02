# Lab phases

Work inside an [OpenVMM](source-provenance.md#openvmm) guest that holds all of the target's source, artifacts, runtime data and execution, in this order; never run a phase's tools on the host. Each phase has its own network state and leaves a record, so a later audit can repeat it and a reviewer can trace every claim to a phase.

| Phase | Network | Record |
| --- | --- | --- |
| 1. Acquire | Open, only for named sources | Source URLs, release archive hashes, tags and commits. |
| 2. Pin and verify | Closed | The checkout's commit equals the tag's, the tree is clean, archive hashes match. |
| 3. Scan | Open only to the endpoints the scanner needs, then closed | Scanner version, configuration, scan ID and artifacts; see [Codex Security baseline](codex-security-baseline.md). |
| 4. Inventory | Closed | Security-relevant files, entry points and configuration. |
| 5. Trace | Closed | `path:start-end` ranges for each ledger primitive; see [Primitive Ledger](primitive-ledger.md). |
| 6. Range | Open only to fetch named versions, then closed | Exported trees, signatures and the range result; see [Affected Version Range](affected-version-range.md). |
| 7. Prove | Closed | Harness source, command, standard output and exit code; see [Proof Harness Standard](proof-harness-standard.md). |
| 8. Score | Closed | Severity case and receipt; see [Severity scoring](reporting/severity-scoring.md). |
| 9. Export | Closed | Sanitized evidence only, with a manifest; nothing from the target's runtime. |

Run the [novelty check](novelty-check.md) before phase 1, so the lab is built only for behavior that is neither documented as intended nor already public. Skip phase 3 when no scanner is authorized.

## Rules

- Start the guest without a network card, from a read-only base image with a disposable differencing disk; "open" means egress the host controls, limited to the sources the plan names.
- Keep network-open phases short and separate from analysis and proof; open the network only for a source named in the plan.
- Verify the pin again after any fetch, and refuse to continue on a dirty or unexpected tree.
- Keep each phase's commands in a reviewed plan or script, with labels and timeouts, so the next audit reuses them instead of retyping them.
- Install only the tools a phase needs, inside the guest, and record their versions.
- Keep proof and scoring network-closed even when a phase was reordered.
- Adapt the order when the subject needs it, such as a second component, a dependency or an extra version, and record why; containment rules from [Safe Authority Boundaries](safe-authority-boundaries.md) do not change.
- Snapshot the guest before installing tools or the target, and revert or destroy it under the owner's retention decision at the end; confirm egress is closed and no OpenVMM process remains.
