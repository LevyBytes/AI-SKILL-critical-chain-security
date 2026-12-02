# Private report

Draft a private vulnerability report from validated evidence with [the report template](../../assets/private-report.template.md). The template follows the fields of common private reporting forms, such as GitHub private vulnerability reporting: title, summary, details, proof, impact, affected products, severity and weakness.

## Before drafting

- [Chain validation](../chain-validation.md) is complete and the path passed the critical-only gate, or the report is honestly labeled at its lower severity.
- The [novelty receipt](../novelty-check.md) validates and was refreshed shortly before drafting.
- The [affected range](../affected-version-range.md) is established and the [severity receipt](severity-scoring.md) is written.
- Each proof run's captured output passes the [harness check](../proof-harness-standard.md#implementation).
- The receiving program's current policy, scope and form fields have been read as data.

## Where each section comes from

| Section | Source |
| --- | --- |
| Title | The weakness, the boundary crossed and, for a conditional path, the condition. |
| Summary | Who can do what to whom, under which conditions, on which tested version. |
| Root cause | Ledger evidence, turned into commit-pinned links as below. |
| Versions and evidence | The range result, runtime confirmation and the check date. |
| Conditions and scope | Deployment conditions with evidence, and what was not tested. |
| Remediation | The smallest change that breaks the chain, then the stronger structural fix. |
| Proof of concept | Tested environment, synthetic identities, steps, expected and observed behavior, and the verbatim result block. |
| Impact | Demonstrated consequences and the metric rationale. |
| Novelty and design intent | The receipt's scope, date, design-intent verdict and citations. |
| Classification | Package, ecosystem, affected range, proposed CWE, CVSS vector and score, and the calculator selections from the severity receipt. |

## Root cause permalinks

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\source_permalinks.py' --ledger '<LEDGER_JSON>' `
  --repository 'https://github.com/<OWNER>/<NAME>' --commit '<FULL_TESTED_COMMIT>' --tree '<TREE_AT_THAT_COMMIT>'
```

The helper turns each `path:start-end` evidence entry into a link pinned to the full commit, and with `--tree` checks that every file exists and every range is inside it, recording a SHA-256 of the cited lines. It exits `1` when a range is broken, refuses branch names and short commits, and supports `--host gitlab`, a custom `--url-template`, `--id` to select findings or conditions, and `--format json`. Check the default branch's tree the same way to confirm the cited lines still match.

## Writing rules

- Name the condition in the title and the first paragraph whenever the impact depends on one.
- Separate what was demonstrated from what is inferred, and runtime-confirmed versions from source-confirmed ones.
- Keep the proof synthetic: no production origin, real account, credential, cookie, token or private database.
- State the novelty search's scope and date, and that private duplicates cannot be ruled out.
- Propose the CWE and score; the vendor, CNA or platform assigns the final ones.
- Disclose AI assistance as the program requires, distinguishing assistance from the researcher's own runtime verification, and give the credit line the researcher asks for.

## Final review gate

Work through the template's gate before submitting:

- The channel is private and the signed-in author is the researcher.
- The form's severity and score match the receipt, and every calculator selection matches the receipt's `base_selections`. A matching score does not prove matching selections: the 104,976 CVSS 4.0 Base vectors share at most 101 scores.
- The package, versions and weakness are right, and the form lists no affected product the report does not cover.
- Any AI-assistance checkbox or field the form provides matches the report's statement.
- Nothing secret is attached.

Stop before submitting: submission belongs to the researcher, followed by [Vendor response](vendor-response.md).
