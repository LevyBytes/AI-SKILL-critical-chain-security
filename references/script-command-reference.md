# Script command reference

The bundled scripts are deterministic helpers for steps that every review repeats. They need Python 3.12 or newer and its standard library only. Keep their inputs and outputs outside the installed skill directory. None of them runs Git, target code or a vulnerability proof; their network use and child processes are listed below.

| Script | Purpose | Network | Child processes | Reference | Runs in |
| --- | --- | --- | --- | --- | --- |
| `compose_chains.py` | Compose a reviewed ledger into candidate chains. | None | None | [Chain composition](chain-composition.md) | Guest or host |
| `novelty_check.py` | Plan, collect and validate the novelty receipt, and screen candidate repositories. | Only `collect` and `screen` with `--network github`, read-only | The GitHub CLI, without a window | [Novelty check](novelty-check.md) | Guest or host; `plan --docs` where the source export is |
| `source_permalinks.py` | Commit-pinned links and range checks from ledger evidence. | None | None | [Private report](reporting/private-report.md#root-cause-permalinks) | Guest; host without `--tree` |
| `range_check.py` | Compare exported version trees with code signatures. | None | None | [Affected version range](affected-version-range.md) | Guest |
| `proof_harness.py` | Harness library for verifiers and stand-ins, the result-block checker and the fixed-release comparison. | A verifier's requests and stand-ins, loopback or allowed lab hosts only | Commands a verifier runs, without a window | [Proof harness standard](proof-harness-standard.md) | Guest; host for `check` and `compare` on an exported result block |
| `calculate_severity.py` | CVSS 4.0 receipts for one vector or a severity case, through FIRST's calculator. | None | Node, without a window | [Severity scoring](reporting/severity-scoring.md) | Guest |
| `render_cvss_card.py` | Severity card HTML and an optional PNG. | None | The given browser, headless, without a window, with a throwaway profile | [Severity card](reporting/severity-card.md) | Guest or host |

"Guest" means the [OpenVMM](source-provenance.md#openvmm) guest; nothing marked guest runs on the host, and the host list matches [Safe authority boundaries](safe-authority-boundaries.md).

## Exit codes

| Script | Codes |
| --- | --- |
| `compose_chains.py`, `range_check.py`, `render_cvss_card.py` | `0` written; `2` invalid arguments, input, output path or capture. |
| `source_permalinks.py` | `0` every range resolves or no tree was checked; `1` a range is broken; `2` invalid input. |
| `novelty_check.py` | `0` receipt or screen written, or receipt valid; `1` validation problems; `2` invalid input or missing GitHub CLI. |
| `calculate_severity.py` | `0` receipt written; `2` invalid vector, case or output; `3` calculator failure or unpinned FIRST files. |
| `proof_harness.py check` and `compare` | `0` valid block or pair; `1` problems found; `2` unreadable output. |
| A verifier built on `proof_harness.py` | `0` PASS; `1` FAIL; `2` HARNESS_ERROR; `3` INCONCLUSIVE. |

Errors go to standard error as one line; results go to standard output as JSON, Markdown or the result block. Scripts that write files refuse to overwrite one without `--replace`, except the composer, whose output path must differ from its input.

## Compose chains

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\compose_chains.py' --input '<LEDGER_JSON>' --output '<CANDIDATES_JSON>'
```

| Argument | Meaning |
| --- | --- |
| `--max-depth 1..8` | Override the ledger's maximum path length. |
| `--min-length 1..8` | Minimum findings in an emitted chain, at most the effective depth; default `2`. Use `1` before claiming a single finding as critical. |
| `--pretty` | Indent output JSON for review. |

The output records the input's SHA-256, the effective limits, and the deterministic chains with their status, deployment conditions, `critical_candidate` flag and `blocked_reasons`. It also records findings blocked at the start, findings reachable at the start only through conditions, and each condition's configuration and whether it has evidence. A candidate is not a validated vulnerability.

## Synthetic tests

```powershell
& '<PYTHON_EXE>' -m unittest discover -s '<SKILL_ROOT>\scripts\tests' -p 'test_*.py' -v
```

The tests cover the bundled helpers only, with synthetic fixtures, recorded GitHub responses and a loopback HTTP server; they make no external network request. They start their child processes without console windows. They do not run Codex Security, Interceptor, a target application, a VM or a vulnerability proof, so they may run on the host or in the guest. Node is needed only for the CVSS 4.0 delegation tests, which are skipped without it.
