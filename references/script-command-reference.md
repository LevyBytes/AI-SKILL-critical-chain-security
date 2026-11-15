# Script command reference

The bundled `scripts/compose_chains.py` reads a reviewed primitive ledger and writes deterministic candidate chains. It performs no network access, command execution, source scanning, browser control, or proof execution.

## Requirements

- Python 3.12 or newer.
- A reviewed ledger following [Primitive Ledger](primitive-ledger.md).
- Input and output paths outside the installed skill directory.

## Compose chains

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\compose_chains.py' --input '<LEDGER_JSON>' --output '<CANDIDATES_JSON>'
```

Optional arguments:

| Argument | Meaning |
| --- | --- |
| `--max-depth 2..8` | Override the ledger's maximum path length. |
| `--min-length 2..8` | Minimum findings required in an emitted chain; default `2`. |
| `--pretty` | Indent output JSON for review. |

## Exit contract

| Exit | Meaning |
| --- | --- |
| `0` | Valid input was processed; candidate count may be zero. |
| `2` | Arguments, JSON, schema, identifiers, capabilities, context, or output writing were invalid. |

The output records input SHA-256, effective limits, deterministic chains, and blocked findings. A candidate is not a validated vulnerability.

## Synthetic tests

```powershell
& '<PYTHON_EXE>' -m unittest discover -s '<SKILL_ROOT>\scripts\tests' -p 'test_*.py' -v
```

These tests cover the bundled helper only. They do not run Codex Security, Interceptor, a target application, a VM, or a vulnerability proof.
