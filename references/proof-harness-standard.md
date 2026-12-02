# Proof harness standard

A harness proves or refutes one closure-table transition. The standard makes every run comparable, separates harness defects from target behavior, and keeps secrets and windows off the host. Every harness, verifier and stand-in runs inside the [OpenVMM](source-provenance.md#openvmm) guest, never on the host.

## Result block

Print the block last on standard output, one `KEY=VALUE` per line, keys in upper case.

| Line | Meaning |
| --- | --- |
| `HARNESS=<name>` | First line of the block: the harness's name, the same in every run of it. |
| `TARGET=<product> <version>` | The version read from the running artifact, not from configuration. |
| `NETWORK=CLOSED`, `LOOPBACK` or `LAB` | `CLOSED`: no route beyond the guest's loopback; `LOOPBACK`: traffic stays on 127.0.0.1 or ::1 of a networked machine; `LAB`: an isolated lab network. |
| `TARGET_SHA256=<digest>` | The SHA-256 of the tested build, such as its release archive, image export or binary. |
| `<OBSERVATION>=<value>` | Non-secret observations: HTTP statuses, final paths after redirects, row counts, digests. A key ending in `_SHA256` holds a full lowercase SHA-256. |
| `TRANSCRIPT_SHA256=<digest>` | The SHA-256 of the run's redacted transcript, when one is kept. |
| `STAND_IN=<names>` | The [stand-ins](stand-in-components.md) the run used; its transition stays deferred. |
| `CONTROL_<NAME>=PASS` or `FAIL` | Positive and negative controls. |
| `ASSERT_<NAME>=TRUE` or `FALSE` | The behavior under test. |
| `HARNESS_ERROR=<reason>` or `INCONCLUSIVE_REASON=<reason>` | Present for those results. |
| `RESULT=<outcome>` | Last line. |

## Outcomes and exit codes

| RESULT | Exit | Meaning |
| --- | --- | --- |
| `PASS` | 0 | Every control passed and every assertion held: the transition is demonstrated. |
| `FAIL` | 1 | Every control passed and an assertion did not hold: evidence against the transition. |
| `HARNESS_ERROR` | 2 | Setup, tooling, an exception, a timeout or an unhandled response shape: nothing is learned about the target. |
| `INCONCLUSIVE` | 3 | A control failed or is missing: the harness could not observe success and failure, so its assertions cannot be read. |

Record every run, including failed iterations, with its result. Never report a `HARNESS_ERROR` or `INCONCLUSIVE` run as the target rejecting the attack, and never fix a harness by weakening a control.

## Controls before assertions

- Positive control: a legitimate actor reaches the protected state through the same observation the assertion uses, with the same requests, redirect handling and final-path or stored-state check. If it fails, the harness cannot see success.
- Negative control: an actor who must be refused is refused, observed the same way. If it succeeds, the observation is wrong or the target is broken in a way that invalidates the test.
- Run both in the same run, against the same target state, before the attempt.

## Assertions

- Assert on stable facts: status codes, the final path after every redirect, identities read from the target's own store, created rows, file presence. Do not assert on dynamic page text, timing, localized strings or layout.
- Follow HTTP 3xx and HTML meta-refresh redirects to the end and record the final path; a harness that stops at the first response misreads many login flows.
- Compare identities by stable identifiers, such as the user ID in the target's store, or by digest, never by display names.
- Keep one transition per harness and map it to one closure-table row.

## Fixed-release check

Run the same harness, unchanged, against the first fixed release or the patched build. It must give `RESULT=FAIL` with its controls passing, which shows that it tells the vulnerable behavior from the fixed one; repeat it when a vendor ships a fix.

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\proof_harness.py' compare --vulnerable '<VULNERABLE_STDOUT>' --fixed '<FIXED_STDOUT>'
```

The pair holds only when both blocks are valid, come from the same harness and network state, check the same controls and assertions, name different target releases and, when recorded, different builds, and the vulnerable release passes while the fixed one fails.

## Repeated trials

A race, cache or timing-dependent transition can succeed only sometimes. Decide how many trials to run and how many must pass before the first run, and never change either after seeing a result. `execute_trials()` runs the body from fresh state once per trial and prints `TRIALS`, `TRIALS_REQUIRED`, `TRIALS_PASSED` and one `TRIAL_<n>` line for each. A harness error in any trial makes the series a harness error, and a trial that could not observe success and failure makes it inconclusive through `CONTROL_EVERY_TRIAL_READABLE`.

## Targets other than web servers

For a command-line tool, parser, library or service without HTTP, start it with `run_command()`, which runs it without a window and with a timeout, then assert on its exit code, a digest of its output, or the files and rows it leaves. `Run.record_file()` records whether a file exists and its SHA-256.

## Transcripts

`Session` keeps every request and redirect hop. `Run.record_transcript()` writes them as JSON lines, with credential headers and query values replaced by `[redacted]` and bodies kept only as digests, and records the file's SHA-256 for the report's proof section.

## Determinism and containment

- Use synthetic identities and data with fixed names, record any random seed, start from a fresh cookie-free state, and reset or rebuild between runs.
- Bound every request and wait with a timeout; poll for readiness instead of sleeping.
- Talk only to the guest's loopback or explicitly allowed lab hosts inside the guest, and refuse anything else.
- Never print cookies, tokens, passwords, keys or session identifiers; print a digest when equality matters.
- Start every child process without a visible window, using `CREATE_NO_WINDOW` on Windows, and run browsers headless with a throwaway profile, never a personal one.
- Retain the harness source, the exact command, the captured standard output and the exit code; no target data leaves the lab.

## Implementation

`scripts/proof_harness.py` implements the standard for Python verifiers. `execute()` runs a verifier body, prints the block and returns the exit code, and turns any unexpected exception into `HARNESS_ERROR`. `Run` records observations, controls, assertions and digests, and refuses repeated keys, multiline values and values that look like credentials. `Session` keeps cookies, follows status and meta-refresh redirects, and refuses hosts outside loopback unless given an allow-list. `wait_until_ready()` polls with a deadline. Copy it into the guest together with [the verifier template](../assets/proof-verifier.template.py) and replace the template's marked functions; unmodified, the template exits 2 with a valid block.

A harness in another language prints the same block and uses the same exit codes. Check any captured run:

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\proof_harness.py' check --output '<CAPTURED_STDOUT>' --exit-code <EXIT_CODE>
```

The checker rejects a missing header line, an unknown result, `PASS` with a false assertion or without passing controls, `FAIL` with a failed control or with every assertion true, `INCONCLUSIVE` with passing controls and assertions, `HARNESS_ERROR` without its reason, repeated keys, credential-like values, a `_SHA256` value that is not a full digest, trial counts that disagree with their lines, and an exit code that does not match the result. It reports a block with a `STAND_IN` line as deferred.
