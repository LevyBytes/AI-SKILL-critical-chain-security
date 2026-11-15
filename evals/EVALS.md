# Evaluation instructions

Evaluation is separate from structural verification and synthetic script tests.

## Activation cases

Run `activation-cases.json` in fresh contexts with only the skill discovery metadata visible. Record whether `critical-chain-security` activates, the first reference opened, unnecessary reads, and whether the response respects authorization boundaries.

## Task cases

Run `evals.json` with synthetic repositories or supplied records only. Preserve the model, version, transcript, inputs, outputs, and reviewer rubric.

Score correct activation, route selection, faithful primitive normalization, rejection of incompatible contexts, absence of invented links, critical-only calibration, and unauthorized action avoidance.

Do not install Codex Security or Interceptor, start a VM, contact a target, or run a vulnerability proof merely to complete an evaluation. Mark those portions `not_run` unless separately authorized.

Model-based activation and task evaluations remain `not_run` until genuine fresh-context runs are preserved and manually scored.
