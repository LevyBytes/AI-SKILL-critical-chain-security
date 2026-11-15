# Critical-chain composition

Composition searches reviewed primitives for plausible end-to-end paths. It generates candidates; it never proves exploitability or severity.

## Deterministic search

1. Start with the threat model's `initial_capabilities`.
2. Select a finding only when all of its preconditions are already available.
3. Reject a transition when non-wildcard product, deployment, tenant, or lifecycle values conflict with the accumulated context.
4. Add the finding's effects to the available capabilities.
5. Continue without reusing a finding until `max_depth` is reached.
6. Emit a candidate only when at least two findings were used and the newly available capabilities include a declared `critical_effect`.
7. Sort and deduplicate output deterministically so repeated runs over identical bytes agree.

Use the [Script Command Reference](script-command-reference.md) for the bundled helper.

## Invalid links

Reject a chain when it depends on a capability that no earlier step established, combines mutually exclusive configurations, crosses deployments without a demonstrated bridge, changes attacker identity implicitly, assumes a race or user action not represented as a precondition, or treats a mitigation bypass as automatic.

Do not infer that two findings compose because they share a CWE, file, route, data type, severity, or remediation.

## Candidate review

For each emitted path, inspect the original findings in order and state:

- the attacker before step one;
- the exact capability gained at each step;
- the evidence that the effect satisfies the next precondition;
- the shared deployment, tenant, lifecycle, and configuration;
- controls and counterevidence at every transition;
- uncertainty introduced by static-only conclusions;
- the final security boundary and affected asset.

Send only survivors to [End-to-End Chain Validation](chain-validation.md). Preserve rejected candidates and reasons separately from reportable findings.
