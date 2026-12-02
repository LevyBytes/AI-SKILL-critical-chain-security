# Critical-chain composition

Composition searches reviewed primitives for plausible end-to-end paths. It generates candidates; it never proves exploitability or severity.

## Deterministic search

1. Start with the threat model's `initial_capabilities`; capabilities that deployment conditions provide are available on demand and tracked separately.
2. Select a finding only when each of its preconditions comes from the start, an earlier effect, or a deployment condition.
3. Reject a transition when non-wildcard product, deployment, tenant, or lifecycle values conflict with the accumulated context.
4. Add the finding's effects to the available capabilities.
5. Continue without reusing a finding until `max_depth` is reached.
6. Emit a candidate when at least the minimum length of findings was used, two by default, and the newly available capabilities include a declared `critical_effect`.
7. Label each candidate `unconditional` or `conditional`, with the deployment conditions it used. A candidate counts as a critical candidate only when every condition it used has evidence and a `default` or `common` configuration; otherwise `critical_candidate` is false and `blocked_reasons` says why.
8. Sort and deduplicate output deterministically so repeated runs over identical bytes agree.

A capability earned from an earlier finding does not use the condition that could also provide it, so the same path can appear once unconditional and, shorter, once conditional.

Use the [Script Command Reference](script-command-reference.md) for the bundled helper.

## Single findings

A single finding claimed as critical goes through the same gate as a chain. Run the composer with `--min-length 1` before any critical claim, so a one-step path that reaches a critical effect is emitted for validation instead of skipped. `blocked_at_start` lists findings whose preconditions nothing provides; `conditional_at_start` lists findings reachable at the start only through deployment conditions.

## Invalid links

Reject a chain when it depends on a capability that no earlier step established, combines mutually exclusive configurations, crosses deployments without a demonstrated bridge, changes attacker identity implicitly, assumes a race or user action not represented as a precondition, or treats a mitigation bypass as automatic.

Do not infer that two findings compose because they share a CWE, file, route, data type, severity, or remediation. Do not turn a trusted component's misbehavior into an initial capability to make a path compose.

## Candidate review

For each emitted path, inspect the original findings in order and state:

- the attacker before step one;
- the exact capability gained at each step;
- the evidence that the effect satisfies the next precondition;
- each deployment condition used, its configuration and its evidence;
- the shared deployment, tenant, lifecycle, and configuration;
- controls and counterevidence at every transition;
- uncertainty introduced by static-only conclusions;
- the final security boundary and affected asset.

Send only survivors to [End-to-End Chain Validation](chain-validation.md). Preserve rejected candidates and reasons separately from reportable findings.
