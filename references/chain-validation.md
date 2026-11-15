# End-to-end chain validation

Validate the complete path, not merely its strongest individual finding.

## Closure table

Record one row per transition with the prior capability, finding ID, required precondition, observed effect, shared context, validation method, evidence, counterevidence, and disposition.

Use `supported`, `rejected`, or `deferred`. A single rejected transition defeats the chain; a deferred transition prevents a confirmed-critical conclusion.

## Validation order

1. Re-read the source evidence for every primitive.
2. Confirm one realistic attacker can perform the steps in order without an unrecorded privilege, session, user action, race, or deployment change.
3. Confirm each effect is the same security fact required by the next step, not merely a similar label.
4. Check relevant controls, sibling routes, alternate guards, state transitions, revocation, cleanup, and configuration defaults.
5. Prefer the smallest authorized end-to-end proof through the real interface when static evidence leaves a material gap.
6. Use synthetic data and a disposable environment; retain commands and observed results without secrets.
7. Recalculate severity from the complete path and the affected product policy.

## Critical-only gate

A candidate is reportable as critical only when the path is realistically reachable, requires no excluded privilege or implausible condition, crosses a meaningful security boundary, and produces critical product impact under the applicable policy.

Use CVSS 4.0 when a receiving program requests it. Score the vulnerable system and subsequent systems from demonstrated consequences; do not set availability, confidentiality, integrity, or subsequent-system impacts from possibility alone.

If the chain is valid but below critical, preserve it as a lower-severity finding without presenting it as the current reporting target.

## Dynamic proof

Dynamic proof requires separate authorization. Browser-dependent proof follows [VM-Only Interceptor Adapter](interceptor-vm-adapter.md). Do not contact public systems, send destructive requests, persist access, exfiltrate real records, or continue after the minimum evidence is obtained.

## Final result

Return the chain title, ordered finding IDs, validated attacker path, exact context, critical impact, severity method, proof status, retained artifacts, counterevidence, remaining uncertainty, and the smallest remediation that breaks the chain.
