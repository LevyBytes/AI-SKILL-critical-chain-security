# End-to-end chain validation

Validate the complete path, not merely its strongest individual finding. A single finding claimed as critical is a one-step path and goes through the same validation.

## Closure table

Record one row per transition with the prior capability, finding ID, required precondition, observed effect, shared context, validation method, evidence, counterevidence, and disposition. For a conditional path, add one row per deployment condition with the component, the condition, its configuration and its evidence.

Use `supported`, `rejected`, or `deferred`. A single rejected transition defeats the chain; a deferred transition prevents a confirmed-critical conclusion.

## Validation order

1. Re-read the source evidence for every primitive.
2. Read the design-intent and novelty verdicts in the [novelty receipt](novelty-check.md). A documented design choice is not critical unless the report shows it is unsafe under the product's own threat model; otherwise it becomes a hardening request. A public duplicate or fix ends the report.
3. Confirm one realistic attacker can perform the steps in order without an unrecorded privilege, session, user action, race, or deployment change.
4. Confirm each effect is the same security fact required by the next step, not merely a similar label.
5. Check relevant controls, sibling routes, alternate guards, state transitions, revocation, cleanup, and configuration defaults.
6. Prefer the smallest authorized end-to-end proof through the real interface when static evidence leaves a material gap; build it to the [Proof Harness Standard](proof-harness-standard.md).
7. Use synthetic data inside the [OpenVMM](source-provenance.md#openvmm) guest, never on the host; retain commands and observed results without secrets.
8. Recalculate severity from the complete path and the affected product policy.

## Synthetic stand-ins

A synthetic stand-in for a third-party component, such as an identity provider, mail server, payment gateway or proxy built to misbehave, proves the target's code path, not that real components behave that way. The transition or condition it covers stays `deferred` until a real component in a realistic or default configuration shows it, and a deferred row prevents a confirmed-critical result.

## Critical-only gate

A candidate is reportable as critical only when the path is realistically reachable, requires no excluded privilege or implausible condition, crosses a meaningful security boundary, and produces critical product impact under the applicable policy.

A path whose impact depends on a trusted component being misconfigured is not critical unless that configuration is the documented default or shown to be common. Name the condition in the report's title and summary. CVSS 4.0 `AT:P` records the condition; it does not discharge this rule.

Score the vulnerable system and subsequent systems from demonstrated consequences; do not set availability, confidentiality, integrity, or subsequent-system impacts from possibility alone. See [Severity scoring](reporting/severity-scoring.md).

If the chain is valid but below critical, preserve it as a lower-severity finding without presenting it as the current reporting target.

## Dynamic proof

Dynamic proof requires separate authorization. Browser-dependent proof follows [OpenVMM-only Interceptor adapter](interceptor-vm-adapter.md). Do not contact public systems, send destructive requests, persist access, exfiltrate real records, or continue after the minimum evidence is obtained.

## Final result

Return the chain title, ordered finding IDs, validated attacker path, exact context, critical impact, severity method, proof status, retained artifacts, counterevidence, remaining uncertainty, and the smallest remediation that breaks the chain. Add the design-intent finding with its citations, each deployment condition with its evidence, the novelty search's scope and date, and how the affected range was established. [Private report](reporting/private-report.md) turns this result into a report.
