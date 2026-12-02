# Primitive ledger

The primitive ledger converts narrative findings into explicit facts that a deterministic composer can compare without inventing exploit steps.

Start from [the synthetic example](../assets/primitive-ledger.example.json), or from [the conditional example](../assets/primitive-ledger.conditional.example.json) when an attack needs a deployment condition. The [schema](../assets/primitive-ledger.schema.json) documents every field.

## Root fields

| Field | Meaning |
| --- | --- |
| `initial_capabilities` | Only what the product's threat model grants a realistic attacker before exploiting any finding. |
| `deployment_conditions` | Behavior of operator-chosen, trusted components that a finding depends on; optional. |
| `critical_effects` | Effects that justify generating a critical-chain candidate for human validation. |
| `max_depth` | Maximum findings in a candidate path, from `1` through `8`. |
| `findings` | Reviewed primitives derived from source-supported findings. |

## Finding fields

| Field | Meaning |
| --- | --- |
| `id` | Stable upstream finding or candidate identifier. |
| `title` | Concise human-readable failure. |
| `preconditions` | Every capability required before this primitive is reachable. |
| `effects` | New capabilities established if the primitive succeeds. |
| `context` | Product, deployment, tenant, and lifecycle values that must remain compatible across a chain. |
| `evidence` | Nonempty source, test, or artifact references supporting the primitive. |
| `confidence` | `high`, `medium`, or `low`, grounded in the retained evidence. |

## Deployment conditions

A deployment condition records what a trusted component the operator chooses, such as an identity provider, reverse proxy, mail server, database or payment gateway, must do for a finding to be reachable. It is never an attacker capability, so it never goes into `initial_capabilities`.

| Field | Meaning |
| --- | --- |
| `id` | Identifier unique across conditions and findings, such as `DC-1`. |
| `component` | The trusted component, named by role. |
| `condition` | The behavior the attack needs from it, in one sentence. |
| `provides` | Capabilities the condition supplies to findings; not initial capabilities, and not provided by another condition. |
| `configuration` | `default` when the documented default configuration behaves this way, `common` when evidence shows it is common in real deployments, otherwise `uncommon` or `unknown`. |
| `evidence` | References showing the component behaves this way; an empty array records an assumption. |

A synthetic stand-in built to misbehave is not evidence for a condition: it proves the target's code path, not that real components behave that way. Evidence comes from the component's documentation, its default configuration or a real instance in a realistic configuration.

## Evidence format

Write source evidence as `relative/path:start-end` from the repository root at the reviewed commit, such as `internal/auth/login.go:94-108`, or `path:line` for one line. [Source permalinks](reporting/private-report.md#root-cause-permalinks) turns those entries into commit-pinned links and checks the ranges. Other evidence, such as test names, artifact paths or URLs, stays as written and is listed separately.

## Capability naming

Use lowercase underscore-separated security facts such as `network_unauthenticated`, `read_application_config`, `valid_reset_token`, `administrator_session`, or `execute_server_code`. Name an effect only when the evidence establishes it.

Do not encode a wished-for action, severity label, CWE, or vague outcome such as `compromise`. Split distinct capabilities when downstream findings require different facts.

## Context compatibility

Use exact stable identifiers when known. An absent value or `*` is unspecified, not proof that two contexts match. The deterministic helper permits a wildcard, but human review must confirm that the path occurs in one realistic deployment and lifecycle.

Tenant crossing is an effect or boundary claim, not permission to merge different tenants. Authentication state and roles usually belong in capabilities rather than context.

## Review gate

Before composition, verify every precondition and effect against the original finding, reject duplicate IDs, keep proof gaps visible, and exclude primitives whose only support is another model's conclusion. Check that no initial capability hides a deployment condition, and that each condition's configuration value matches its evidence.
