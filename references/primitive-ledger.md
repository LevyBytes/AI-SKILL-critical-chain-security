# Primitive ledger

The primitive ledger converts narrative findings into explicit facts that a deterministic composer can compare without inventing exploit steps.

Start from [the synthetic example](../assets/primitive-ledger.example.json).

## Root fields

| Field | Meaning |
| --- | --- |
| `schema_version` | Integer `1`. |
| `initial_capabilities` | Capabilities the authorized threat model grants before exploiting any finding. |
| `critical_effects` | Effects that justify generating a critical-chain candidate for human validation. |
| `max_depth` | Maximum findings in a candidate path, from `2` through `8`. |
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

## Capability naming

Use lowercase underscore-separated security facts such as `network_unauthenticated`, `read_application_config`, `valid_reset_token`, `administrator_session`, or `execute_server_code`. Name an effect only when the evidence establishes it.

Do not encode a wished-for action, severity label, CWE, or vague outcome such as `compromise`. Split distinct capabilities when downstream findings require different facts.

## Context compatibility

Use exact stable identifiers when known. An absent value or `*` is unspecified, not proof that two contexts match. The deterministic helper permits a wildcard, but human review must confirm that the path occurs in one realistic deployment and lifecycle.

Tenant crossing is an effect or boundary claim, not permission to merge different tenants. Authentication state and roles usually belong in capabilities rather than context.

## Review gate

Before composition, verify every precondition and effect against the original finding, reject duplicate IDs, keep proof gaps visible, and exclude primitives whose only support is another model's conclusion.
