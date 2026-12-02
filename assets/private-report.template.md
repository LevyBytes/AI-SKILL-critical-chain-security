# <PRODUCT> private vulnerability report

Channel: <PRIVATE_REPORTING_URL_OR_ADDRESS>. Confirm the channel is private and the signed-in author is the researcher before entering any field.

## Title

```text
<WEAKNESS> in <COMPONENT> lets <ACTOR> <EFFECT> when <DEPLOYMENT_CONDITION_IF_ANY>
```

## Summary

<One paragraph: what the product does wrong, at the root cause, in its own terms.>

<One paragraph: who can do what to whom, the security boundary crossed, and every condition the attack needs.>

<One paragraph: the version confirmed at runtime and the configuration it was confirmed under, and where the condition does not apply.>

## Details

<The code path from the attacker's input to the effect, in order.>

- [`<PATH>:<START>-<END>`](<PERMALINK_AT_TESTED_COMMIT>): <what these lines do>
- [`<PATH>:<START>-<END>`](<PERMALINK_AT_TESTED_COMMIT>): <what these lines do>

| Versions and evidence | |
| --- | --- |
| Runtime confirmed release | <VERSION> |
| Release commit | `<FULL_COMMIT>` |
| Source confirmed range | <FIRST_VERSION> through <LAST_VERSION> |
| Default branch when checked on <UTC_DATE> | `<FULL_COMMIT>`, <still affected or fixed> |

<Conditions and scope: each deployment condition with its evidence; what the report does not claim; what was not tested.>

<Suggested remediation: the smallest change that breaks the path, then the structural fix.>

<details>
<summary>Proof of concept: tested environment, identities, steps and result</summary>

<br>

<Tested environment: artifact, its hash and commit, operating system, isolation, network state and loopback addresses.>

<Identities: the synthetic victim and attacker identities and the only values they share.>

1. <Step>
2. <Step>
3. <Step>

**Expected:** <the secure behavior>

**Observed:** <the demonstrated behavior>

```text
<VERBATIM_RESULT_BLOCK>
```

No production origin, real account, credential, cookie, token, or private database is included in this report.

</details>

## Impact

<The weakness class and the deployments it affects.>

<What the attacker needs and does not need: network position, knowledge, accounts, victim interaction, conditions.>

<What the proof demonstrated, and the consequence that follows from it with its evidence.>

<The metric rationale for impacts set to High and for impacts left at None.>

## Novelty and design intent

<Search scope and UTC date from the novelty receipt, the design-intent verdict with citations, and the statement that private duplicates cannot be ruled out.>

## Classification

| Classification | |
| --- | --- |
| Package | `<PACKAGE>` (<ECOSYSTEM>) |
| Affected versions | `<RANGE_IN_ECOSYSTEM_SYNTAX>` |
| Patched versions | <blank until a fixed release exists> |
| Weakness | <CWE-ID> <CWE name>, proposed |
| Severity | <Severity>, CVSS 4.0 <SCORE>, the reporter's assessment |
| Vector | `<FULL_VECTOR>` |

Calculator selections to confirm on the form, copied from the severity receipt's `base_selections`:

- Attack Vector: <VALUE_NAME>
- Attack Complexity: <VALUE_NAME>
- Attack Requirements: <VALUE_NAME>
- Privileges Required: <VALUE_NAME>
- User Interaction: <VALUE_NAME>
- Vulnerable System Confidentiality: <VALUE_NAME>
- Vulnerable System Integrity: <VALUE_NAME>
- Vulnerable System Availability: <VALUE_NAME>
- Subsequent System Confidentiality: <VALUE_NAME>
- Subsequent System Integrity: <VALUE_NAME>
- Subsequent System Availability: <VALUE_NAME>

## Coordination, AI assistance and credit

<Coordination request: keep details private until a fix or an agreed date; ask for the affected and fixed versions and the advisory and CVE plan, without assuming acceptance.>

<AI assistance, when the program asks: what the assistance covered, and what the researcher personally directed, reviewed and confirmed.>

<Credit: the exact name and link the researcher asks for, and a request to be told before publication.>

## Final review gate

- [ ] The channel is private and visible only to maintainers and invited collaborators.
- [ ] The signed-in author is the researcher.
- [ ] The form's severity is <Severity>, and its calculator shows <SCORE> for the vector.
- [ ] Every calculator selection matches the list under Classification; a matching score alone does not prove the selections match.
- [ ] Package, ecosystem, affected versions and weakness match the classification, and the form lists no affected product the classification does not.
- [ ] Patched versions stays blank until a fixed release exists.
- [ ] Any AI-assistance disclosure the form asks for, such as a checkbox, matches the AI assistance statement.
- [ ] No secret, personal data or production artifact is attached.
- [ ] Stop before submitting; the researcher submits.
