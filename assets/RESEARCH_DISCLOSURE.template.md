# <PRODUCT>: <WEAKNESS> when <DEPLOYMENT_CONDITION_IF_ANY>

| Disclosure | |
| --- | --- |
| Outcome | <Fixed, fixed behind an option, intended behavior, duplicate, or hardening accepted or declined> |
| Affected versions | `<RANGE>` |
| Fixed versions | <FIRST_FIXED_VERSION, or none> |
| Advisory | <ADVISORY_URL, or none> |
| CVE | <CVE_ID, or none> |
| Severity | <Severity>, CVSS 4.0 <SCORE>, <whose assessment> |
| Vector | `<FULL_VECTOR>` |

## Summary

<One paragraph: what the product does wrong, who can do what to whom, the condition it needs and the outcome.>

## Timeline

| Date (UTC) | Event |
| --- | --- |
| <YYYY-MM-DD> | Reported privately through <CHANNEL>. |
| <YYYY-MM-DD> | <Acknowledged, decided, fixed or released.> |
| <YYYY-MM-DD> | Published. |

## Root cause

<The code path from the attacker's input to the effect, in order.>

- [`<PATH>:<START>-<END>`](<PERMALINK_AT_TESTED_COMMIT>): <what these lines do>
- [`<PATH>:<START>-<END>`](<PERMALINK_AT_FIX_COMMIT>): <what the fix changes, when there is one>

## Proof outline

<The conditions, the closure-table steps and the observable result, without a ready-to-run exploit for unpatched installations.>

## Impact and conditions

<Who is affected, what the attacker needs and does not need, and each deployment condition with its evidence.>

## Operator advice

<How to check whether a deployment is affected, and the upgrade or configuration that protects current and fixed versions.>

## Vendor response

> <The vendor's reply, verbatim, with its date.>

<What the response establishes and what it does not.>

## What the research process learned

<Each point of the response traced to the workflow step that should have caught it, and the change that closes the gap.>

## Credits and references

- Researcher: <NAME_AND_LINK>
- <Advisory, CVE, release notes and fix commit links>

<AI assistance, as disclosed in the report.>
