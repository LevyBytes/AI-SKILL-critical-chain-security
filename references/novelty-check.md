# Novelty check

Check what is already public and what the product says it intends before acquiring sources into a lab, and again before submitting. The check takes minutes; a lab, a proof and a report built on a documented design choice or a known duplicate take hours and end as a closed report.

## When to run it

- After the [authorization gate](safe-authority-boundaries.md) and before any lab acquisition, using the candidate behavior and code paths from source review.
- Again just before submission, because advisories, fixes and discussions appear while the work is in progress.
- Again when a maintainer's reply cites documentation, earlier reports or a fix; see [Vendor response](reporting/vendor-response.md).

## Collect the receipt

`scripts/novelty_check.py` writes a dated JSON receipt with every source it checked, every match and empty judgment fields.

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\novelty_check.py' plan --subject '<SHORT_SUBJECT>' --repository '<OWNER>/<NAME>' `
  --term '<FIELD_OR_FUNCTION>' --term '<DOCUMENTED_PHRASE>' --path '<RELATIVE_SOURCE_PATH>' `
  --package '<ECOSYSTEM>:<PACKAGE>' --docs '<LOCAL_SOURCE_EXPORT>' --output '<RECEIPT_JSON>'
```

`plan` makes no network request. It lists each query with a browse URL and the equivalent `gh` arguments, and scans the README, changelog, release, security, upgrade and docs files of a local export for the terms. `collect --network github` runs the same queries read-only through an authenticated GitHub CLI: the repository profile and security policy, private vulnerability reporting status, published repository advisories, global advisories for the package, release notes, issues and pull requests, discussions, and recent commits touching each path. Use `collect` only when the owner has authorized GitHub as a named external service. Otherwise run the plan's queries by hand and record each result, with status `ok`, `skipped` or `error` and a note for the last two.

Choose terms a maintainer or another researcher would write: the claim or field name, the documented phrase for the behavior, the weakness in plain words and the function at the root cause. Few precise terms find more than many vague ones, and each term adds two search queries.

## Judge design intent

Read every release note, changelog and documentation match in context, then record one verdict with citations.

| Verdict | Meaning | Consequence |
| --- | --- | --- |
| `documented` | The behavior is described as intended. | Not critical unless the report shows the design is unsafe under the product's own threat model; write that argument in `threat_model_argument`, otherwise file a hardening request. |
| `contradicted` | The documentation promises the opposite. | Strong support for a vulnerability; cite the promise in the report. |
| `undocumented` | Nothing describes the behavior. | No inference either way; validation still has to establish impact. |
| `unclear` | Matches exist but do not settle intent. | Treat as undocumented and say so in the report. |

When the attack needs a component the operator chooses and trusts, such as an identity provider, proxy, mail server or database, to behave in a particular way, that behavior is a deployment condition, not an attacker capability. Record it in the ledger's `deployment_conditions`; see [Primitive Ledger](primitive-ledger.md).

## Judge novelty

| Verdict | Use when |
| --- | --- |
| `no_public_match` | No advisory, issue, pull request, discussion, release note or commit describes the behavior. |
| `related_public_report` | Something public touches the same code or idea without settling it. |
| `public_duplicate` | A public report or advisory describes the same behavior. |
| `fixed_publicly` | A release, commit or option already addresses it. |

List the related items. A public duplicate or a public fix ends a new report; deprioritize or stop, and when a fix exists, check its default for new and upgraded installs instead. Private reports, embargoed advisories and maintainers' inboxes cannot be searched, so every report states the search scope and date and that private duplicates cannot be ruled out.

## Rate visibility

Visibility estimates how many others have probably found the same thing. Rate it `high`, `medium` or `low` and list the factors.

- Raises visibility: a single-step flaw in the main authentication, upload or permission path of a popular, active project; a pattern with a well-known name; behavior visible from the documentation or the login screen.
- Lowers visibility: a multistep chain across components, a rarely read path, an interaction between two features or between the product and its deployment, a recent regression.

High visibility with a single step lowers the priority unless the novelty search is clean and the impact is unusual. When choosing what to pursue next, prefer chains and less-read paths.

## Decide and validate

Record one action and its reason: `proceed`, `proceed_as_hardening`, `deprioritize` or `stop`. Then validate the receipt.

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\novelty_check.py' validate --receipt '<RECEIPT_JSON>'
```

Validation fails when a source is still `not_run`, a skipped or failed source has no note, a verdict is missing, a documented or contradicted intent has no citation, a related, duplicate or fixed verdict lists nothing, a visibility rating has no factors, a decision has no reason, documented behavior proceeds without a threat-model argument, or a public duplicate or public fix proceeds. Keep the receipt with the audit evidence and cite its date and scope in the report. The [synthetic example](../assets/novelty-receipt.example.json) passes validation.

## Choose what to audit

Before choosing a target, `screen` compares candidate repositories on public signals: stars and forks, the last push, archive state, a security policy, private vulnerability reporting and published advisories. Like `plan`, it runs no query without `--network github`, and its GitHub queries are read-only.

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\novelty_check.py' screen --repository '<OWNER>/<NAME>' --repository '<OWNER>/<NAME>' `
  --output '<SCREEN_JSON>' --markdown '<SCREEN_MD>'
```

Fill the judgment columns yourself, with reasons: which surfaces cross trust boundaries, how many components could chain, what the lab costs, and how likely a duplicate is given the visibility factors above. Prefer a project with a private reporting route and an active maintainer, and never rank candidates by expected bounty.
