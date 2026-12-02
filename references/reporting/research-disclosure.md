# Research disclosure

A research disclosure is the public record of finished coordinated-disclosure work: what was found, what the vendor decided, what operators should do and what the research process learned. Write it as `RESEARCH_DISCLOSURE.md` from [the template](../../assets/RESEARCH_DISCLOSURE.template.md), for a repository, a discussion post or a supplement to an advisory.

## When to publish

- After a fixed release, an agreed publication date or a final vendor decision, such as intended behavior or duplicate, following the program's disclosure policy.
- After telling the maintainer, with a link to the published advisory when one exists.
- Not while users have neither a fix nor a protective configuration, unless the policy allows it and the disclosure gives operators that configuration.

## Outcomes

| Outcome | The disclosure gives |
| --- | --- |
| Fixed | Affected and fixed versions, the fix commit or release, the advisory and CVE, and upgrade advice. |
| Fixed behind an option | The option, its default for new and for upgraded installations, and the setting operators should choose. |
| Intended behavior | The vendor's position, verbatim and dated, the deployments it leaves exposed and the configuration that protects them. |
| Duplicate | The earlier report or advisory when it is public, and what this work added, if anything. |
| Hardening accepted or declined | The default named in the request and the safer setting. |

## Contents

- Summary: the product, the affected versions, the weakness in plain words, the condition it needs and the outcome.
- Timeline: the reported, acknowledged, decided, fixed and published dates in UTC.
- Root cause with commit-pinned links to the vulnerable code and, for a fix, to the change; see [Root cause permalinks](private-report.md#root-cause-permalinks).
- Severity: the score and the full vector, labeled by whose assessment it is, beside any vendor, CNA or platform score; a [severity card](severity-card.md) can carry it.
- Proof outline: the conditions, the steps at the level of the closure table and the observable result, without a ready-to-run exploit for unpatched installations.
- Operator advice: who is affected, how to check and what protects current and fixed versions.
- The vendor's response, quoted with its date, and the post-evaluation from [Vendor response](vendor-response.md#post-evaluation): the workflow step that should have caught each point and the change that closes the gap.
- Credits and references: the researcher, the maintainers, the advisory, the CVE, release notes and the fix commit.

## Rules

- Publish only facts that are public or that the vendor agreed may be published, and quote the vendor exactly.
- Keep every proof synthetic, as in the report: no production origin, real account, credential, cookie, token or private database.
- Separate what was demonstrated from what is inferred, and name every deployment condition the impact depends on.
- Disclose AI assistance the same way the report did.
- Publishing is the researcher's action: draft, then stop for review.
