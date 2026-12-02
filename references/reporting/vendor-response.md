# Vendor response

A vendor's reply is evidence about the product and about the review. Record it, check what it changes, give operators what they need, and feed every gap it exposes back into the workflow. Start a record from [the template](../../assets/vendor-response.template.md).

## Record

Keep the response verbatim with its date and channel, and name the responder by role. Then classify it.

| Response | It establishes | It does not establish |
| --- | --- | --- |
| Accepted | The vendor agrees a security fix is needed. | The final severity, CVE or timeline, until stated. |
| Fixed | A change exists. | That it closes every path, or that it is on by default. |
| Duplicate | Someone reported it first. | That the earlier report covered every path in this one. |
| Intended behavior | The vendor's threat model includes or accepts it. | That every deployment is safe; operators may still need advice. |
| Out of scope | The program will not handle it. | That the behavior is safe. |
| Needs information | The report did not settle something for the vendor. | Rejection; answer the exact question. |
| Disputed severity | The vendor scores it differently. | Which score is right; compare the rationales. |
| No response | Nothing yet. | Acceptance or rejection; follow the program's timeline. |

## Check the fix

Find the commit or release, read it, and check it against the closure table: does it break every path, including sibling routes? Record the default for new installations and for upgraded ones, any configuration migration, the first fixed version, and whether an advisory or CVE will be published. A fix behind an option that upgrades leave off protects new installations only.

## Next actions

- Answer a request for information with the exact evidence asked for.
- When the vendor accepts the behavior as intended but its defaults are unsafe, file a hardening request naming the default and the safer setting.
- Write operator advice: who is affected, how to check, and the configuration or upgrade that protects them, for both current and fixed versions.
- When the vendor declines and the program or policy allows, a CVE can be requested from a CNA whose scope covers the product, or the CNA of last resort, recording the vendor's position.
- Publish only after a fixed release, an agreed date or a final vendor decision, and tell the maintainer before the research disclosure. Every external message and publication is the researcher's action.

## Post-evaluation

Trace each point of the response to the step of this workflow that should have caught it, such as the [novelty check](../novelty-check.md) for intended behavior or a duplicate, a [deployment condition](../primitive-ledger.md#deployment-conditions) for a trusted-component dependency, or the [critical-only gate](../chain-validation.md#critical-only-gate) for a disputed severity. Record the gap and the change that closes it, and add an evaluation case modeled on the report.

## Research disclosure

Publish the outcome as a [research disclosure](research-disclosure.md) after the fix, the agreed date or the final decision, with the post-evaluation and operator advice; [Severity card](severity-card.md) makes the image.
