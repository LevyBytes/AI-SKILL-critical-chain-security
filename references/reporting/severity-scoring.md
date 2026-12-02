# Severity scoring

Score after the path is validated, from demonstrated consequences. A score is reproducible only when the vector, the calculator revision and files, and the receipt hash are fixed.

## Evidence first

Write down the attacker, required privileges, user action, attack requirements, affected security boundary, and demonstrated confidentiality, integrity, and availability effects. Select metrics from that evidence. Do not tune a vector to a desired severity or bounty tier.

## Severity case

Record the decision in a severity case: the selected vector, one rationale per Base metric, every alternative vector weighed with what it changes and why it was not selected, and the deployment conditions the score depends on. Start from [the synthetic example](../../assets/severity-case.example.json).

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\calculate_severity.py' --case '<CASE_JSON>' `
  --first-calculator '<REVIEWED_FIRST_CHECKOUT>' --output '<RECEIPT_JSON>' --pretty
```

The receipt scores the selected vector and each alternative, and reports the score range and whether severity changes across them. When it changes, the report says which metric decides the severity and why the selected value holds. The case is refused when a Base metric lacks a rationale, an alternative lacks its reason, or an alternative repeats the selected vector in another order.

## The calculator

Scoring runs a local checkout of FIRST's CVSS 4.0 reference calculator through Node; the script computes no score itself and refuses a vector that does not begin with `CVSS:4.0/`. The calculator refuses missing, repeated, unordered and unknown metrics. The script checks the SHA-256 of the five scoring files against the pinned revision recorded in [Source Provenance](../source-provenance.md) and refuses any other files unless `--allow-unpinned` is given, which records the score as unpinned. It reads the checkout's commit from its metadata files without running Git.

Running the checkout executes its JavaScript, so acquire and run it inside the OpenVMM guest, never on the host, after reviewing it, as in [Lab phases](../lab-phases.md). Exit `2` means invalid input; exit `3` means the calculator could not run, returned an invalid result, or was not the pinned revision.

## Metric guidance

- Set all eleven Base metrics: `AV`, `AC`, `AT`, `PR`, `UI`, `VC`, `VI`, `VA`, `SC`, `SI`, and `SA`. `N` is an explicit no-impact value, not an unfilled metric.
- The Vulnerable System is the application or containing unit whose security policy the vulnerability violates. Use Subsequent System metrics only for direct effects outside that boundary.
- `AT:P` records that a deployment condition or other requirement outside the attacker's control must hold. It does not make a trusted component's misconfiguration acceptable as critical; the [critical-only gate](../chain-validation.md#critical-only-gate) still applies.
- Score the reasonable end state of successful exploitation. A nondestructive proof may establish control without exercising every destructive action, but any inferred impact still needs source or capability evidence.
- Availability measures operation of the service, not deletion or alteration of its data. Set `VA:H` only when the attacker can persistently or completely deny access to the Vulnerable System, or cause an equivalent serious operational loss.
- Keep `SC`, `SI`, and `SA` at `N` when disclosure and administrator takeover stay inside the vulnerable application; do not assume operating-system, browser, or downstream-service compromise.

## Reporting the score

- Publish the score and the full vector together, with the standard version and nomenclature, such as `CVSS-B`, so anyone can recompute the score.
- Keep the metric rationale and the alternatives beside the receipt.
- Say whose score it is, and distinguish the researcher's, vendor's, CNA's and platform's scores when they differ.
- After entering the vector in a receiving form's calculator, confirm its score and each of its selections against the receipt. The receipt's `base_selections` lists every Base metric and value by its specification name, in order, because many vectors share one score.

## Sources

- [FIRST CVSS v4.0 specification](https://www.first.org/cvss/v4.0/specification-document)
- [FIRST CVSS v4.0 reference calculator](https://github.com/FIRSTdotorg/cvss-v4-calculator)
