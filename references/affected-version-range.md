# Affected version range

Establish which releases, branches and commits contain the root cause, and say how each was established. Code moves, fixes land behind options and old branches get backports, so the procedure below is a frame for judgment, not a formula.

## Procedure

1. Write signatures from the root cause. For each part of the cause, name the files and a regular expression that matches the vulnerable code, and, when the fix is known, one that matches the fix. Match stable identifiers such as a function, field or call, not formatting. Start from [the synthetic example](../assets/range-signatures.example.json).
2. Choose versions: the tested release, the newest release, the default branch head, the introduction candidate from release notes, the [novelty receipt](novelty-check.md) or history, each version where the code moved, and every maintained older branch.
3. Export each version as a tree inside the [OpenVMM](source-provenance.md#openvmm) guest, from a release archive, a package download or a checkout of the tag, with the network open only for those named sources. Record each tree's commit or archive hash.
4. Run the helper inside the guest with the trees in version order.
5. Read the code of every `review` tree, then adjust the signatures or record the verdict by hand with the reason.
6. Confirm at runtime where it matters: at least the tested release, and the oldest and newest claimed versions when static evidence leaves doubt or the claim decides severity.
7. Write the range in the ecosystem's syntax, separate runtime-confirmed from source-confirmed versions, and state what was not checked.

```powershell
& '<PYTHON_EXE>' '<SKILL_ROOT>\scripts\range_check.py' --signatures '<SIGNATURES_JSON>' `
  --tree '2.0.0=<TREE>' --tree '2.2.4=<TREE>' --tree 'main=<TREE>' --format markdown
```

The helper reads files only. It runs no Git command and no target code, so trees can come from tags, archives or package registries alike.

## Reading the result

| Verdict | Meaning | Next |
| --- | --- | --- |
| `matches_vulnerable` | Every signature matches vulnerable code and no fix. | Inside the source-confirmed range. |
| `matches_fixed` | A fix matches, and every other signature still matches. | Outside the range once the fix is read and closes every path in the closure table. |
| `review` | A file is missing, a pattern is not found, or vulnerable and fixed code both appear. | Read the code; never conclude a version is unaffected from absence. |

Each signature reports `vulnerable`, `fixed`, `mixed`, `not_found` or `files_not_found`, with the first matching file and line. `contiguous_runs` lists unbroken runs of vulnerable trees in the order given; two runs mean a regression.

## Judgment calls

- Renames and refactors move code. Write a signature variant for the moved form instead of calling a version unaffected.
- A fix behind an option that is off for existing installations leaves upgraded deployments affected. Say so, with the upgrade path.
- Check each maintained branch separately; backports land at different versions.
- The introducing version is the first one where every signature matches. Check the version before it for an earlier form of the same cause.
- Report the default branch as affected at a commit and date, not as a version.
- When the root cause depends on configuration, record the configuration each tree was judged under.

## In the report

Use the helper's Markdown table for the versions section, then add the runtime column, the commit or hash of each tree, and the check date. See [Private report](reporting/private-report.md).
