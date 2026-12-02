#!/usr/bin/env python3
"""Calculate reproducible CVSS receipts for one vector or a severity case, without downloading code."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


VECTOR_PREFIX = "CVSS:4.0/"
IMPACT_NAMES = {"H": "High", "L": "Low", "N": "None"}
# Base metrics in specification order, with the names the specification prints, so each calculator selection on a
# reporting form can be checked against the receipt: a matching score alone does not prove the selections match.
BASE_NAMES = (
    ("AV", "Attack Vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    ("AC", "Attack Complexity", {"L": "Low", "H": "High"}),
    ("AT", "Attack Requirements", {"N": "None", "P": "Present"}),
    ("PR", "Privileges Required", {"N": "None", "L": "Low", "H": "High"}),
    ("UI", "User Interaction", {"N": "None", "P": "Passive", "A": "Active"}),
    ("VC", "Vulnerable System Confidentiality", IMPACT_NAMES),
    ("VI", "Vulnerable System Integrity", IMPACT_NAMES),
    ("VA", "Vulnerable System Availability", IMPACT_NAMES),
    ("SC", "Subsequent System Confidentiality", IMPACT_NAMES),
    ("SI", "Subsequent System Integrity", IMPACT_NAMES),
    ("SA", "Subsequent System Availability", IMPACT_NAMES),
)
BASE_METRICS = tuple(metric for metric, _, _ in BASE_NAMES)
V4_FILES = (
    "metrics.js", "cvss_lookup.js", "max_composed.js",
    "max_severity.js", "cvss_score.js",
)
# FIRST's CVSS v4.0 calculator: the reviewed upstream revision and the SHA-256 of each scoring file.
PINNED_FIRST = {
    "repository": "https://github.com/FIRSTdotorg/cvss-v4-calculator",
    "commit": "c5b0d409ae9f57c44264c6ce5f27d89298e1d32a",
    "files": {
        "metrics.js": "99ee2643587071bf744cd090c4bb2db58d523ed0276efd809871b00a12985a4c",
        "cvss_lookup.js": "d533fe625d95e15b7b488a4bf93dab5f7df16b7e38b0c8ee01281d7b31a8165e",
        "max_composed.js": "be707cc82c17993a04a84e47b1a8aaa1d0d212b56852254659ce77fd7d959f63",
        "max_severity.js": "f838ecb41bfd5114456e7fa7df8a8449ca2735c176867886fa34bd011dee0b24",
        "cvss_score.js": "453ce6767b5c3939b51d1f21315f2649e47b5abeca674be287e94b524472a1bc",
    },
}
HEX_COMMIT = re.compile(r"^[0-9a-fA-F]{40,64}$")


def hidden_window() -> dict[str, int]:
    """Start console children without opening a console window on Windows."""
    return {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}


class ScoreError(ValueError):
    """Invalid vector, case or local input."""


class ExternalCalculatorError(RuntimeError):
    """A supplied external reference calculator could not run or was not the pinned revision."""


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _with_receipt_hash(result: dict[str, Any]) -> dict[str, Any]:
    receipt = {
        "receipt_hash_algorithm": "SHA-256",
        "receipt_hash_scope": "canonical JSON excluding receipt_sha256",
        "result": result,
    }
    receipt["receipt_sha256"] = hashlib.sha256(_canonical_json(receipt)).hexdigest()
    return receipt


def _severity(score: float) -> str:
    if score == 0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def base_selections(vector: str) -> list[dict[str, str]]:
    """Each Base metric of a scored vector with its specification name and value name, in specification order."""
    values = dict(part.split(":", 1) for part in vector.strip().split("/")[1:] if ":" in part)
    selections = []
    for metric, name, words in BASE_NAMES:
        if values.get(metric) not in words:
            raise ScoreError(f"vector lacks a valid Base metric {metric}")
        selections.append({"metric": metric, "name": name, "value": values[metric], "value_name": words[values[metric]]})
    return selections


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _checkout_commit(root: Path) -> str | None:
    """Read a checkout's HEAD commit from its metadata files, without running Git."""
    head = root / ".git" / "HEAD"
    if not head.is_file():
        return None
    value = head.read_text(encoding="ascii", errors="strict").strip()
    if value.startswith("ref: "):
        ref = value[5:]
        ref_path = root / ".git" / Path(ref)
        if ref_path.is_file():
            value = ref_path.read_text(encoding="ascii", errors="strict").strip()
        else:
            packed = root / ".git" / "packed-refs"
            if packed.is_file():
                matches = [line.split(" ", 1)[0] for line in packed.read_text(encoding="ascii").splitlines()
                           if line.endswith(" " + ref)]
                value = matches[0] if len(matches) == 1 else ""
    return value.lower() if HEX_COMMIT.fullmatch(value) else None


NODE_ADAPTER = r"""
const fs = require('fs'); const path = require('path'); const vm = require('vm');
const root = path.resolve(process.argv[1]); const vector = process.argv[2];
const files = ['metrics.js','cvss_lookup.js','max_composed.js','max_severity.js','cvss_score.js'];
const ctx = {}; vm.createContext(ctx);
for (const name of files) vm.runInContext(fs.readFileSync(path.join(root,name),'utf8'),ctx,{filename:name});
if (!vector.startsWith('CVSS:4.0/')) throw new Error('vector must begin with CVSS:4.0/');
const order = Object.keys(ctx.expectedMetricOrder); const selected = {};
for (const metric of order) selected[metric] = 'X';
let prior = -1;
for (const item of vector.split('/').slice(1)) {
  const pieces = item.split(':'); if (pieces.length !== 2) throw new Error('invalid metric component');
  const [metric,value] = pieces; const index = order.indexOf(metric);
  if (index < 0) throw new Error('unknown metric: ' + metric);
  if (index <= prior) throw new Error('metrics are duplicated or out of specification order');
  if (!ctx.expectedMetricOrder[metric].includes(value)) throw new Error('invalid value for ' + metric);
  selected[metric] = value; prior = index;
}
for (const metric of order.slice(0,11)) if (selected[metric] === 'X') throw new Error('missing Base metric: '+metric);
const macro = ctx.macroVector(selected);
const score = ctx.cvss_score(selected,ctx.cvssLookup_global,ctx.maxSeverity,macro);
const severity = score === 0 ? 'NONE' : score < 4 ? 'LOW' : score < 7 ? 'MEDIUM' : score < 9 ? 'HIGH' : 'CRITICAL';
const present = new Set(vector.split('/').slice(1).map(x => x.split(':')[0]));
const threat = present.has('E') && selected.E !== 'X';
const env = order.slice(12,26).some(x => present.has(x) && selected[x] !== 'X');
console.log(JSON.stringify({score,severity,macro,nomenclature:'CVSS-B'+(threat?'T':'')+(env?'E':'')}));
"""


def _checkout_files(calculator: Path, allow_unpinned: bool) -> tuple[Path, list[dict[str, str]], bool]:
    root = calculator.expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ScoreError("--first-calculator must name a directory")
    paths = [root / name for name in V4_FILES]
    missing = [path.name for path in paths if not path.is_file()]
    if missing:
        raise ScoreError("FIRST calculator checkout is missing: " + ", ".join(missing))
    hashes = [{"path": path.name, "sha256": _sha256(path)} for path in paths]
    pinned = all(item["sha256"] == PINNED_FIRST["files"][item["path"]] for item in hashes)
    if not pinned and not allow_unpinned:
        raise ExternalCalculatorError(
            "FIRST calculator files do not match pinned revision " + PINNED_FIRST["commit"][:12]
            + "; review the checkout, then pass --allow-unpinned to record an unpinned score")
    return root, hashes, pinned


def _score_with_first(vector: str, calculator: Path, node: str, *, allow_unpinned: bool = False) -> dict[str, Any]:
    root, hashes, pinned = _checkout_files(calculator, allow_unpinned)
    executable = shutil.which(node) if not Path(node).is_file() else str(Path(node).resolve())
    if not executable:
        raise ExternalCalculatorError(f"Node executable not found: {node}")
    completed = subprocess.run(
        [executable, "-e", NODE_ADAPTER, str(root), vector.strip()],
        text=True, encoding="utf-8", capture_output=True, check=False, timeout=30, **hidden_window(),
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip().splitlines()[-1:] or ["no diagnostic"]
        raise ExternalCalculatorError("FIRST calculator failed: " + detail[0])
    try:
        external = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ExternalCalculatorError("FIRST calculator returned non-JSON output") from exc
    if not isinstance(external, dict) or set(external) != {"score", "severity", "macro", "nomenclature"}:
        raise ExternalCalculatorError("FIRST calculator returned an unexpected result schema")
    score = external["score"]
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score):
        raise ExternalCalculatorError("FIRST calculator returned a non-numeric score")
    score = float(score)
    if not 0.0 <= score <= 10.0 or round(score, 1) != score:
        raise ExternalCalculatorError("FIRST calculator returned an invalid score")
    if external["severity"] != _severity(score):
        raise ExternalCalculatorError("FIRST calculator returned an inconsistent severity")
    if external["nomenclature"] not in {"CVSS-B", "CVSS-BT", "CVSS-BE", "CVSS-BTE"}:
        raise ExternalCalculatorError("FIRST calculator returned an invalid nomenclature")
    if not isinstance(external["macro"], str) or not re.fullmatch(r"[0-9]{6}", external["macro"]):
        raise ExternalCalculatorError("FIRST calculator returned an invalid MacroVector")
    result = {
        "nomenclature": external["nomenclature"],
        "vector": vector.strip(), "score": score, "severity": external["severity"],
        "base_selections": base_selections(vector),
        "calculation": {
            "calculator": "local FIRST reference calculator checkout",
            "identity_assurance": ("all five scoring files match pinned revision " + PINNED_FIRST["commit"]
                                   if pinned else "unpinned: files differ from the pinned revision; review the checkout"),
            "pinned_revision_match": pinned,
            "expected_repository": PINNED_FIRST["repository"],
            "checkout_commit": _checkout_commit(root), "files": hashes,
            "macrovector": external["macro"],
            "standard": "https://www.first.org/cvss/v4.0/specification-document",
        },
    }
    if external["nomenclature"] == "CVSS-B":
        result["base_score"] = score
        result["base_severity"] = external["severity"]
    return result


def _score(vector: str, first_calculator: Path | None, node: str, allow_unpinned: bool) -> dict[str, Any]:
    if not vector.strip().startswith(VECTOR_PREFIX):
        raise ScoreError(f"vectors must begin with {VECTOR_PREFIX}")
    if first_calculator is None:
        raise ScoreError("scoring requires --first-calculator with a reviewed local checkout of FIRST's calculator")
    return _score_with_first(vector, first_calculator, node, allow_unpinned=allow_unpinned)


def calculate(vector: str, first_calculator: Path | None = None, node: str = "node", *,
              allow_unpinned: bool = False) -> dict[str, Any]:
    return _with_receipt_hash(_score(vector, first_calculator, node, allow_unpinned))


def _vector_metrics(vector: str) -> list[str]:
    parts = vector.strip().split("/")
    return [item.split(":", 1)[0] for item in parts[1:] if ":" in item]


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ScoreError(f"{field} must be a nonempty string")
    return value.strip()


def validate_case(case: Any) -> dict[str, Any]:
    """A severity case: the selected vector with a rationale per Base metric, plus each alternative weighed."""
    if not isinstance(case, dict):
        raise ScoreError("severity case must be an object")
    unknown = sorted(set(case) - {"subject", "selected", "alternatives", "deployment_conditions"})
    if unknown:
        raise ScoreError("severity case contains unsupported keys: " + ", ".join(unknown))
    subject = _text(case.get("subject"), "subject")
    selected = case.get("selected")
    if not isinstance(selected, dict) or set(selected) != {"vector", "rationale"}:
        raise ScoreError("selected must hold exactly vector and rationale")
    vector = _text(selected["vector"], "selected.vector")
    base = BASE_METRICS
    rationale = selected["rationale"]
    if not isinstance(rationale, dict):
        raise ScoreError("selected.rationale must be an object keyed by metric")
    missing = [metric for metric in base if not isinstance(rationale.get(metric), str) or not rationale[metric].strip()]
    if missing:
        raise ScoreError("selected.rationale is missing Base metrics: " + ", ".join(missing))
    extra = sorted(set(rationale) - set(_vector_metrics(vector)))
    if extra:
        raise ScoreError("selected.rationale names metrics absent from the vector: " + ", ".join(extra))
    alternatives = case.get("alternatives")
    if not isinstance(alternatives, list):
        raise ScoreError("alternatives must be an array; record an empty array only when none was weighed")
    seen = {vector}
    checked = []
    for index, item in enumerate(alternatives):
        field = f"alternatives[{index}]"
        if not isinstance(item, dict) or set(item) != {"vector", "changes", "reason_not_selected"}:
            raise ScoreError(f"{field} must hold exactly vector, changes and reason_not_selected")
        alternative = _text(item["vector"], f"{field}.vector")
        if alternative in seen:
            raise ScoreError(f"{field}.vector repeats the selected vector or another alternative")
        seen.add(alternative)
        checked.append({"vector": alternative, "changes": _text(item["changes"], f"{field}.changes"),
                        "reason_not_selected": _text(item["reason_not_selected"], f"{field}.reason_not_selected")})
    conditions = case.get("deployment_conditions", [])
    if not isinstance(conditions, list) or any(not isinstance(c, str) or not c.strip() for c in conditions):
        raise ScoreError("deployment_conditions must be an array of condition ids")
    return {"subject": subject, "vector": vector, "rationale": {m: rationale[m].strip() for m in base},
            "alternatives": checked, "deployment_conditions": sorted(set(conditions))}


def calculate_case(case: Any, first_calculator: Path | None = None, node: str = "node", *,
                   allow_unpinned: bool = False) -> dict[str, Any]:
    checked = validate_case(case)
    selected = _score(checked["vector"], first_calculator, node, allow_unpinned)
    alternatives, canonical = [], {selected["vector"]}
    for index, item in enumerate(checked["alternatives"]):
        scored = _score(item["vector"], first_calculator, node, allow_unpinned)
        if scored["vector"] in canonical:
            raise ScoreError(f"alternatives[{index}].vector is the same vector as another entry in canonical order")
        canonical.add(scored["vector"])
        alternatives.append({**item, "score": scored["score"], "severity": scored["severity"],
                             "vector": scored["vector"]})
    scores = [selected["score"]] + [item["score"] for item in alternatives]
    return _with_receipt_hash({
        "subject": checked["subject"],
        "selected": {**selected, "rationale": checked["rationale"]},
        "alternatives": alternatives,
        "score_range": {"minimum": min(scores), "maximum": max(scores)},
        "severity_changes_across_alternatives": len({_severity(s) for s in scores}) > 1,
        "deployment_conditions": checked["deployment_conditions"],
    })


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Create a deterministic CVSS severity receipt.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--vector", help="complete CVSS 4.0 vector")
    source.add_argument("--case", type=Path, help="severity case JSON with rationale and alternatives")
    parser.add_argument("--first-calculator", type=Path, help="reviewed local checkout of FIRST's cvss-v4-calculator")
    parser.add_argument("--allow-unpinned", action="store_true",
                        help="score with a FIRST checkout whose files differ from the pinned revision and record it")
    parser.add_argument("--node", default="node", help="Node executable that runs the FIRST calculator")
    parser.add_argument("--output", type=Path, help="write the JSON receipt to this file")
    parser.add_argument("--replace", action="store_true", help="replace an existing output receipt")
    parser.add_argument("--pretty", action="store_true", help="indent JSON output")
    return parser


def _write_atomic(path: Path, text: str, replace: bool) -> None:
    if path.exists() and not replace:
        raise ScoreError(f"output already exists; pass --replace after review: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if path.exists() and not replace:
            raise ScoreError(f"output appeared during calculation: {path}")
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.case:
            try:
                case = json.loads(args.case.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ScoreError(f"cannot read severity case: {exc}") from exc
            receipt = calculate_case(case, args.first_calculator, args.node, allow_unpinned=args.allow_unpinned)
        else:
            receipt = calculate(args.vector, args.first_calculator, args.node, allow_unpinned=args.allow_unpinned)
        text = json.dumps(receipt, sort_keys=True, ensure_ascii=False, indent=2 if args.pretty else None,
                          separators=None if args.pretty else (",", ":")) + "\n"
        if args.output:
            _write_atomic(args.output.expanduser().resolve(), text, args.replace)
        sys.stdout.write(text)
        return 0
    except ScoreError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (ExternalCalculatorError, OSError, subprocess.SubprocessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
