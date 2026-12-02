#!/usr/bin/env python3
"""Compare exported version trees against vulnerable and fixed code signatures to bracket an affected range."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
MAX_BYTES = 4 * 1024 * 1024


class InputError(ValueError):
    """Invalid arguments, signatures or trees."""


def _patterns(value: Any, field: str, *, required: bool) -> list[re.Pattern[str]]:
    if value is None and not required:
        return []
    if not isinstance(value, list) or (required and not value) or any(not isinstance(v, str) or not v for v in value):
        raise InputError(f"{field} must be {'a nonempty' if required else 'an'} array of regular expressions")
    try:
        return [re.compile(item, re.MULTILINE) for item in value]
    except re.error as exc:
        raise InputError(f"{field} has an invalid regular expression: {exc}") from exc


def load_signatures(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise InputError("signature file must be an object")
    unknown = sorted(set(data) - {"subject", "signatures"})
    if unknown:
        raise InputError("signature file contains unsupported keys: " + ", ".join(unknown))
    if not isinstance(data.get("subject"), str) or not data["subject"].strip():
        raise InputError("subject must be a nonempty string")
    raw = data.get("signatures")
    if not isinstance(raw, list) or not raw:
        raise InputError("signatures must be a nonempty array")
    signatures, seen = [], set()
    for index, item in enumerate(raw):
        field = f"signatures[{index}]"
        if not isinstance(item, dict):
            raise InputError(f"{field} must be an object")
        unknown = sorted(set(item) - {"id", "description", "files", "vulnerable", "fixed"})
        if unknown:
            raise InputError(f"{field} contains unsupported keys: " + ", ".join(unknown))
        sig_id = item.get("id")
        if not isinstance(sig_id, str) or not LABEL_RE.fullmatch(sig_id) or sig_id in seen:
            raise InputError(f"{field}.id must be a unique short identifier")
        seen.add(sig_id)
        files = item.get("files")
        if not isinstance(files, list) or not files or any(not isinstance(f, str) or not f.strip() for f in files):
            raise InputError(f"{field}.files must be a nonempty array of relative paths or glob patterns")
        for pattern in files:
            if pattern.startswith(("/", "\\")) or ".." in Path(pattern).parts or re.match(r"^[A-Za-z]:", pattern):
                raise InputError(f"{field}.files must stay inside the tree: {pattern!r}")
        signatures.append({
            "id": sig_id, "description": str(item.get("description", "")).strip(), "files": files,
            "vulnerable": _patterns(item.get("vulnerable"), f"{field}.vulnerable", required=True),
            "fixed": _patterns(item.get("fixed"), f"{field}.fixed", required=False),
        })
    return {"subject": data["subject"].strip(), "signatures": signatures}


def _files(tree: Path, patterns: list[str]) -> list[Path]:
    found: dict[str, Path] = {}
    for pattern in patterns:
        for path in tree.glob(pattern):
            resolved = path.resolve()
            if path.is_file() and tree in resolved.parents:
                found[path.relative_to(tree).as_posix()] = path
    return [found[key] for key in sorted(found)]


def _first_line(text: str, pattern: re.Pattern[str]) -> int | None:
    match = pattern.search(text)
    return None if match is None else text.count("\n", 0, match.start()) + 1


def check_signature(tree: Path, signature: dict[str, Any]) -> dict[str, Any]:
    files = _files(tree, signature["files"])
    texts = {}
    for path in files:
        if path.stat().st_size > MAX_BYTES:
            raise InputError(f"{path} is larger than {MAX_BYTES} bytes; narrow the signature's files")
        texts[path.relative_to(tree).as_posix()] = path.read_text(encoding="utf-8", errors="replace")
    def locate(patterns: list[re.Pattern[str]]) -> list[dict[str, Any]]:
        hits = []
        for pattern in patterns:
            where = [{"file": name, "line": line} for name, text in texts.items()
                     if (line := _first_line(text, pattern)) is not None]
            hits.append({"pattern": pattern.pattern, "matches": where})
        return hits
    vulnerable, fixed = locate(signature["vulnerable"]), locate(signature["fixed"])
    all_vulnerable = all(hit["matches"] for hit in vulnerable)
    any_fixed = any(hit["matches"] for hit in fixed)
    if not files:
        status = "files_not_found"
    elif all_vulnerable and not any_fixed:
        status = "vulnerable"
    elif any_fixed and not any(hit["matches"] for hit in vulnerable):
        status = "fixed"
    elif any_fixed:
        status = "mixed"
    else:
        status = "not_found"
    return {"id": signature["id"], "status": status, "files": sorted(texts), "vulnerable": vulnerable, "fixed": fixed}


def verdict(statuses: list[str]) -> str:
    """Every signature vulnerable: the root cause is present. A fix shown in at least one signature, with every other
    signature still found as vulnerable or fixed, breaks the cause. Anything else needs a reader."""
    if all(status == "vulnerable" for status in statuses):
        return "matches_vulnerable"
    if "fixed" in statuses and all(status in ("fixed", "vulnerable") for status in statuses):
        return "matches_fixed"
    return "review"


def run(signatures: dict[str, Any], trees: list[tuple[str, Path]]) -> dict[str, Any]:
    rows = []
    for label, tree in trees:
        results = [check_signature(tree, signature) for signature in signatures["signatures"]]
        rows.append({"label": label, "verdict": verdict([r["status"] for r in results]), "signatures": results})
    labels = [row["label"] for row in rows if row["verdict"] == "matches_vulnerable"]
    runs, current = [], []
    for row in rows:
        if row["verdict"] == "matches_vulnerable":
            current.append(row["label"])
        elif current:
            runs.append(current)
            current = []
    if current:
        runs.append(current)
    return {
        "subject": signatures["subject"], "order": [label for label, _ in trees], "trees": rows,
        "matching_vulnerable": labels,
        "contiguous_runs": [{"first": run_[0], "last": run_[-1], "labels": run_} for run_ in runs],
        "review": [row["label"] for row in rows if row["verdict"] == "review"],
        "notice": "Signature matches are static evidence in the order given. A review verdict needs reading the code; "
                  "absence of a signature never establishes that a version is unaffected.",
    }


def markdown(result: dict[str, Any]) -> str:
    ids = [s["id"] for s in result["trees"][0]["signatures"]] if result["trees"] else []
    lines = ["| Version | Verdict | " + " | ".join(ids) + " |", "| --- | --- | " + " | ".join("---" for _ in ids) + " |"]
    for row in result["trees"]:
        lines.append(f"| {row['label']} | {row['verdict']} | " + " | ".join(s["status"] for s in row["signatures"]) + " |")
    return "\n".join(lines) + "\n"


def parse_trees(values: list[str]) -> list[tuple[str, Path]]:
    trees, seen = [], set()
    for value in values:
        label, sep, path = value.partition("=")
        if not sep or not LABEL_RE.fullmatch(label) or label in seen:
            raise InputError(f"--tree must be a unique LABEL=PATH, got {value!r}")
        seen.add(label)
        root = Path(path).expanduser().resolve()
        if not root.is_dir():
            raise InputError(f"tree {label} is not a directory: {path}")
        trees.append((label, root))
    return trees


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--signatures", required=True, type=Path)
    parser.add_argument("--tree", action="append", required=True, help="LABEL=PATH, repeated in version order")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    try:
        try:
            data = json.loads(args.signatures.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InputError(f"cannot read signatures: {exc}") from exc
        result = run(load_signatures(data), parse_trees(args.tree))
    except (InputError, OSError) as exc:
        print(f"ERROR={exc}", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n" if args.format == "json" else markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
