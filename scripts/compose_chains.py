#!/usr/bin/env python3
"""Compose reviewed security primitives into deterministic chain candidates."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import deque
from pathlib import Path
from typing import Any


CAPABILITY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
CONTEXT_KEYS = ("product", "deployment", "tenant", "lifecycle")
CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


class InputError(ValueError):
    """Raised when a primitive ledger violates the accepted contract."""


def _string_list(value: Any, field: str, *, nonempty: bool = False) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise InputError(f"{field} must be an array of strings")
    if nonempty and not value:
        raise InputError(f"{field} must not be empty")
    result = sorted(set(value))
    for item in result:
        if not CAPABILITY_RE.fullmatch(item):
            raise InputError(f"{field} contains invalid capability {item!r}")
    return result


def _context(value: Any, field: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise InputError(f"{field} must be an object")
    unknown = sorted(set(value) - set(CONTEXT_KEYS))
    if unknown:
        raise InputError(f"{field} contains unsupported keys: {', '.join(unknown)}")
    result: dict[str, str] = {}
    for key in CONTEXT_KEYS:
        item = value.get(key)
        if item is None:
            continue
        if not isinstance(item, str) or not item.strip():
            raise InputError(f"{field}.{key} must be a nonempty string")
        result[key] = item.strip()
    return result


def _evidence(value: Any, field: str) -> list[str]:
    if not isinstance(value, list) or not value or any(not isinstance(item, str) or not item.strip() for item in value):
        raise InputError(f"{field} must be a nonempty array of nonempty strings")
    return sorted(set(item.strip() for item in value))


def validate_ledger(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise InputError("ledger root must be an object")
    root_keys = {"schema_version", "initial_capabilities", "critical_effects", "max_depth", "findings"}
    unknown_root = sorted(set(data) - root_keys)
    if unknown_root:
        raise InputError(f"ledger contains unsupported keys: {', '.join(unknown_root)}")
    if data.get("schema_version") != 1:
        raise InputError("schema_version must be 1")
    initial = _string_list(data.get("initial_capabilities"), "initial_capabilities")
    critical = _string_list(data.get("critical_effects"), "critical_effects", nonempty=True)
    max_depth = data.get("max_depth", 4)
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or not 2 <= max_depth <= 8:
        raise InputError("max_depth must be an integer from 2 through 8")
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list) or not raw_findings:
        raise InputError("findings must be a nonempty array")
    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for index, raw in enumerate(raw_findings):
        field = f"findings[{index}]"
        if not isinstance(raw, dict):
            raise InputError(f"{field} must be an object")
        finding_keys = {"id", "title", "preconditions", "effects", "context", "evidence", "confidence"}
        unknown_finding = sorted(set(raw) - finding_keys)
        if unknown_finding:
            raise InputError(f"{field} contains unsupported keys: {', '.join(unknown_finding)}")
        finding_id = raw.get("id")
        title = raw.get("title")
        confidence = raw.get("confidence")
        if not isinstance(finding_id, str) or not finding_id.strip():
            raise InputError(f"{field}.id must be a nonempty string")
        finding_id = finding_id.strip()
        if finding_id in seen_ids:
            raise InputError(f"duplicate finding id {finding_id!r}")
        seen_ids.add(finding_id)
        if not isinstance(title, str) or not title.strip():
            raise InputError(f"{field}.title must be a nonempty string")
        if confidence not in CONFIDENCE_ORDER:
            raise InputError(f"{field}.confidence must be high, medium, or low")
        findings.append(
            {
                "id": finding_id,
                "title": title.strip(),
                "preconditions": _string_list(raw.get("preconditions"), f"{field}.preconditions"),
                "effects": _string_list(raw.get("effects"), f"{field}.effects", nonempty=True),
                "context": _context(raw.get("context", {}), f"{field}.context"),
                "evidence": _evidence(raw.get("evidence"), f"{field}.evidence"),
                "confidence": confidence,
            }
        )
    findings.sort(key=lambda item: item["id"])
    return {
        "schema_version": 1,
        "initial_capabilities": initial,
        "critical_effects": critical,
        "max_depth": max_depth,
        "findings": findings,
    }


def merge_context(current: dict[str, str], incoming: dict[str, str]) -> dict[str, str] | None:
    merged = dict(current)
    for key in CONTEXT_KEYS:
        left = merged.get(key)
        right = incoming.get(key)
        if right in (None, "*"):
            continue
        if left in (None, "*"):
            merged[key] = right
            continue
        if left != right:
            return None
    return merged


def _confidence_floor(path: tuple[dict[str, Any], ...]) -> str:
    return min((item["confidence"] for item in path), key=CONFIDENCE_ORDER.__getitem__)


def compose(ledger: dict[str, Any], *, max_depth: int | None = None, min_length: int = 2) -> dict[str, Any]:
    depth = ledger["max_depth"] if max_depth is None else max_depth
    if not 2 <= depth <= 8:
        raise InputError("effective max depth must be from 2 through 8")
    if not 2 <= min_length <= depth:
        raise InputError("min_length must be from 2 through the effective max depth")
    initial = frozenset(ledger["initial_capabilities"])
    critical = frozenset(ledger["critical_effects"])
    queue = deque([(tuple(), initial, {})])
    seen: set[tuple[Any, ...]] = {(tuple(), tuple(sorted(initial)), tuple())}
    raw_chains: list[dict[str, Any]] = []
    while queue:
        path, capabilities, context = queue.popleft()
        used = {item["id"] for item in path}
        for finding in ledger["findings"]:
            if finding["id"] in used or not set(finding["preconditions"]).issubset(capabilities):
                continue
            merged_context = merge_context(context, finding["context"])
            if merged_context is None:
                continue
            gained = frozenset(finding["effects"]) - capabilities
            if not gained:
                continue
            new_path = path + (finding,)
            new_capabilities = capabilities | frozenset(finding["effects"])
            critical_gained = gained & critical
            if len(new_path) >= min_length and critical_gained:
                raw_chains.append(
                    {
                        "finding_ids": [item["id"] for item in new_path],
                        "critical_effects": sorted(critical_gained),
                        "capabilities": sorted(new_capabilities),
                        "context": dict(sorted(merged_context.items())),
                        "confidence_floor": _confidence_floor(new_path),
                        "steps": [dict(item) for item in new_path],
                    }
                )
            if len(new_path) < depth:
                state_key = (
                    tuple(sorted(item["id"] for item in new_path)),
                    tuple(sorted(new_capabilities)),
                    tuple(sorted(merged_context.items())),
                )
                if state_key not in seen:
                    seen.add(state_key)
                    queue.append((new_path, new_capabilities, merged_context))
    raw_chains.sort(key=lambda item: (len(item["finding_ids"]), item["finding_ids"], item["critical_effects"]))
    chains: list[dict[str, Any]] = []
    seen_chains: set[tuple[Any, ...]] = set()
    for item in raw_chains:
        key = (tuple(item["finding_ids"]), tuple(item["critical_effects"]), tuple(item["context"].items()))
        if key in seen_chains:
            continue
        seen_chains.add(key)
        item["chain_id"] = f"chain-{len(chains) + 1:03d}"
        chains.append(item)
    blocked = []
    for finding in ledger["findings"]:
        unmet = sorted(set(finding["preconditions"]) - initial)
        if unmet:
            blocked.append({"id": finding["id"], "unmet_at_start": unmet})
    return {
        "schema_version": 1,
        "candidate_count": len(chains),
        "effective_max_depth": depth,
        "effective_min_length": min_length,
        "chains": chains,
        "blocked_at_start": blocked,
        "notice": "Generated chains are candidates requiring independent end-to-end validation.",
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-depth", type=int)
    parser.add_argument("--min-length", type=int, default=2)
    parser.add_argument("--pretty", action="store_true")
    return parser.parse_args(argv)


def run(args: argparse.Namespace) -> None:
    input_path = args.input.resolve()
    output_path = args.output.resolve()
    if input_path == output_path:
        raise InputError("input and output paths must differ")
    if not input_path.is_file():
        raise InputError("input must be an existing regular file")
    if not output_path.parent.is_dir():
        raise InputError("output parent directory must already exist")
    raw = input_path.read_bytes()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InputError(f"input is not valid UTF-8 JSON: {error}") from error
    ledger = validate_ledger(data)
    result = compose(ledger, max_depth=args.max_depth, min_length=args.min_length)
    result["input_sha256"] = hashlib.sha256(raw).hexdigest().upper()
    encoded = json.dumps(result, indent=2 if args.pretty else None, separators=None if args.pretty else (",", ":"), sort_keys=True)
    temporary = output_path.with_name(output_path.name + ".writing")
    temporary.write_text(encoded + "\n", encoding="utf-8", newline="\n")
    temporary.replace(output_path)


def main(argv: list[str] | None = None) -> int:
    try:
        run(parse_args(argv))
    except InputError as error:
        print(f"ERROR={error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
