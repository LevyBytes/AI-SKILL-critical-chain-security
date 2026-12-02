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
CONFIGURATIONS = ("default", "common", "uncommon", "unknown")
CRITICAL_CONFIGURATIONS = {"default", "common"}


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


def _evidence(value: Any, field: str, *, nonempty: bool = True) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        raise InputError(f"{field} must be an array of nonempty strings")
    if nonempty and not value:
        raise InputError(f"{field} must not be empty")
    return sorted(set(item.strip() for item in value))


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InputError(f"{field} must be a nonempty string")
    return value.strip()


def _conditions(value: Any, initial: list[str]) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise InputError("deployment_conditions must be an array")
    conditions: list[dict[str, Any]] = []
    providers: dict[str, str] = {}
    keys = {"id", "component", "condition", "provides", "configuration", "evidence"}
    for index, raw in enumerate(value):
        field = f"deployment_conditions[{index}]"
        if not isinstance(raw, dict):
            raise InputError(f"{field} must be an object")
        unknown = sorted(set(raw) - keys)
        if unknown:
            raise InputError(f"{field} contains unsupported keys: {', '.join(unknown)}")
        missing = sorted(keys - set(raw))
        if missing:
            raise InputError(f"{field} is missing: {', '.join(missing)}")
        condition_id = _text(raw["id"], f"{field}.id")
        provides = _string_list(raw["provides"], f"{field}.provides", nonempty=True)
        for capability in provides:
            if capability in initial:
                raise InputError(f"{field} provides {capability!r}, which is already an initial capability")
            if capability in providers:
                raise InputError(f"{capability!r} is provided by both {providers[capability]} and {condition_id}")
            providers[capability] = condition_id
        if raw["configuration"] not in CONFIGURATIONS:
            raise InputError(f"{field}.configuration must be one of: {', '.join(CONFIGURATIONS)}")
        conditions.append(
            {
                "id": condition_id,
                "component": _text(raw["component"], f"{field}.component"),
                "condition": _text(raw["condition"], f"{field}.condition"),
                "provides": provides,
                "configuration": raw["configuration"],
                "evidence": _evidence(raw["evidence"], f"{field}.evidence", nonempty=False),
            }
        )
    conditions.sort(key=lambda item: item["id"])
    return conditions


def validate_ledger(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise InputError("ledger root must be an object")
    root_keys = {"initial_capabilities", "deployment_conditions", "critical_effects", "max_depth", "findings"}
    unknown_root = sorted(set(data) - root_keys)
    if unknown_root:
        raise InputError(f"ledger contains unsupported keys: {', '.join(unknown_root)}")
    initial = _string_list(data.get("initial_capabilities"), "initial_capabilities")
    critical = _string_list(data.get("critical_effects"), "critical_effects", nonempty=True)
    max_depth = data.get("max_depth", 4)
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or not 1 <= max_depth <= 8:
        raise InputError("max_depth must be an integer from 1 through 8")
    conditions = _conditions(data.get("deployment_conditions", []), initial)
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list) or not raw_findings:
        raise InputError("findings must be a nonempty array")
    findings: list[dict[str, Any]] = []
    seen_ids: set[str] = {item["id"] for item in conditions}
    if len(seen_ids) != len(conditions):
        raise InputError("deployment condition ids must be unique")
    for index, raw in enumerate(raw_findings):
        field = f"findings[{index}]"
        if not isinstance(raw, dict):
            raise InputError(f"{field} must be an object")
        finding_keys = {"id", "title", "preconditions", "effects", "context", "evidence", "confidence"}
        unknown_finding = sorted(set(raw) - finding_keys)
        if unknown_finding:
            raise InputError(f"{field} contains unsupported keys: {', '.join(unknown_finding)}")
        finding_id = _text(raw.get("id"), f"{field}.id")
        if finding_id in seen_ids:
            raise InputError(f"duplicate finding or condition id {finding_id!r}")
        seen_ids.add(finding_id)
        confidence = raw.get("confidence")
        if confidence not in CONFIDENCE_ORDER:
            raise InputError(f"{field}.confidence must be high, medium, or low")
        findings.append(
            {
                "id": finding_id,
                "title": _text(raw.get("title"), f"{field}.title"),
                "preconditions": _string_list(raw.get("preconditions"), f"{field}.preconditions"),
                "effects": _string_list(raw.get("effects"), f"{field}.effects", nonempty=True),
                "context": _context(raw.get("context", {}), f"{field}.context"),
                "evidence": _evidence(raw.get("evidence"), f"{field}.evidence"),
                "confidence": confidence,
            }
        )
    findings.sort(key=lambda item: item["id"])
    return {
        "initial_capabilities": initial,
        "deployment_conditions": conditions,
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


def _condition_blocks(used: list[dict[str, Any]]) -> list[str]:
    reasons = []
    for condition in used:
        if not condition["evidence"]:
            reasons.append(f"{condition['id']} has no evidence")
        if condition["configuration"] not in CRITICAL_CONFIGURATIONS:
            reasons.append(f"{condition['id']} configuration is {condition['configuration']}; a critical candidate "
                           "needs a documented default or a shown common configuration")
    return reasons


def compose(ledger: dict[str, Any], *, max_depth: int | None = None, min_length: int = 2) -> dict[str, Any]:
    depth = ledger["max_depth"] if max_depth is None else max_depth
    if not 1 <= depth <= 8:
        raise InputError("effective max depth must be from 1 through 8")
    if not 1 <= min_length <= depth:
        raise InputError("min_length must be from 1 through the effective max depth")
    initial = frozenset(ledger["initial_capabilities"])
    critical = frozenset(ledger["critical_effects"])
    conditions = {item["id"]: item for item in ledger["deployment_conditions"]}
    provider = {capability: item["id"] for item in conditions.values() for capability in item["provides"]}
    queue = deque([(tuple(), initial, {}, frozenset())])
    seen: set[tuple[Any, ...]] = set()
    raw_chains: list[dict[str, Any]] = []
    while queue:
        path, capabilities, context, used_conditions = queue.popleft()
        used = {item["id"] for item in path}
        for finding in ledger["findings"]:
            if finding["id"] in used:
                continue
            needed = set(finding["preconditions"]) - capabilities
            if any(capability not in provider for capability in needed):
                continue
            merged_context = merge_context(context, finding["context"])
            if merged_context is None:
                continue
            gained = frozenset(finding["effects"]) - capabilities
            if not gained:
                continue
            new_path = path + (finding,)
            new_capabilities = capabilities | frozenset(finding["effects"])
            new_conditions = used_conditions | {provider[capability] for capability in needed}
            critical_gained = gained & critical
            if len(new_path) >= min_length and critical_gained:
                applied = [conditions[key] for key in sorted(new_conditions)]
                blocks = _condition_blocks(applied)
                raw_chains.append(
                    {
                        "finding_ids": [item["id"] for item in new_path],
                        "critical_effects": sorted(critical_gained),
                        "capabilities": sorted(new_capabilities),
                        "context": dict(sorted(merged_context.items())),
                        "confidence_floor": _confidence_floor(new_path),
                        "status": "conditional" if applied else "unconditional",
                        "deployment_conditions": [item["id"] for item in applied],
                        "critical_candidate": not blocks,
                        "blocked_reasons": blocks,
                        "steps": [dict(item) for item in new_path],
                    }
                )
            if len(new_path) < depth:
                state_key = (
                    tuple(sorted(item["id"] for item in new_path)),
                    tuple(sorted(new_capabilities)),
                    tuple(sorted(merged_context.items())),
                    tuple(sorted(new_conditions)),
                )
                if state_key not in seen:
                    seen.add(state_key)
                    queue.append((new_path, new_capabilities, merged_context, new_conditions))
    raw_chains.sort(key=lambda item: (len(item["finding_ids"]), item["finding_ids"], item["deployment_conditions"],
                                      item["critical_effects"]))
    chains: list[dict[str, Any]] = []
    seen_chains: set[tuple[Any, ...]] = set()
    for item in raw_chains:
        key = (tuple(item["finding_ids"]), tuple(item["critical_effects"]), tuple(item["context"].items()),
               tuple(item["deployment_conditions"]))
        if key in seen_chains:
            continue
        seen_chains.add(key)
        item["chain_id"] = f"chain-{len(chains) + 1:03d}"
        chains.append(item)
    blocked, conditional_start = [], []
    for finding in ledger["findings"]:
        unmet = sorted(set(finding["preconditions"]) - initial)
        missing = [capability for capability in unmet if capability not in provider]
        if missing:
            blocked.append({"id": finding["id"], "unmet_at_start": missing})
        elif unmet:
            conditional_start.append({"id": finding["id"], "deployment_conditions": sorted({provider[c] for c in unmet})})
    return {
        "candidate_count": len(chains),
        "critical_candidate_count": sum(item["critical_candidate"] for item in chains),
        "effective_max_depth": depth,
        "effective_min_length": min_length,
        "chains": chains,
        "blocked_at_start": blocked,
        "conditional_at_start": conditional_start,
        "deployment_conditions": [
            {"id": item["id"], "configuration": item["configuration"], "evidenced": bool(item["evidence"])}
            for item in ledger["deployment_conditions"]
        ],
        "notice": "Generated chains are candidates requiring independent end-to-end validation. A conditional chain "
                  "depends on the listed deployment conditions and is never a critical candidate while a condition "
                  "lacks evidence or is not a documented default or shown common configuration.",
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
