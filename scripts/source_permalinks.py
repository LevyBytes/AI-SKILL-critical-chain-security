#!/usr/bin/env python3
"""Turn a ledger's path:start-end evidence into commit-pinned permalinks and check the ranges in a local tree."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote


RANGE_RE = re.compile(r"^(?P<path>[^\s:][^:]*):(?P<start>[1-9][0-9]*)(?:-(?P<end>[1-9][0-9]*))?$")
COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
HOSTS = {
    "github": "{repository}/blob/{commit}/{path}#L{start}-L{end}",
    "gitlab": "{repository}/-/blob/{commit}/{path}#L{start}-{end}",
}


class InputError(ValueError):
    """Invalid arguments, ledger or evidence."""


def parse_range(text: str) -> dict[str, Any] | None:
    """A source range from one evidence string, or None when the string is not a path:start-end range."""
    match = RANGE_RE.fullmatch(text.strip())
    if not match or "://" in text:
        return None
    path = match["path"].replace("\\", "/")
    pure = PurePosixPath(path)
    if pure.is_absolute() or ".." in pure.parts or re.match(r"^[A-Za-z]:", path):
        raise InputError(f"evidence path must be relative to the repository root: {text!r}")
    start = int(match["start"])
    end = int(match["end"] or start)
    if end < start:
        raise InputError(f"evidence range ends before it starts: {text!r}")
    return {"path": pure.as_posix(), "start": start, "end": end}


def collect(ledger: Any, selected: set[str] | None = None) -> list[dict[str, Any]]:
    """Every evidence string of the selected findings and deployment conditions, in ledger order."""
    if not isinstance(ledger, dict) or not isinstance(ledger.get("findings"), list):
        raise InputError("ledger must be an object with a findings array")
    items = [("finding", f) for f in ledger["findings"]]
    items += [("deployment_condition", c) for c in ledger.get("deployment_conditions", [])]
    entries = []
    for kind, item in items:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise InputError("every finding and deployment condition needs a string id")
        if selected is not None and item["id"] not in selected:
            continue
        evidence = item.get("evidence", [])
        if not isinstance(evidence, list) or any(not isinstance(e, str) for e in evidence):
            raise InputError(f"{item['id']}: evidence must be an array of strings")
        for text in evidence:
            entries.append({"owner": item["id"], "owner_kind": kind, "title": item.get("title") or item.get("condition", ""),
                            "evidence": text, "range": parse_range(text)})
    if selected is not None:
        unknown = sorted(selected - {item["id"] for _, item in items})
        if unknown:
            raise InputError("unknown finding or condition ids: " + ", ".join(unknown))
    return entries


def link(template: str, repository: str, commit: str, path: str, start: int, end: int) -> str:
    encoded = "/".join(quote(part) for part in path.split("/"))
    return template.format(repository=repository.rstrip("/"), commit=commit, path=encoded, start=start, end=end)


def check(entry: dict[str, Any], tree: Path) -> dict[str, Any]:
    span = entry["range"]
    target = (tree / span["path"]).resolve()
    if tree not in target.parents:
        return {"status": "outside_tree"}
    if not target.is_file():
        return {"status": "missing_file"}
    lines = target.read_bytes().split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    if span["end"] > len(lines):
        return {"status": "beyond_end", "lines_in_file": len(lines)}
    excerpt = b"\n".join(lines[span["start"] - 1:span["end"]]) + b"\n"
    return {"status": "ok", "lines_in_file": len(lines), "excerpt_sha256": hashlib.sha256(excerpt).hexdigest()}


def build(ledger: Any, repository: str, commit: str, template: str, tree: Path | None,
          selected: set[str] | None) -> dict[str, Any]:
    if not COMMIT_RE.fullmatch(commit):
        raise InputError("--commit must be a full lowercase 40- or 64-character commit id, not a branch or tag")
    if not re.match(r"^https://[^\s/]+/\S+$", repository):
        raise InputError("--repository must be an https repository URL")
    resolved = tree.resolve(strict=True) if tree else None
    if resolved is not None and not resolved.is_dir():
        raise InputError("--tree must be a directory")
    rows, skipped = [], []
    for entry in collect(ledger, selected):
        if entry["range"] is None:
            skipped.append({"owner": entry["owner"], "evidence": entry["evidence"], "reason": "not a path:start-end range"})
            continue
        span = entry["range"]
        row = {"owner": entry["owner"], "owner_kind": entry["owner_kind"], "title": entry["title"], **span,
               "url": link(template, repository, commit, span["path"], span["start"], span["end"])}
        row.update(check(entry, resolved) if resolved else {"status": "not_checked"})
        rows.append(row)
    failed = [row for row in rows if row["status"] not in ("ok", "not_checked")]
    return {"repository": repository.rstrip("/"), "commit": commit,
            "tree_checked": resolved is not None, "ranges": rows, "skipped": skipped, "failed_count": len(failed)}


def markdown(result: dict[str, Any]) -> str:
    out, owner = [], None
    for row in result["ranges"]:
        if row["owner"] != owner:
            owner = row["owner"]
            out.append(f"{row['owner']}: {row['title']}".rstrip(": "))
        label = f"{row['path']}:{row['start']}" + (f"-{row['end']}" if row["end"] != row["start"] else "")
        note = "" if row["status"] in ("ok", "not_checked") else f" ({row['status']})"
        out.append(f"- [`{label}`]({row['url']}){note}")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", required=True, type=Path)
    parser.add_argument("--repository", required=True, help="https URL of the repository, such as https://github.com/owner/name")
    parser.add_argument("--commit", required=True, help="full commit id the links pin to")
    parser.add_argument("--tree", type=Path, help="local tree at that commit, used to check every range")
    host = parser.add_mutually_exclusive_group()
    host.add_argument("--host", choices=sorted(HOSTS), default="github")
    host.add_argument("--url-template", help="custom template with {repository} {commit} {path} {start} {end}")
    parser.add_argument("--id", action="append", dest="ids", help="limit to these finding or condition ids")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args(argv)
    try:
        try:
            ledger = json.loads(args.ledger.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InputError(f"cannot read ledger: {exc}") from exc
        template = args.url_template or HOSTS[args.host]
        if args.url_template and not all(f"{{{key}}}" in template for key in ("commit", "path", "start")):
            raise InputError("--url-template needs at least {commit}, {path} and {start}")
        result = build(ledger, args.repository, args.commit, template, args.tree, set(args.ids) if args.ids else None)
    except (InputError, OSError, KeyError, IndexError, ValueError) as exc:
        print(f"ERROR={exc}", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n" if args.format == "json" else markdown(result))
    return 1 if result["failed_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
