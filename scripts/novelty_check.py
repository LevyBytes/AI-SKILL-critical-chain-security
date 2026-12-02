#!/usr/bin/env python3
"""Write and validate a dated novelty and design-intent receipt before lab work.

plan     writes the receipt with every query to run and scans local documentation; no network.
collect  also runs read-only GitHub queries through the gh CLI, only with --network github.
validate checks a completed receipt's judgments.
screen   compares candidate repositories before choosing what to audit; read-only queries only with --network github.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, quote_plus

REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
DOC_NAMES = re.compile(r"(?i)^(readme|changelog|changes|history|news|releases?|security|upgrad\w*|migrat\w*)(\.[a-z]+)?$")
DOC_SUFFIXES = {".md", ".markdown", ".rst", ".txt", ".adoc", ".html"}
VERDICTS = {
    "design_intent": ("documented", "undocumented", "contradicted", "unclear"),
    "novelty": ("no_public_match", "related_public_report", "public_duplicate", "fixed_publicly"),
    "visibility": ("high", "medium", "low"),
    "decision": ("proceed", "proceed_as_hardening", "deprioritize", "stop"),
}
LIMITS = ("Private reports, embargoed advisories and maintainers' inboxes cannot be searched; "
          "a receipt with no public match never rules out a private duplicate.")
SCREEN_KINDS = ("repository_profile", "private_vulnerability_reporting", "repository_advisories")
JUDGMENTS = ("trust_boundary_surfaces", "chain_potential", "lab_cost", "duplicate_likelihood", "notes")
SCREEN_LIMITS = ("Public signals only: they show activity, a reporting route and published history, not where the "
                 "vulnerabilities are. The judgment columns are the researcher's, with reasons; never rank by expected bounty.")
Runner = Callable[[list[str]], str]


class InputError(ValueError):
    """Invalid arguments or receipt."""


def hidden_window() -> dict[str, int]:
    """Start console children without opening a console window on Windows."""
    return {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _api(endpoint: str, **params: Any) -> list[str]:
    args = ["api", "--method", "GET", "-H", "Accept: application/vnd.github+json", endpoint]
    for key, value in params.items():
        args += ["-f", f"{key}={value}"]
    return args


def _graphql(query: str, **variables: str) -> list[str]:
    args = ["api", "graphql", "-f", f"query={query}"]
    for key, value in variables.items():
        args += ["-f", f"{key}={value}"]
    return args


REPO_QUERY = ("query($owner:String!,$name:String!){repository(owner:$owner,name:$name){isSecurityPolicyEnabled "
              "securityPolicyUrl stargazerCount forkCount pushedAt isArchived}}")
DISCUSSION_QUERY = ("query($q:String!){search(type:DISCUSSION,query:$q,first:10){discussionCount nodes{... on Discussion"
                    "{number title url createdAt}}}}")


def plan_sources(repository: str, terms: list[str], paths: list[str], package: tuple[str, str] | None,
                 since: str | None) -> list[dict[str, Any]]:
    owner, name = repository.split("/")
    web = f"https://github.com/{repository}"
    sources = [
        {"id": "repository", "kind": "repository_profile", "browse_url": web,
         "gh": _graphql(REPO_QUERY, owner=owner, name=name)},
        {"id": "private-reporting", "kind": "private_vulnerability_reporting", "browse_url": web + "/security",
         "gh": _api(f"repos/{repository}/private-vulnerability-reporting")},
        {"id": "advisories-repository", "kind": "repository_advisories", "browse_url": web + "/security/advisories",
         "gh": _api(f"repos/{repository}/security-advisories", state="published", per_page=100)},
        {"id": "releases", "kind": "release_notes", "browse_url": web + "/releases",
         "gh": _api(f"repos/{repository}/releases", per_page=100)},
    ]
    if package:
        ecosystem, package_name = package
        sources.append({"id": "advisories-global", "kind": "global_advisories",
                        "browse_url": f"https://github.com/advisories?query={quote_plus(package_name)}",
                        "gh": _api("advisories", ecosystem=ecosystem, affects=package_name, per_page=100)})
    for term in terms:
        query = f'repo:{repository} "{term}"'
        sources.append({"id": f"issues:{term}", "kind": "issues_and_pull_requests", "term": term,
                        "browse_url": f"{web}/issues?q={quote_plus(chr(34) + term + chr(34))}",
                        "gh": _api("search/issues", q=query, per_page=10)})
        sources.append({"id": f"discussions:{term}", "kind": "discussions", "term": term,
                        "browse_url": f"{web}/discussions?discussions_q={quote_plus(chr(34) + term + chr(34))}",
                        "gh": _graphql(DISCUSSION_QUERY, q=query)})
    for path in paths:
        params: dict[str, Any] = {"path": path, "per_page": 20}
        if since:
            params["since"] = since + "T00:00:00Z"
        sources.append({"id": f"commits:{path}", "kind": "recent_commits", "path": path,
                        "browse_url": f"{web}/commits/HEAD/{quote(path)}", "gh": _api(f"repos/{repository}/commits", **params)})
    for source in sources:
        source.update({"status": "not_run", "result": None, "note": ""})
    return sources


def _match_terms(text: str, terms: list[str]) -> list[str]:
    folded = (text or "").casefold()
    return [term for term in terms if term.casefold() in folded]


def summarize(source: dict[str, Any], payload: Any, terms: list[str]) -> dict[str, Any]:
    kind = source["kind"]
    if kind == "repository_profile":
        repo = payload["data"]["repository"]
        return {key: repo[key] for key in ("isSecurityPolicyEnabled", "securityPolicyUrl", "stargazerCount", "forkCount",
                                           "pushedAt", "isArchived")}
    if kind == "private_vulnerability_reporting":
        return {"enabled": bool(payload.get("enabled"))}
    if kind in ("repository_advisories", "global_advisories"):
        rows = [{"ghsa_id": a.get("ghsa_id"), "cve_id": a.get("cve_id"), "severity": a.get("severity"),
                 "summary": a.get("summary"), "published_at": a.get("published_at"), "url": a.get("html_url"),
                 "matched_terms": _match_terms(f"{a.get('summary')} {a.get('description')}", terms)} for a in payload]
        return {"count": len(rows), "truncated": len(rows) >= 100, "advisories": rows,
                "matching": [r["ghsa_id"] for r in rows if r["matched_terms"]]}
    if kind == "release_notes":
        hits = []
        for release in payload:
            for term in _match_terms(release.get("body") or "", terms):
                body = release["body"]
                at = body.casefold().find(term.casefold())
                hits.append({"tag": release.get("tag_name"), "url": release.get("html_url"), "term": term,
                             "excerpt": " ".join(body[max(0, at - 80):at + 80].split())})
        return {"releases": len(payload), "truncated": len(payload) >= 100, "matches": hits}
    if kind == "issues_and_pull_requests":
        items = [{"number": i.get("number"), "title": i.get("title"), "url": i.get("html_url"), "state": i.get("state"),
                  "type": "pull_request" if "pull_request" in i else "issue"} for i in payload.get("items", [])]
        return {"total_count": payload.get("total_count", 0), "items": items}
    if kind == "discussions":
        search = payload["data"]["search"]
        return {"total_count": search["discussionCount"], "items": [n for n in search["nodes"] if n]}
    if kind == "recent_commits":
        return {"commits": [{"sha": c.get("sha"), "date": (c.get("commit") or {}).get("committer", {}).get("date"),
                             "message": ((c.get("commit") or {}).get("message") or "").split("\n", 1)[0],
                             "url": c.get("html_url")} for c in payload]}
    raise InputError(f"unknown source kind {kind}")


def gh_runner(executable: str) -> Runner:
    def run(args: list[str]) -> str:
        completed = subprocess.run([executable, *args], text=True, encoding="utf-8", capture_output=True,
                                   timeout=60, check=False, **hidden_window())
        if completed.returncode != 0:
            last = (completed.stderr.strip().splitlines() or ["no diagnostic"])[-1]
            raise RuntimeError(re.sub(r"\s+", " ", last)[:200])
        return completed.stdout
    return run


def collect(sources: list[dict[str, Any]], terms: list[str], runner: Runner) -> None:
    for source in sources:
        try:
            source["result"] = summarize(source, json.loads(runner(source["gh"]) or "null"), terms)
            source["status"] = "ok"
        except (RuntimeError, json.JSONDecodeError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
            source["status"], source["note"] = "error", f"{type(exc).__name__}: {exc}"[:240]


def scan_documents(root: Path, terms: list[str], limit: int = 200) -> list[dict[str, Any]]:
    """Term matches in a local checkout's README, changelog, release and docs files, with file and line."""
    root = root.resolve(strict=True)
    hits: list[dict[str, Any]] = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = path.relative_to(root)
        if any(part.startswith(".") or part in ("node_modules", "vendor") for part in rel.parts[:-1]):
            continue
        in_docs = any(part.casefold() in ("doc", "docs", "documentation") for part in rel.parts[:-1])
        if not DOC_NAMES.match(path.name) and not (in_docs and path.suffix.casefold() in DOC_SUFFIXES):
            continue
        if path.stat().st_size > 2 * 1024 * 1024:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            for term in _match_terms(line, terms):
                hits.append({"file": rel.as_posix(), "line": number, "term": term, "text": " ".join(line.split())[:200]})
                if len(hits) >= limit:
                    return hits
    return hits


def new_receipt(args: argparse.Namespace) -> dict[str, Any]:
    if not REPO_RE.fullmatch(args.repository):
        raise InputError("--repository must be owner/name")
    terms = sorted({t.strip() for t in args.term if t.strip()})
    if not terms:
        raise InputError("give at least one --term")
    package = None
    if args.package:
        ecosystem, sep, name = args.package.partition(":")
        if not sep or not ecosystem or not name:
            raise InputError("--package must be ecosystem:name, such as go:example.org/module")
        package = (ecosystem.lower(), name)
    if args.since and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.since):
        raise InputError("--since must be YYYY-MM-DD")
    receipt = {
        "subject": args.subject.strip(), "repository": args.repository,
        "package": {"ecosystem": package[0], "name": package[1]} if package else None,
        "terms": terms, "paths": sorted(set(args.path or [])), "created_utc": now_utc(),
        "collection": {"mode": "plan", "collected_utc": None},
        "sources": plan_sources(args.repository, terms, sorted(set(args.path or [])), package, args.since),
        "local_documents": None,
        "judgment": {
            "design_intent": {"verdict": None, "citations": [], "threat_model_argument": ""},
            "novelty": {"verdict": None, "related": []},
            "visibility": {"rating": None, "factors": []},
            "decision": {"action": None, "reason": ""},
        },
        "limits": LIMITS,
    }
    if not receipt["subject"]:
        raise InputError("--subject must not be empty")
    if args.docs:
        receipt["local_documents"] = {"root_label": args.docs_label, "matches": scan_documents(args.docs, terms)}
    return receipt


def validate(receipt: Any) -> list[str]:
    if not isinstance(receipt, dict):
        return ["receipt must be an object"]
    problems = []
    for source in receipt.get("sources", []):
        status = source.get("status")
        if status not in ("ok", "skipped", "error"):
            problems.append(f"source {source.get('id')} is {status}; run it, or mark it skipped with a note")
        elif status != "ok" and not str(source.get("note", "")).strip():
            problems.append(f"source {source.get('id')} is {status} without a note")
    judgment = receipt.get("judgment") or {}
    for part, allowed in VERDICTS.items():
        key = "rating" if part == "visibility" else "action" if part == "decision" else "verdict"
        if (judgment.get(part) or {}).get(key) not in allowed:
            problems.append(f"judgment.{part}.{key} must be one of: {', '.join(allowed)}")
    intent, novelty = judgment.get("design_intent") or {}, judgment.get("novelty") or {}
    visibility, decision = judgment.get("visibility") or {}, judgment.get("decision") or {}
    if intent.get("verdict") in ("documented", "contradicted") and not intent.get("citations"):
        problems.append("a documented or contradicted design intent needs at least one citation")
    if novelty.get("verdict") in ("related_public_report", "public_duplicate", "fixed_publicly") and not novelty.get("related"):
        problems.append("a related, duplicate or fixed verdict needs the related reports")
    if visibility.get("rating") and not visibility.get("factors"):
        problems.append("the visibility rating needs its factors")
    if not str(decision.get("reason", "")).strip():
        problems.append("judgment.decision.reason must explain the action")
    if (intent.get("verdict") == "documented" and decision.get("action") == "proceed"
            and not str(intent.get("threat_model_argument", "")).strip()):
        problems.append("proceeding on documented behavior needs threat_model_argument: why the design is unsafe "
                        "under the product's own threat model; otherwise proceed_as_hardening")
    if novelty.get("verdict") in ("public_duplicate", "fixed_publicly") and decision.get("action") in ("proceed", "proceed_as_hardening"):
        problems.append("a public duplicate or public fix cannot proceed as a new report; deprioritize or stop")
    return problems


def screen_candidates(repositories: list[str]) -> dict[str, Any]:
    """One row per candidate repository with its screening queries, empty signals and empty judgment columns."""
    seen: set[str] = set()
    candidates = []
    for repository in repositories:
        if not REPO_RE.fullmatch(repository) or repository.casefold() in seen:
            raise InputError(f"each repository must be owner/name and listed once: {repository}")
        seen.add(repository.casefold())
        sources = [s for s in plan_sources(repository, [], [], None, None) if s["kind"] in SCREEN_KINDS]
        candidates.append({"repository": repository, "sources": sources, "signals": screen_signals(sources),
                           "judgments": {key: "" for key in JUDGMENTS}, "rank": None})
    if len(candidates) < 2:
        raise InputError("screening compares at least two candidate repositories")
    return {"created_utc": now_utc(), "collection": {"mode": "plan"}, "limits": SCREEN_LIMITS, "candidates": candidates}


def screen_signals(sources: list[dict[str, Any]]) -> dict[str, Any]:
    """The public signals of one candidate; None wherever a query has not run or failed."""
    found = {s["kind"]: s["result"] for s in sources if s["status"] == "ok"}
    profile = found.get("repository_profile") or {}
    advisories = found.get("repository_advisories")
    reporting = found.get("private_vulnerability_reporting")
    return {"stars": profile.get("stargazerCount"), "forks": profile.get("forkCount"), "pushed_at": profile.get("pushedAt"),
            "archived": profile.get("isArchived"), "security_policy": profile.get("isSecurityPolicyEnabled"),
            "private_reporting": None if reporting is None else reporting["enabled"],
            "published_advisories": None if advisories is None else advisories["count"]}


def screen_markdown(screen: dict[str, Any]) -> str:
    header = ["Repository", "Stars", "Last push", "Archived", "Security policy", "Private reporting", "Published advisories",
              "Trust-boundary surfaces", "Chain potential", "Lab cost", "Duplicate likelihood"]

    def cell(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, bool):
            return "yes" if value else "no"
        return str(value).replace("|", "\\|")
    rows = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    for item in screen["candidates"]:
        signals, judged = item["signals"], item["judgments"]
        values = [item["repository"], signals["stars"], (signals["pushed_at"] or "")[:10] or None, signals["archived"],
                  signals["security_policy"], signals["private_reporting"], signals["published_advisories"],
                  judged["trust_boundary_surfaces"], judged["chain_potential"], judged["lab_cost"], judged["duplicate_likelihood"]]
        rows.append("| " + " | ".join(cell(value) for value in values) + " |")
    return "\n".join(rows) + "\n\n" + screen["limits"] + "\n"


def _write(path: Path, text: str, replace: bool) -> None:
    if path.exists() and not replace:
        raise InputError(f"output exists; pass --replace after review: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(text)
    os.replace(temporary, path)


def write_json(path: Path, value: Any, replace: bool) -> None:
    _write(path, json.dumps(value, indent=2, ensure_ascii=False) + "\n", replace)


def _runner(gh: str) -> Runner:
    executable = shutil.which(gh) or (gh if Path(gh).is_file() else None)
    if not executable:
        raise InputError(f"GitHub CLI not found: {gh}; run without --network and make the listed queries by hand")
    return gh_runner(executable)


def main(argv: list[str] | None = None, runner: Runner | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("plan", "collect"):
        item = sub.add_parser(command)
        item.add_argument("--subject", required=True)
        item.add_argument("--repository", required=True, help="owner/name")
        item.add_argument("--term", action="append", required=True, help="search term, repeated")
        item.add_argument("--path", action="append", help="repository path whose recent commits matter, repeated")
        item.add_argument("--package", help="ecosystem:name for the global advisory database")
        item.add_argument("--since", help="earliest commit date, YYYY-MM-DD")
        item.add_argument("--docs", type=Path, help="local checkout or export whose documentation is scanned offline")
        item.add_argument("--docs-label", default="local checkout", help="how the receipt names the scanned tree")
        item.add_argument("--output", required=True, type=Path)
        item.add_argument("--replace", action="store_true")
        if command == "collect":
            item.add_argument("--network", choices=("github",), required=True, help="explicitly allow read-only GitHub queries")
            item.add_argument("--gh", default="gh", help="GitHub CLI executable")
    check = sub.add_parser("validate")
    check.add_argument("--receipt", required=True, type=Path)
    screen = sub.add_parser("screen", help="compare candidate repositories before choosing what to audit")
    screen.add_argument("--repository", action="append", required=True, help="owner/name, repeated; at least two")
    screen.add_argument("--network", choices=("github",), help="explicitly allow read-only GitHub queries")
    screen.add_argument("--gh", default="gh", help="GitHub CLI executable")
    screen.add_argument("--output", required=True, type=Path, help="screening JSON")
    screen.add_argument("--markdown", type=Path, help="also write the comparison as a Markdown table")
    screen.add_argument("--replace", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "screen":
            result = screen_candidates(args.repository)
            if args.network:
                runner = runner or _runner(args.gh)
                for candidate in result["candidates"]:
                    collect(candidate["sources"], [], runner)
                    candidate["signals"] = screen_signals(candidate["sources"])
                result["collection"] = {"mode": "github", "collected_utc": now_utc()}
            write_json(args.output.expanduser().resolve(), result, args.replace)
            if args.markdown:
                _write(args.markdown.expanduser().resolve(), screen_markdown(result), args.replace)
            errors = [f"{c['repository']}:{s['id']}" for c in result["candidates"] for s in c["sources"] if s["status"] == "error"]
            print(json.dumps({"output": str(args.output), "mode": result["collection"]["mode"],
                              "candidates": len(result["candidates"]), "errors": errors}, indent=2))
            return 0
        if args.command == "validate":
            try:
                receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise InputError(f"cannot read receipt: {exc}") from exc
            problems = validate(receipt)
            print(json.dumps({"valid": not problems, "problems": problems}, indent=2))
            return 0 if not problems else 1
        receipt = new_receipt(args)
        if args.command == "collect":
            runner = runner or _runner(args.gh)
            collect(receipt["sources"], receipt["terms"], runner)
            receipt["collection"] = {"mode": "github", "collected_utc": now_utc()}
        write_json(args.output.expanduser().resolve(), receipt, args.replace)
        errors = [s["id"] for s in receipt["sources"] if s["status"] == "error"]
        print(json.dumps({"output": str(args.output), "mode": receipt["collection"]["mode"],
                          "sources": len(receipt["sources"]), "errors": errors}, indent=2))
        return 0
    except (InputError, OSError) as exc:
        print(f"ERROR={exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
