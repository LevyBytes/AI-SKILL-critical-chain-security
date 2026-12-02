#!/usr/bin/env python3
"""Render a 1280 x 480 CVSS severity card from a verified severity receipt and a short card spec."""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from string import Template
from typing import Any

TEMPLATE = Path(__file__).resolve().parents[1] / "assets" / "cvss-card.template.html"
ASSESSMENTS = {"reporter": "REPORTER ASSESSMENT", "vendor": "VENDOR SCORE", "cna": "CNA SCORE", "platform": "PLATFORM SCORE"}
TONES = {"plain", "good", "bad", "warn", "muted"}
SEVERITY_COLORS = {"NONE": "#64748b", "LOW": "#22c55e", "MEDIUM": "#eab308", "HIGH": "#f97316", "CRITICAL": "#ef4444"}
WORDS = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"}, "AT": {"N": "None", "P": "Present"},
    "PR": {"N": "None", "L": "Low", "H": "High"}, "UI": {"N": "None", "P": "Passive", "A": "Active"},
}
IMPACT = {"H": "High", "L": "Low", "N": "None"}
FAVORS_ATTACKER = {"AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "N"}
STANDARD = "CVSS 4.0"
GROUPS = (("EXPLOITABILITY", ("AV", "AC", "AT", "PR", "UI")), ("VULNERABLE SYSTEM", ("VC", "VI", "VA")),
          ("SUBSEQUENT SYSTEM", ("SC", "SI", "SA")))
LIMITS = {"title": 40, "subtitle": 90, "left_title": 28, "left_key": 6, "left_value": 22, "left_rows": 16,
          "fact_key": 12, "fact_value": 18, "facts": 10}


class InputError(ValueError):
    """Invalid receipt, spec or arguments."""


def hidden_window() -> dict[str, int]:
    """Start children without opening a console window on Windows; the browser itself runs headless."""
    return {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_receipt(receipt: Any) -> dict[str, Any]:
    """The scored vector of a verified receipt; a severity-case receipt yields its selected vector."""
    if not isinstance(receipt, dict) or "receipt_sha256" not in receipt or "result" not in receipt:
        raise InputError("receipt must be the JSON written by calculate_severity.py")
    body = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    if hashlib.sha256(_canonical(body)).hexdigest() != receipt["receipt_sha256"]:
        raise InputError("receipt hash does not match its content; recalculate instead of editing a receipt")
    result = receipt["result"].get("selected", receipt["result"])
    for key in ("vector", "score", "severity"):
        if key not in result:
            raise InputError(f"receipt result is missing {key}")
    if not str(result["vector"]).startswith("CVSS:4.0/"):
        raise InputError("receipt must hold a CVSS 4.0 vector")
    return result


def _text(spec: dict[str, Any], key: str, limit: int, *, required: bool = True) -> str:
    value = spec.get(key, "")
    if not isinstance(value, str) or (required and not value.strip()):
        raise InputError(f"{key} must be a nonempty string")
    if len(value) > limit:
        raise InputError(f"{key} is longer than {limit} characters; shorten it so the card does not overflow")
    return value.strip()


def _rows(items: Any, field: str, key_limit: int, value_limit: int, count: int) -> list[dict[str, str]]:
    if not isinstance(items, list) or len(items) > count:
        raise InputError(f"{field} must be an array of at most {count} rows")
    rows = []
    for index, item in enumerate(items):
        if not isinstance(item, dict) or set(item) - {"key", "value", "tone"}:
            raise InputError(f"{field}[{index}] holds key, value and an optional tone")
        tone = item.get("tone", "plain")
        if tone not in TONES:
            raise InputError(f"{field}[{index}].tone must be one of: {', '.join(sorted(TONES))}")
        key, value = str(item.get("key", "")), str(item.get("value", ""))
        if not key or len(key) > key_limit or len(value) > value_limit:
            raise InputError(f"{field}[{index}] key must be 1 to {key_limit} and value up to {value_limit} characters")
        rows.append({"key": key, "value": value, "tone": tone})
    return rows


def _chip(metric: str, value: str) -> str:
    if metric in FAVORS_ATTACKER:
        word, tone = WORDS[metric][value], "hot" if value == FAVORS_ATTACKER[metric] else "cond"
    else:
        word, tone = IMPACT[value], {"H": "hot", "L": "cond", "N": "none"}[value]
    return f'<div class="chip {tone}"><small>{metric}</small><b>{word}</b></div>'


def metric_grid(vector: str) -> str:
    values = dict(part.split(":", 1) for part in vector.split("/")[1:])
    cells = []
    for label, metrics in GROUPS:
        cells.append(f'<div class="grp">{label}</div>')
        for metric in metrics:
            if metric not in values:
                raise InputError(f"vector lacks Base metric {metric}")
            cells.append(_chip(metric, values[metric]))
        cells += ['<div class="chip blank"></div>'] * (5 - len(metrics))
    return "".join(cells)


def render(receipt: Any, spec: Any) -> tuple[str, str]:
    """The card HTML and matching alt text."""
    result = load_receipt(receipt)
    if not isinstance(spec, dict):
        raise InputError("card spec must be an object")
    unknown = sorted(set(spec) - {"assessment", "title", "subtitle", "left_title", "left_rows", "facts"})
    if unknown:
        raise InputError("card spec contains unsupported keys: " + ", ".join(unknown))
    assessment = spec.get("assessment")
    if assessment not in ASSESSMENTS:
        raise InputError(f"assessment must be one of: {', '.join(ASSESSMENTS)}")
    title = _text(spec, "title", LIMITS["title"])
    subtitle = _text(spec, "subtitle", LIMITS["subtitle"], required=False)
    left_title = _text(spec, "left_title", LIMITS["left_title"])
    left = _rows(spec.get("left_rows", []), "left_rows", LIMITS["left_key"], LIMITS["left_value"], LIMITS["left_rows"])
    facts = _rows(spec.get("facts", []), "facts", LIMITS["fact_key"], LIMITS["fact_value"], LIMITS["facts"])
    esc = html.escape
    tone = lambda row: "" if row["tone"] == "plain" else f" {row['tone']}"  # noqa: E731
    score = float(result["score"])
    page = Template(TEMPLATE.read_text(encoding="utf-8")).substitute(
        page_title=esc(f"{title} {STANDARD} card"),
        severity_color=SEVERITY_COLORS[result["severity"]],
        marker_percent=f"{max(0.0, min(score, 10.0)) * 10:.1f}",
        title_size=str(40 if len(title) <= 30 else max(28, int(40 * 30 / len(title)))),
        left_title=esc(left_title),
        left_rows="".join(f'<div><span class="k">{esc(r["key"])}</span><span class="v{tone(r)}">{esc(r["value"])}</span></div>'
                          for r in left),
        eyebrow=esc(f"{STANDARD} · {ASSESSMENTS[assessment]}"),
        title=esc(title), subtitle=esc(subtitle),
        metric_grid=metric_grid(result["vector"]),
        vector=esc(result["vector"]),
        score_label=esc(f"{STANDARD} {result.get('nomenclature', 'CVSS-B')}"),
        score=f"{score:.1f}", severity=esc(result["severity"]),
        facts="".join(f'<div><span class="key">{esc(r["key"])}</span><span class="val{tone(r)}">{esc(r["value"])}</span></div>'
                      for r in facts),
    )
    alt = (f"{STANDARD} {assessment} assessment for {title}: {score:.1f} {result['severity'].title()}, "
           f"{result['vector']}" + "".join(f", {r['key']} {r['value']}" for r in facts))
    return page, alt


def screenshot_command(browser: Path, page: Path, png: Path, profile: Path) -> list[str]:
    """Headless capture with a fresh throwaway profile; never a personal browser profile."""
    return [str(browser), "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
            "--no-default-browser-check", f"--user-data-dir={profile}", "--window-size=1280,480",
            "--force-device-scale-factor=2", f"--screenshot={png}", page.resolve().as_uri()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", required=True, type=Path, help="receipt written by calculate_severity.py")
    parser.add_argument("--spec", required=True, type=Path, help="card spec JSON")
    parser.add_argument("--output", required=True, type=Path, help="HTML card to write")
    parser.add_argument("--png", type=Path, help="also capture a 2560 x 960 PNG")
    parser.add_argument("--browser", type=Path, help="Chromium-family browser executable for --png")
    parser.add_argument("--replace", action="store_true")
    args = parser.parse_args(argv)
    try:
        receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
        spec = json.loads(args.spec.read_text(encoding="utf-8"))
        page, alt = render(receipt, spec)
        for path in (args.output, args.png):
            if path is not None and path.exists() and not args.replace:
                raise InputError(f"output exists; pass --replace after review: {path}")
        if args.png and not (args.browser and args.browser.is_file()):
            raise InputError("--png needs --browser with an existing Chromium-family executable")
        args.output.write_text(page, encoding="utf-8", newline="\n")
        if args.png:
            with tempfile.TemporaryDirectory(prefix="cvss-card-profile-") as profile:
                completed = subprocess.run(screenshot_command(args.browser, args.output, args.png.resolve(), Path(profile)),
                                           capture_output=True, text=True, timeout=120, check=False,
                                           **hidden_window())
            if completed.returncode != 0 or not args.png.is_file():
                raise InputError("headless capture failed; open the HTML at 1280 x 480 and capture it instead")
    except (InputError, OSError, json.JSONDecodeError, UnicodeDecodeError, subprocess.SubprocessError) as exc:
        print(f"ERROR={exc}", file=sys.stderr)
        return 2
    print(json.dumps({"html": str(args.output), "png": str(args.png) if args.png else None, "alt": alt}, indent=2,
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
