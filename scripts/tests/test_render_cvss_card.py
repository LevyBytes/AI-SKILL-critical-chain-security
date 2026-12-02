from __future__ import annotations

import copy
import importlib.util
import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


card = load("render_cvss_card")
severity = load("calculate_severity")
SPEC = json.loads((SCRIPTS.parent / "assets" / "cvss-card.example.json").read_text(encoding="utf-8"))
V40 = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"


def receipt(score=9.1, level="CRITICAL", vector=V40):
    """A receipt shaped like calculate_severity's output, hashed the same way."""
    return severity._with_receipt_hash({"nomenclature": "CVSS-B", "vector": vector, "score": score, "severity": level,
                                        "base_score": score, "base_severity": level, "calculation": {}})


class CardTests(unittest.TestCase):
    def test_card(self):
        page, alt = card.render(receipt(), SPEC)
        self.assertNotIn("${", page)
        self.assertIn('<div class="chip hot"><small>AV</small><b>Network</b></div>', page)
        self.assertIn('<div class="chip cond"><small>AT</small><b>Present</b></div>', page)
        self.assertIn('<div class="chip none"><small>VA</small><b>None</b></div>', page)
        self.assertIn("left: calc(91.0% - 6px)", page)
        self.assertIn("--sev: #ef4444", page)
        self.assertIn("CVSS 4.0 · REPORTER ASSESSMENT", page)
        self.assertEqual(page.count('class="grp"'), 3)
        self.assertTrue(alt.startswith("CVSS 4.0 reporter assessment for Synthetic File Share Account Linking: 9.1 Critical, CVSS:4.0/"))
        self.assertIn("weakness CWE-287", alt)

    def test_case_receipt_shows_its_selected_vector(self):
        medium = "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
        case = severity._with_receipt_hash({
            "subject": "s", "alternatives": [], "deployment_conditions": [],
            "selected": {"nomenclature": "CVSS-B", "vector": medium, "score": 5.9, "severity": "MEDIUM",
                         "rationale": {metric: "r" for metric in severity.BASE_METRICS}},
            "score_range": {"minimum": 5.9, "maximum": 5.9}, "severity_changes_across_alternatives": False})
        page, alt = card.render(case, SPEC)
        self.assertIn('<div class="chip cond"><small>AC</small><b>High</b></div>', page)
        self.assertIn("--sev: #eab308", page)
        self.assertIn("5.9 Medium, " + medium, alt)

    def test_text_is_escaped(self):
        spec = copy.deepcopy(SPEC)
        spec["title"] = "<script>x</script>"
        spec["facts"][0]["value"] = "a&b"
        page, _ = card.render(receipt(), spec)
        self.assertNotIn("<script>x", page)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", page)
        self.assertIn("a&amp;b", page)

    def test_refusals(self):
        tampered = receipt()
        tampered["result"]["score"] = 9.9
        other = receipt(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        for value in (tampered, other):
            with self.assertRaises(card.InputError):
                card.render(value, SPEC)
        changes = {
            "overlong title": {"title": "x" * 41},
            "unknown tone": {"facts": [{"key": "k", "value": "v", "tone": "loud"}]},
            "too many rows": {"left_rows": [{"key": "K", "value": "v"}] * 17},
            "unknown assessment": {"assessment": "anonymous"},
            "unsupported key": {"logo": "x.png"},
            "long fact value": {"facts": [{"key": "k", "value": "v" * 19}]},
        }
        for name, change in changes.items():
            spec = copy.deepcopy(SPEC)
            spec.update(change)
            with self.subTest(name), self.assertRaises(card.InputError):
                card.render(receipt(), spec)

    def test_screenshot_uses_a_throwaway_profile(self):
        command = card.screenshot_command(Path("browser.exe"), Path("card.html"), Path("card.png"), Path("tmp-profile"))
        self.assertIn("--headless=new", command)
        self.assertIn("--user-data-dir=tmp-profile", command)
        self.assertIn("--window-size=1280,480", command)
        self.assertTrue(command[-1].startswith("file:"))

    def test_capture_runs_headless_without_a_console_window(self):
        import subprocess
        from unittest import mock
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "receipt.json").write_text(json.dumps(receipt()), encoding="utf-8")
            (root / "spec.json").write_text(json.dumps(SPEC), encoding="utf-8")
            browser = root / "browser-under-test.exe"
            browser.write_bytes(b"")
            png = root / "card.png"

            def fake_run(command, **kwargs):
                png.write_bytes(b"png")
                return subprocess.CompletedProcess(command, 0, "", "")
            with mock.patch.object(card.subprocess, "run", side_effect=fake_run) as run, redirect_stdout(io.StringIO()):
                code = card.main(["--receipt", str(root / "receipt.json"), "--spec", str(root / "spec.json"),
                                  "--output", str(root / "card.html"), "--png", str(png), "--browser", str(browser)])
        self.assertEqual(code, 0)
        command, kwargs = run.call_args.args[0], run.call_args.kwargs
        self.assertIn("--headless=new", command)
        self.assertEqual(kwargs.get("creationflags"), getattr(subprocess, "CREATE_NO_WINDOW", None))

    def test_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "receipt.json").write_text(json.dumps(receipt()), encoding="utf-8")
            (root / "spec.json").write_text(json.dumps(SPEC), encoding="utf-8")
            base = ["--receipt", str(root / "receipt.json"), "--spec", str(root / "spec.json"), "--output", str(root / "card.html")]
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                self.assertEqual(card.main(base), 0)
                self.assertEqual(card.main(base), 2)
                self.assertEqual(card.main(base + ["--replace", "--png", str(root / "card.png")]), 2)
            self.assertRegex(json.loads(out.getvalue())["alt"], re.compile(r"9\.1 Critical"))
            self.assertTrue((root / "card.html").read_text(encoding="utf-8").startswith("<!doctype html>"))


if __name__ == "__main__":
    unittest.main()
