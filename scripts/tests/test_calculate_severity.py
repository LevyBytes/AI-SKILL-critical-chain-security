from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "calculate_severity.py"
SPEC = importlib.util.spec_from_file_location("calculate_severity", SCRIPT)
assert SPEC and SPEC.loader
severity = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(severity)
V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
SELECTED = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
HIDDEN = severity.hidden_window()
NODE = shutil.which("node")
# The Base values the CVSS 4.0 specification allows, in its metric order.
VALUES = {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
          **{metric: "HLN" for metric in ("VC", "VI", "VA", "SC", "SI", "SA")}}


def synthetic_checkout(root: Path, score: str | None = "5.5") -> None:
    """A stand-in with the FIRST file layout; it proves delegation, not an official score.

    With score=None it scores from the metrics, so alternatives can change the severity: 3, plus 2 for each High
    impact, minus 1 when attack requirements are present.
    """
    order = ",".join(f"{metric}:[{','.join(repr(value) for value in values)}]" for metric, values in VALUES.items())
    (root / "metrics.js").write_text(f"expectedMetricOrder={{{order}}};\n", encoding="utf-8")
    (root / "cvss_lookup.js").write_text("cvssLookup_global={};\n", encoding="utf-8")
    (root / "max_composed.js").write_text("maxComposed={};\n", encoding="utf-8")
    (root / "max_severity.js").write_text("maxSeverity={};\n", encoding="utf-8")
    if score is None:
        body = ("function cvss_score(s){let n=3;for(const k of ['VC','VI','VA','SC','SI','SA'])if(s[k]==='H')n+=2;"
                "if(s.AT==='P')n-=1;return Math.min(10,n)}")
    else:
        body = f"function cvss_score(){{return {score}}}"
    (root / "cvss_score.js").write_text("function macroVector(x){return '001200'}\n" + body + "\n", encoding="utf-8")


def case(**changes):
    value = {
        "subject": "Synthetic report disclosure",
        "selected": {"vector": SELECTED, "rationale": {metric: f"evidence for {metric}" for metric in severity.BASE_METRICS}},
        "alternatives": [
            {"vector": SELECTED.replace("AT:P", "AT:N"), "changes": "AT:N",
             "reason_not_selected": "The attack needs a deployment condition outside the attacker's control."},
            {"vector": SELECTED.replace("VI:N/VA:N", "VI:H/VA:H"), "changes": "VI:H and VA:H",
             "reason_not_selected": "No integrity or availability loss was demonstrated."},
        ],
    }
    value.update(changes)
    return value


class ReceiptTests(unittest.TestCase):
    def test_base_selections_name_every_metric_in_order(self) -> None:
        selections = severity.base_selections(SELECTED)
        self.assertEqual(
            [("Attack Vector", "Network"), ("Attack Complexity", "Low"), ("Attack Requirements", "Present"),
             ("Privileges Required", "None"), ("User Interaction", "None"), ("Vulnerable System Confidentiality", "High"),
             ("Vulnerable System Integrity", "None"), ("Vulnerable System Availability", "None"),
             ("Subsequent System Confidentiality", "None"), ("Subsequent System Integrity", "None"),
             ("Subsequent System Availability", "None")],
            [(item["name"], item["value_name"]) for item in selections])
        self.assertEqual(list(severity.BASE_METRICS), [item["metric"] for item in selections])
        for vector in ("CVSS:4.0/AV:N/AC:L", SELECTED.replace("AV:N", "AV:Z")):
            with self.subTest(vector=vector), self.assertRaises(severity.ScoreError):
                severity.base_selections(vector)

    def test_name_table_covers_every_specification_value(self) -> None:
        self.assertEqual(tuple(VALUES), severity.BASE_METRICS)
        for metric, _, words in severity.BASE_NAMES:
            self.assertEqual(set(VALUES[metric]), set(words), metric)

    def test_other_prefixes_and_a_missing_calculator_are_input_errors(self) -> None:
        for vector, calculator in (("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Path(".")), (V40, None)):
            with self.subTest(vector=vector), self.assertRaises(severity.ScoreError):
                severity.calculate(vector, calculator)

    def test_hash_is_deterministic_and_covers_payload(self) -> None:
        result = {"vector": V40, "score": 5.5, "severity": "MEDIUM"}
        first, second = severity._with_receipt_hash(dict(result)), severity._with_receipt_hash(dict(result))
        self.assertEqual(first["receipt_sha256"], second["receipt_sha256"])
        digest = first.pop("receipt_sha256")
        self.assertEqual(digest, severity.hashlib.sha256(severity._canonical_json(first)).hexdigest())
        self.assertEqual({"receipt_hash_algorithm", "receipt_hash_scope", "result"}, set(first))


@unittest.skipUnless(NODE, "Node is required for the FIRST delegation tests")
class FirstDelegationTests(unittest.TestCase):
    def test_unpinned_checkout_is_refused_unless_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            synthetic_checkout(root)
            with self.assertRaises(severity.ExternalCalculatorError):
                severity.calculate(V40, root)
            result = severity.calculate(V40, root, allow_unpinned=True)["result"]
        self.assertEqual(5.5, result["base_score"])
        self.assertFalse(result["calculation"]["pinned_revision_match"])
        self.assertIn("unpinned", result["calculation"]["identity_assurance"])
        self.assertEqual(5, len(result["calculation"]["files"]))

    def test_pinned_hashes_are_recognized_and_bad_scores_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            synthetic_checkout(root)
            pinned = copy.deepcopy(severity.PINNED_FIRST)
            pinned["files"] = {name: severity._sha256(root / name) for name in severity.V4_FILES}
            with mock.patch.object(severity, "PINNED_FIRST", pinned):
                result = severity.calculate(V40, root)["result"]
                self.assertTrue(result["calculation"]["pinned_revision_match"])
            synthetic_checkout(root, score="11")
            with self.assertRaises(severity.ExternalCalculatorError):
                severity.calculate(V40, root, allow_unpinned=True)

    def test_missing_checkout_file_is_an_input_error(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            synthetic_checkout(root)
            (root / "cvss_lookup.js").unlink()
            with self.assertRaises(severity.ScoreError):
                severity.calculate(V40, root, allow_unpinned=True)

    def test_missing_duplicate_unordered_and_unknown_metrics_are_refused(self) -> None:
        invalid = (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N",
            "CVSS:4.0/AV:N/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            V40.replace("AV:N", "AV:Z"),
        )
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            synthetic_checkout(root)
            for vector in invalid:
                with self.subTest(vector=vector), self.assertRaises(severity.ExternalCalculatorError):
                    severity.calculate(vector, root, allow_unpinned=True)

    def test_receipt_names_every_base_selection(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            synthetic_checkout(root)
            result = severity.calculate(V40, root, allow_unpinned=True)["result"]
        selections = [f"{item['name']}: {item['value_name']}" for item in result["base_selections"]]
        self.assertEqual(list(severity.BASE_METRICS), [item["metric"] for item in result["base_selections"]])
        self.assertEqual(["Attack Vector: Network", "Attack Complexity: Low", "Attack Requirements: None"], selections[:3])
        self.assertEqual("Vulnerable System Confidentiality: High", selections[5])
        self.assertEqual("Subsequent System Availability: None", selections[10])
        self.assertNotIn("attribution", result["calculation"])
        self.assertNotIn("version", result)


class HiddenWindowTests(unittest.TestCase):
    def test_node_runs_without_a_console_window(self) -> None:
        reply = subprocess.CompletedProcess([], 0, stdout=json.dumps(
            {"score": 5.5, "severity": "MEDIUM", "macro": "001200", "nomenclature": "CVSS-B"}), stderr="")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            synthetic_checkout(root)
            with mock.patch.object(severity.shutil, "which", return_value="node-under-test"), \
                    mock.patch.object(severity.subprocess, "run", return_value=reply) as run:
                severity.calculate(V40, root, allow_unpinned=True)
        self.assertEqual(run.call_args.kwargs.get("creationflags"), getattr(subprocess, "CREATE_NO_WINDOW", None))
        with mock.patch.object(severity.sys, "platform", "linux"):
            self.assertEqual(severity.hidden_window(), {})


class SeverityCaseTests(unittest.TestCase):
    @unittest.skipUnless(NODE, "Node is required to score a case")
    def test_case_scores_selected_and_alternatives(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            synthetic_checkout(root, score=None)
            result = severity.calculate_case(case(), root, allow_unpinned=True)["result"]
            empty = severity.calculate_case(case(alternatives=[]), root, allow_unpinned=True)["result"]
        self.assertEqual(4.0, result["selected"]["score"])
        self.assertEqual([5.0, 8.0], [item["score"] for item in result["alternatives"]])
        self.assertEqual({"minimum": 4.0, "maximum": 8.0}, result["score_range"])
        self.assertTrue(result["severity_changes_across_alternatives"])
        self.assertEqual("evidence for AV", result["selected"]["rationale"]["AV"])
        self.assertEqual([], empty["alternatives"])
        self.assertFalse(empty["severity_changes_across_alternatives"])

    def test_case_rejections(self) -> None:
        missing = case()
        del missing["selected"]["rationale"]["AC"]
        blank = case()
        blank["selected"]["rationale"]["AC"] = " "
        repeated = case(alternatives=[{"vector": SELECTED, "changes": "none", "reason_not_selected": "same"}])
        no_reason = case()
        del no_reason["alternatives"][0]["reason_not_selected"]
        no_list = case()
        del no_list["alternatives"]
        extra = case(notes="free text")
        for name, value in {"missing rationale": missing, "blank rationale": blank, "repeats the selected vector": repeated,
                            "alternative without reason": no_reason, "alternatives omitted": no_list,
                            "unsupported key": extra}.items():
            with self.subTest(name), self.assertRaises(severity.ScoreError):
                severity.validate_case(value)

    def test_bundled_example_case_is_valid(self) -> None:
        example = json.loads((SCRIPT.parents[1] / "assets" / "severity-case.example.json").read_text(encoding="utf-8"))
        checked = severity.validate_case(example)
        self.assertEqual(11, len(checked["rationale"]))
        self.assertTrue(checked["alternatives"])


@unittest.skipUnless(NODE, "Node is required for the command-line tests")
class CliTests(unittest.TestCase):
    def test_json_stdout_and_usage_error_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            synthetic_checkout(Path(folder))
            good = subprocess.run([sys.executable, str(SCRIPT), "--vector", V40, "--first-calculator", folder,
                                   "--allow-unpinned"], text=True, capture_output=True, check=False, **HIDDEN)
        self.assertEqual(0, good.returncode, good.stderr)
        self.assertEqual(5.5, json.loads(good.stdout)["result"]["base_score"])
        self.assertEqual("", good.stderr)
        bad = subprocess.run([sys.executable, str(SCRIPT), "--vector", "CVSS:3.1/AV:N"], text=True, capture_output=True,
                             check=False, **HIDDEN)
        self.assertEqual(2, bad.returncode)
        self.assertEqual("", bad.stdout)
        self.assertIn("must begin with CVSS:4.0/", bad.stderr)

    def test_output_requires_explicit_replace_and_case_cli(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            checkout = root / "first"
            checkout.mkdir()
            synthetic_checkout(checkout, score=None)
            output = root / "receipt.json"
            output.write_text("owner data\n", encoding="utf-8")
            refused = subprocess.run([sys.executable, str(SCRIPT), "--vector", V40, "--first-calculator", str(checkout),
                                      "--allow-unpinned", "--output", str(output)],
                                     text=True, capture_output=True, check=False, **HIDDEN)
            self.assertEqual(2, refused.returncode)
            self.assertEqual("owner data\n", output.read_text(encoding="utf-8"))
            case_path = root / "case.json"
            case_path.write_text(json.dumps(case()), encoding="utf-8")
            scored = subprocess.run([sys.executable, str(SCRIPT), "--case", str(case_path), "--first-calculator", str(checkout),
                                     "--allow-unpinned"], text=True, capture_output=True, check=False, **HIDDEN)
            self.assertEqual(0, scored.returncode, scored.stderr)
            self.assertEqual(8.0, json.loads(scored.stdout)["result"]["score_range"]["maximum"])


if __name__ == "__main__":
    unittest.main()
