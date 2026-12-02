from __future__ import annotations

import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "range_check.py"
SPEC = importlib.util.spec_from_file_location("range_check", SCRIPT)
assert SPEC and SPEC.loader
range_check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(range_check)
EXAMPLE = SCRIPT.parents[1] / "assets" / "range-signatures.example.json"
VULNERABLE = "func callback() {\n\taccount := findOrCreateAccount(claims.Email)\n}\n"
FIXED = "func callback() {\n\tif !claims.EmailVerified { return }\n\taccount := findAccountBySubject(claims)\n}\n"
MIXED = "func callback() {\n\tif claims.EmailVerified { findOrCreateAccount(claims.Email) }\n}\n"
SETUP = "cfg := User{\n\tUsername: adminEmail,\n}\n"


class RangeCheck(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        self.signatures = range_check.load_signatures(json.loads(EXAMPLE.read_text(encoding="utf-8")))

    def tearDown(self):
        self.folder.cleanup()

    def tree(self, label, auth=None, setup=SETUP):
        root = self.root / label
        (root / "internal" / "setup" / "steps").mkdir(parents=True)
        (root / "internal" / "setup" / "steps" / "admin.go").write_text(setup, encoding="utf-8")
        if auth is not None:
            (root / "internal" / "auth").mkdir(parents=True)
            (root / "internal" / "auth" / "oidc.go").write_text(auth, encoding="utf-8")
        return label, root

    def test_versions_bracket_the_range(self):
        trees = [self.tree("1.0"), self.tree("2.0", VULNERABLE), self.tree("2.1", VULNERABLE),
                 self.tree("2.2", FIXED), self.tree("main", MIXED)]
        result = range_check.run(self.signatures, trees)
        self.assertEqual([row["verdict"] for row in result["trees"]],
                         ["review", "matches_vulnerable", "matches_vulnerable", "matches_fixed", "review"])
        self.assertEqual(result["contiguous_runs"], [{"first": "2.0", "last": "2.1", "labels": ["2.0", "2.1"]}])
        self.assertEqual(result["review"], ["1.0", "main"])
        statuses = {row["label"]: [s["status"] for s in row["signatures"]] for row in result["trees"]}
        self.assertEqual(statuses["1.0"], ["files_not_found", "vulnerable"])
        self.assertEqual(statuses["main"], ["mixed", "vulnerable"])
        hit = result["trees"][1]["signatures"][0]["vulnerable"][0]["matches"][0]
        self.assertEqual(hit, {"file": "internal/auth/oidc.go", "line": 2})

    def test_regression_after_a_fix_gives_two_runs_and_moved_code_needs_review(self):
        trees = [self.tree("2.0", VULNERABLE), self.tree("2.2", FIXED), self.tree("3.0", VULNERABLE),
                 self.tree("3.1", "func callback() { account := lookup(claims) }\n")]
        result = range_check.run(self.signatures, trees)
        self.assertEqual([run["labels"] for run in result["contiguous_runs"]], [["2.0"], ["3.0"]])
        self.assertEqual(result["trees"][3]["verdict"], "review")
        self.assertEqual(result["trees"][3]["signatures"][0]["status"], "not_found")

    def test_markdown_table(self):
        result = range_check.run(self.signatures, [self.tree("2.0", VULNERABLE)])
        table = range_check.markdown(result)
        self.assertIn("| Version | Verdict | S-1 | S-2 |", table)
        self.assertIn("| 2.0 | matches_vulnerable | vulnerable | vulnerable |", table)

    def test_signature_refusals(self):
        base = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        bad = []
        for change in ({"files": ["../outside/*.go"]}, {"files": []}, {"vulnerable": []}, {"vulnerable": ["("]},
                       {"id": "S 1"}, {"extra": True}):
            value = json.loads(json.dumps(base))
            value["signatures"][0].update(change)
            bad.append(value)
        duplicate = json.loads(json.dumps(base))
        duplicate["signatures"][1]["id"] = "S-1"
        bad += [duplicate, dict(base, notes="free text"), dict(base, subject=" ")]
        for value in bad:
            with self.subTest(value=str(value)[:80]), self.assertRaises(range_check.InputError):
                range_check.load_signatures(value)

    def test_tree_refusals_and_cli(self):
        label, root = self.tree("2.0", VULNERABLE)
        for values in (["2.0"], [f"2.0={root}", f"2.0={root}"], [f"bad label={root}"], [f"2.0={root / 'missing'}"]):
            with self.subTest(values), self.assertRaises(range_check.InputError):
                range_check.parse_trees(values)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(range_check.main(["--signatures", str(EXAMPLE), "--tree", f"2.0={root}", "--format", "markdown"]), 0)
        self.assertIn("matches_vulnerable", out.getvalue())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(range_check.main(["--signatures", str(root / "none.json"), "--tree", f"2.0={root}"]), 2)


if __name__ == "__main__":
    unittest.main()
