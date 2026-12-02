from __future__ import annotations

import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "source_permalinks.py"
SPEC = importlib.util.spec_from_file_location("source_permalinks", SCRIPT)
assert SPEC and SPEC.loader
permalinks = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(permalinks)
COMMIT = "0123456789abcdef0123456789abcdef01234567"
REPO = "https://github.com/example/demo"


def ledger(*evidence, conditions=None):
    data = {"findings": [{"id": "F-1", "title": "Synthetic login", "evidence": list(evidence)}]}
    if conditions is not None:
        data["deployment_conditions"] = conditions
    return data


class Permalinks(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.tree = Path(self.folder.name)
        (self.tree / "src" / "auth").mkdir(parents=True)
        (self.tree / "src" / "auth" / "login.go").write_text("".join(f"line {n}\n" for n in range(1, 21)), encoding="utf-8")
        (self.tree / "docs").mkdir()
        (self.tree / "docs" / "my file.md").write_text("one\ntwo\n", encoding="utf-8")

    def tearDown(self):
        self.folder.cleanup()

    def build(self, data, template=permalinks.HOSTS["github"], tree=True, ids=None):
        return permalinks.build(data, REPO, COMMIT, template, self.tree if tree else None, ids)

    def test_ranges_become_pinned_github_links_and_are_checked(self):
        result = self.build(ledger("src/auth/login.go:10-12", "src/auth/login.go:5", "docs/my file.md:2"))
        urls = [row["url"] for row in result["ranges"]]
        self.assertEqual(urls[0], f"{REPO}/blob/{COMMIT}/src/auth/login.go#L10-L12")
        self.assertEqual(urls[1], f"{REPO}/blob/{COMMIT}/src/auth/login.go#L5-L5")
        self.assertEqual(urls[2], f"{REPO}/blob/{COMMIT}/docs/my%20file.md#L2-L2")
        self.assertEqual(result["failed_count"], 0)
        self.assertRegex(result["ranges"][0]["excerpt_sha256"], r"^[0-9a-f]{64}$")
        self.assertIn("- [`src/auth/login.go:10-12`]", permalinks.markdown(result))

    def test_excerpt_hash_changes_with_the_cited_lines(self):
        first = self.build(ledger("src/auth/login.go:10-12"))["ranges"][0]["excerpt_sha256"]
        path = self.tree / "src" / "auth" / "login.go"
        path.write_text(path.read_text(encoding="utf-8").replace("line 11\n", "line eleven\n"), encoding="utf-8")
        self.assertNotEqual(first, self.build(ledger("src/auth/login.go:10-12"))["ranges"][0]["excerpt_sha256"])
        self.assertEqual(self.build(ledger("src/auth/login.go:1-3"))["ranges"][0]["status"], "ok")

    def test_broken_ranges_fail(self):
        result = self.build(ledger("src/auth/login.go:19-21", "src/auth/missing.go:1"))
        self.assertEqual([row["status"] for row in result["ranges"]], ["beyond_end", "missing_file"])
        self.assertEqual(result["failed_count"], 2)
        self.assertIn("(beyond_end)", permalinks.markdown(result))

    def test_other_evidence_is_skipped_not_linked(self):
        result = self.build(ledger("scan finding 7", "https://example.org/advisory:3", "test:F-1"))
        self.assertEqual(result["ranges"], [])
        self.assertEqual(len(result["skipped"]), 3)

    def test_conditions_and_selection(self):
        data = ledger("src/auth/login.go:1-2", conditions=[{"id": "DC-1", "condition": "Provider", "evidence": ["docs/my file.md:1"]}])
        self.assertEqual([row["owner"] for row in self.build(data)["ranges"]], ["F-1", "DC-1"])
        self.assertEqual([row["owner"] for row in self.build(data, ids={"DC-1"})["ranges"]], ["DC-1"])
        with self.assertRaises(permalinks.InputError):
            self.build(data, ids={"F-9"})

    def test_gitlab_and_custom_templates(self):
        gitlab = self.build(ledger("src/auth/login.go:3-4"), permalinks.HOSTS["gitlab"], tree=False)
        self.assertEqual(gitlab["ranges"][0]["url"], f"{REPO}/-/blob/{COMMIT}/src/auth/login.go#L3-4")
        self.assertEqual(gitlab["ranges"][0]["status"], "not_checked")
        custom = self.build(ledger("src/auth/login.go:3-4"), "{repository}/src/{commit}/{path}#lines-{start}:{end}", tree=False)
        self.assertTrue(custom["ranges"][0]["url"].endswith("#lines-3:4"))

    def test_refusals(self):
        bad = {
            "branch instead of commit": dict(commit="main"),
            "short commit": dict(commit=COMMIT[:12]),
            "plain http repository": dict(repository="http://github.com/example/demo"),
        }
        for name, change in bad.items():
            with self.subTest(name), self.assertRaises(permalinks.InputError):
                permalinks.build(ledger("src/auth/login.go:1"), change.get("repository", REPO), change.get("commit", COMMIT),
                                 permalinks.HOSTS["github"], None, None)
        for evidence in ("../outside.go:1", "/etc/passwd:1", "src/auth/login.go:9-3"):
            with self.subTest(evidence), self.assertRaises(permalinks.InputError):
                self.build(ledger(evidence))

    def test_cli_exit_codes(self):
        path = self.tree / "ledger.json"
        path.write_text(json.dumps(ledger("src/auth/login.go:1-2")), encoding="utf-8")
        args = ["--ledger", str(path), "--repository", REPO, "--commit", COMMIT, "--tree", str(self.tree)]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(permalinks.main(args), 0)
            self.assertEqual(permalinks.main(args[:-4] + ["--commit", "main"]), 2)
        self.assertIn("#L1-L2", out.getvalue())
        path.write_text(json.dumps(ledger("src/auth/login.go:30")), encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(permalinks.main(args + ["--format", "json"]), 1)


if __name__ == "__main__":
    unittest.main()
