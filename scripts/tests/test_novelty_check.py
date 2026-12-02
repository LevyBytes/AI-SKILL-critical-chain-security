from __future__ import annotations

import copy
import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "novelty_check.py"
SPEC = importlib.util.spec_from_file_location("novelty_check", SCRIPT)
assert SPEC and SPEC.loader
novelty = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(novelty)
EXAMPLE = SCRIPT.parents[1] / "assets" / "novelty-receipt.example.json"


def recorded(args):
    """Recorded GitHub responses, chosen by endpoint, so the tests never touch the network."""
    joined = " ".join(args)
    if "graphql" in args and "repository(owner" in joined:
        return json.dumps({"data": {"repository": {"isSecurityPolicyEnabled": True, "securityPolicyUrl": "https://example.test/policy",
                                                   "stargazerCount": 2400, "forkCount": 150, "pushedAt": "2026-11-01T00:00:00Z",
                                                   "isArchived": False}}})
    if "graphql" in args:
        return json.dumps({"data": {"search": {"discussionCount": 1, "nodes": [{"number": 4, "title": "Email login", "url": "u", "createdAt": "t"}]}}})
    if any(a.endswith("/private-vulnerability-reporting") for a in args):
        return json.dumps({"enabled": True})
    if any(a.endswith("/security-advisories") for a in args):
        return json.dumps([{"ghsa_id": "GHSA-aaaa-bbbb-cccc", "summary": "Path traversal in upload", "description": "x",
                            "html_url": "u", "severity": "high", "published_at": "2026-01-01T00:00:00Z", "cve_id": None},
                           {"ghsa_id": "GHSA-dddd-eeee-ffff", "summary": "Account takeover via email_verified", "description": "",
                            "html_url": "u2", "severity": "critical", "published_at": "2026-02-01T00:00:00Z", "cve_id": "CVE-2026-0001"}])
    if "advisories" in args:
        return json.dumps([])
    if any(a.endswith("/releases") for a in args):
        return json.dumps([{"tag_name": "v2.0.0", "html_url": "r", "body": "Authentication is now only done by email."},
                           {"tag_name": "v1.9.0", "html_url": "r2", "body": None}])
    if "search/issues" in args:
        return json.dumps({"total_count": 1, "items": [{"number": 12, "title": "Check email_verified", "html_url": "i",
                                                        "state": "closed", "pull_request": {}}]})
    if any(a.endswith("/commits") for a in args):
        return json.dumps([{"sha": "abc", "html_url": "c", "commit": {"message": "Add verification option\n\nbody",
                                                                      "committer": {"date": "2026-11-20T00:00:00Z"}}}])
    raise RuntimeError("unexpected query " + joined)


class NoveltyCheck(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)

    def tearDown(self):
        self.folder.cleanup()

    def args(self, command="plan", *extra):
        return [command, "--subject", "Synthetic email linking", "--repository", "example/demo", "--term", "email_verified",
                "--term", "only done by email", "--path", "internal/auth/oidc.go", "--package", "go:example.test/demo",
                "--output", str(self.root / "receipt.json"), *extra]

    def run_main(self, argv, runner=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = novelty.main(argv, runner=runner)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_plan_lists_every_query_without_running_any(self):
        def forbidden(args):
            raise AssertionError("plan must not run queries")
        code, _, err = self.run_main(self.args(), runner=forbidden)
        self.assertEqual(code, 0, err)
        receipt = json.loads((self.root / "receipt.json").read_text(encoding="utf-8"))
        ids = [s["id"] for s in receipt["sources"]]
        self.assertEqual(ids[:5], ["repository", "private-reporting", "advisories-repository", "releases", "advisories-global"])
        self.assertIn("issues:email_verified", ids)
        self.assertIn("discussions:only done by email", ids)
        self.assertIn("commits:internal/auth/oidc.go", ids)
        self.assertTrue(all(s["status"] == "not_run" and s["browse_url"].startswith("https://") for s in receipt["sources"]))
        self.assertEqual(receipt["collection"]["mode"], "plan")
        self.assertRegex(receipt["created_utc"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertTrue(novelty.validate(receipt))

    def test_collect_needs_explicit_network_and_summarizes(self):
        code, _, _ = self.run_main(self.args("collect"), runner=recorded)
        self.assertEqual(code, 2)
        code, _, err = self.run_main(self.args("collect", "--network", "github"), runner=recorded)
        self.assertEqual(code, 0, err)
        receipt = json.loads((self.root / "receipt.json").read_text(encoding="utf-8"))
        by_id = {s["id"]: s for s in receipt["sources"]}
        self.assertTrue(all(s["status"] == "ok" for s in receipt["sources"]), [s["note"] for s in receipt["sources"]])
        self.assertEqual(by_id["advisories-repository"]["result"]["matching"], ["GHSA-dddd-eeee-ffff"])
        self.assertEqual(by_id["releases"]["result"]["matches"][0]["tag"], "v2.0.0")
        self.assertEqual(by_id["issues:email_verified"]["result"]["items"][0]["type"], "pull_request")
        self.assertEqual(by_id["commits:internal/auth/oidc.go"]["result"]["commits"][0]["message"], "Add verification option")
        self.assertEqual(by_id["repository"]["result"]["stargazerCount"], 2400)
        self.assertEqual(receipt["collection"]["mode"], "github")

    def test_screen_compares_candidates_and_leaves_judgments_to_the_researcher(self):
        output, table = self.root / "screen.json", self.root / "screen.md"
        base = ["screen", "--repository", "example/demo", "--repository", "example/other", "--output", str(output)]

        def forbidden(args):
            raise AssertionError("screening without --network must not run queries")
        code, _, err = self.run_main(base + ["--markdown", str(table)], runner=forbidden)
        self.assertEqual(code, 0, err)
        planned = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(planned["collection"]["mode"], "plan")
        self.assertEqual([c["repository"] for c in planned["candidates"]], ["example/demo", "example/other"])
        self.assertEqual([s["id"] for s in planned["candidates"][0]["sources"]],
                         ["repository", "private-reporting", "advisories-repository"])
        self.assertIsNone(planned["candidates"][0]["signals"]["stars"])

        def partly_failing(args):
            if "example/other" in " ".join(args) and any(a.endswith("/private-vulnerability-reporting") for a in args):
                raise RuntimeError("HTTP 404")
            return recorded(args)
        code, out, err = self.run_main(base + ["--network", "github", "--markdown", str(table), "--replace"], runner=partly_failing)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["errors"], ["example/other:private-reporting"])
        screened = json.loads(output.read_text(encoding="utf-8"))
        first, second = (c["signals"] for c in screened["candidates"])
        self.assertEqual((first["stars"], first["private_reporting"], first["published_advisories"]), (2400, True, 2))
        self.assertIsNone(second["private_reporting"])
        self.assertTrue(all(value == "" for c in screened["candidates"] for value in c["judgments"].values()))
        text = table.read_text(encoding="utf-8")
        self.assertIn("| example/demo | 2400 | 2026-11-01 | no | yes | yes | 2 |", text)
        self.assertIn("never rank by expected bounty", text)
        for argv in (["screen", "--repository", "example/demo", "--output", str(output), "--replace"],
                     ["screen", "--repository", "example/demo", "--repository", "Example/Demo", "--output", str(output), "--replace"],
                     ["screen", "--repository", "not a repository", "--repository", "example/demo", "--output", str(output), "--replace"]):
            with self.subTest(argv=argv[2:6]):
                self.assertEqual(self.run_main(argv, runner=forbidden)[0], 2)

    def test_a_failed_query_is_recorded_and_the_rest_still_run(self):
        def partly(args):
            if "search/issues" in args:
                raise RuntimeError("HTTP 403: rate limit")
            return recorded(args)
        code, out, _ = self.run_main(self.args("collect", "--network", "github"), runner=partly)
        self.assertEqual(code, 0)
        self.assertIn("issues:email_verified", json.loads(out)["errors"])
        receipt = json.loads((self.root / "receipt.json").read_text(encoding="utf-8"))
        statuses = {s["id"]: s["status"] for s in receipt["sources"]}
        self.assertEqual(statuses["releases"], "ok")
        self.assertIn("rate limit", next(s["note"] for s in receipt["sources"] if s["id"] == "issues:email_verified"))

    def test_local_documents_are_scanned_offline(self):
        docs = self.root / "checkout"
        (docs / "docs" / "setup").mkdir(parents=True)
        (docs / "CHANGELOG.md").write_text("v2.0.0\nAuthentication is now only done by email\n", encoding="utf-8")
        (docs / "docs" / "setup" / "oidc.md").write_text("Set email_verified in the provider.\n", encoding="utf-8")
        (docs / "src").mkdir()
        (docs / "src" / "auth.go").write_text("// email_verified ignored\n", encoding="utf-8")
        code, _, err = self.run_main(self.args("plan", "--docs", str(docs)))
        self.assertEqual(code, 0, err)
        matches = json.loads((self.root / "receipt.json").read_text(encoding="utf-8"))["local_documents"]["matches"]
        self.assertEqual([(m["file"], m["line"]) for m in matches], [("CHANGELOG.md", 2), ("docs/setup/oidc.md", 1)])

    def test_validate_rules(self):
        example = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        self.assertEqual(novelty.validate(example), [])

        def changed(**parts):
            value = copy.deepcopy(example)
            for part, update in parts.items():
                value["judgment"][part].update(update)
            return value
        failing = {
            "documented without citation": changed(design_intent={"citations": []}),
            "documented and proceeding without a threat-model argument": changed(
                design_intent={"threat_model_argument": ""}, decision={"action": "proceed"}),
            "public duplicate proceeding": changed(novelty={"verdict": "public_duplicate"}, decision={"action": "proceed_as_hardening"}),
            "related without reports": changed(novelty={"verdict": "related_public_report", "related": []}),
            "visibility without factors": changed(visibility={"factors": []}),
            "missing decision reason": changed(decision={"reason": " "}),
            "unknown verdict": changed(novelty={"verdict": "maybe"}),
        }
        for name, value in failing.items():
            with self.subTest(name):
                self.assertTrue(novelty.validate(value))
        not_run = copy.deepcopy(example)
        not_run["sources"][0]["status"] = "not_run"
        skipped = copy.deepcopy(example)
        skipped["sources"][0].update(status="skipped", note="")
        for value in (not_run, skipped):
            self.assertTrue(novelty.validate(value))
        allowed = changed(decision={"action": "proceed"}, design_intent={"threat_model_argument": "The product's own threat model trusts the provider only for verified email."})
        self.assertEqual(novelty.validate(allowed), [])

    def test_gh_runs_without_a_console_window(self):
        import subprocess
        from unittest import mock
        reply = subprocess.CompletedProcess([], 0, stdout="{}", stderr="")
        with mock.patch.object(novelty.subprocess, "run", return_value=reply) as run:
            self.assertEqual(novelty.gh_runner("gh-under-test")(["api", "rate_limit"]), "{}")
        self.assertEqual(run.call_args.kwargs.get("creationflags"), getattr(subprocess, "CREATE_NO_WINDOW", None))

    def test_validate_cli_and_refusals(self):
        path = self.root / "example.json"
        path.write_text(EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
        self.assertEqual(self.run_main(["validate", "--receipt", str(path)])[0], 0)
        for bad in (["--repository", "not a repo"], ["--package", "noecosystem"], ["--since", "24-11-2026"]):
            argv = self.args()
            index = argv.index(bad[0]) if bad[0] in argv else None
            if index is not None:
                argv[index + 1] = bad[1]
            else:
                argv += bad
            with self.subTest(bad):
                self.assertEqual(self.run_main(argv)[0], 2)
        self.assertEqual(self.run_main(self.args())[0], 0)
        self.assertEqual(self.run_main(self.args())[0], 2, "existing output needs --replace")
        self.assertEqual(self.run_main(self.args("plan", "--replace"))[0], 0)


if __name__ == "__main__":
    unittest.main()
