from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "proof_harness.py"
TEMPLATE = SCRIPT.parents[1] / "assets" / "proof-verifier.template.py"
STAND_IN_EXAMPLE = SCRIPT.parents[1] / "assets" / "stand-in.example.json"
HEAD = "HARNESS=h\nTARGET=demo 1.0\nNETWORK=CLOSED\n"
VULNERABLE = HEAD + "CONTROL_A=PASS\nASSERT_B=TRUE\nRESULT=PASS\n"
FIXED = VULNERABLE.replace("demo 1.0", "demo 1.1").replace("ASSERT_B=TRUE\nRESULT=PASS", "ASSERT_B=FALSE\nRESULT=FAIL")
SPEC = importlib.util.spec_from_file_location("proof_harness", SCRIPT)
assert SPEC and SPEC.loader
harness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(harness)


class SyntheticTarget(BaseHTTPRequestHandler):
    """Loopback stand-in: /login sets a cookie and redirects, /home meta-refreshes to /admin, /admin needs the cookie."""

    def log_message(self, *args):
        return

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        signed_in = "session=synthetic" in (self.headers.get("Cookie") or "")
        if self.path == "/login":
            self.reply(302, headers=[("Location", "/home"), ("Set-Cookie", "session=synthetic; Path=/")])
        elif self.path == "/home":
            self.reply(200, b'<html><meta http-equiv="refresh" content="0; URL=/admin"></html>')
        elif self.path == "/admin":
            if signed_in:
                self.reply(200, b"admin")
            else:
                self.reply(302, headers=[("Location", "/signin")])
        elif self.path == "/loop":
            self.reply(302, headers=[("Location", "/loop")])
        else:
            self.reply(200, b"signin")


class HarnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), SyntheticTarget)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_session_follows_status_and_meta_refresh_redirects_with_cookies(self):
        session = harness.Session(timeout=5)
        response = session.get(self.base + "/login")
        self.assertEqual((response.status, response.final_path), (200, "/admin"))
        self.assertEqual([status for status, _ in response.hops], [302, 200, 200])
        self.assertEqual(session.cookie("session"), "synthetic")
        fresh = harness.Session(timeout=5).get(self.base + "/admin")
        self.assertEqual(fresh.final_path, "/signin")
        unfollowed = harness.Session(timeout=5).get(self.base + "/login", follow=False)
        self.assertEqual((unfollowed.status, unfollowed.final_path), (302, "/login"))

    def test_session_refuses_loops_and_other_hosts(self):
        with self.assertRaises(harness.HarnessError):
            harness.Session(timeout=5).get(self.base + "/loop")
        with self.assertRaises(harness.HarnessError):
            harness.Session().get("http://example.org/")
        with self.assertRaises(harness.HarnessError):
            harness.Session().get("file:///etc/hosts")
        self.assertEqual(harness.wait_until_ready(harness.Session(timeout=5), self.base + "/signin"), 200)

    def run_body(self, body):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = harness.execute(body, harness="synthetic", target="demo 1.0", network="LOOPBACK")
        return code, out.getvalue()

    def test_outcomes_and_exit_codes(self):
        def passing(run):
            run.control("LEGIT", True)
            run.control("REFUSED", True)
            run.record("ADMIN_HTTP", 200)
            run.check("TRANSITION", True)

        def failing(run):
            run.control("LEGIT", True)
            run.check("TRANSITION", False)

        def control_failed(run):
            run.control("LEGIT", False)
            run.check("TRANSITION", False)

        def no_control(run):
            run.check("TRANSITION", True)

        def broken(run):
            raise KeyError("bug")

        def harness_error(run):
            raise harness.HarnessError("setup failed")

        expected = {passing: (0, "PASS"), failing: (1, "FAIL"), control_failed: (3, "INCONCLUSIVE"),
                    no_control: (3, "INCONCLUSIVE"), broken: (2, "HARNESS_ERROR"), harness_error: (2, "HARNESS_ERROR")}
        for body, (code, result) in expected.items():
            with self.subTest(body.__name__):
                actual, text = self.run_body(body)
                self.assertEqual(actual, code)
                self.assertTrue(text.endswith(f"RESULT={result}\n"))
                self.assertEqual(harness.check_block(text, actual), [])
        _, text = self.run_body(passing)
        self.assertEqual(text.splitlines()[:4], ["HARNESS=synthetic", "TARGET=demo 1.0", "NETWORK=LOOPBACK", "CONTROL_LEGIT=PASS"])

    def test_secrets_and_bad_keys_are_refused(self):
        run = harness.Run("synthetic", "demo 1.0", "CLOSED")
        for value in ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig", "Bearer abc", "Zm9vYmFyYmF6cXV4cXV1eHF1dXhxdXV4cXV1eA=="):
            with self.subTest(value), self.assertRaises(harness.HarnessError):
                run.record("TOKEN", value)
        run.record("COMMIT", "0123456789abcdef0123456789abcdef01234567")
        self.assertEqual(len(run.digest("SESSION", "secret-cookie-value")), 16)
        for key in ("lower", "COMMIT", "RESULT", "HARNESS"):
            with self.subTest(key), self.assertRaises(harness.HarnessError):
                run.record(key, "x")
        with self.assertRaises(harness.HarnessError):
            run.record("MULTI", "a\nb")
        with self.assertRaises(harness.HarnessError):
            harness.Run("synthetic", "demo", "OPEN")

    def test_checker_rejects_inconsistent_blocks(self):
        head = "HARNESS=h\nTARGET=t\nNETWORK=CLOSED\n"
        cases = {
            "pass with false assertion": head + "CONTROL_A=PASS\nASSERT_B=FALSE\nRESULT=PASS\n",
            "pass without controls": head + "ASSERT_B=TRUE\nRESULT=PASS\n",
            "fail with failed control": head + "CONTROL_A=FAIL\nASSERT_B=FALSE\nRESULT=FAIL\n",
            "fail with every assertion true": head + "CONTROL_A=PASS\nASSERT_B=TRUE\nRESULT=FAIL\n",
            "inconclusive with passing controls": head + "CONTROL_A=PASS\nASSERT_B=TRUE\nRESULT=INCONCLUSIVE\n",
            "harness error without reason": head + "RESULT=HARNESS_ERROR\n",
            "unknown result": head + "CONTROL_A=PASS\nASSERT_B=TRUE\nRESULT=OK\n",
            "secret value": head + "COOKIE=Zm9vYmFyYmF6cXV4cXV1eHF1dXhxdXV4cXV1eA==\nCONTROL_A=PASS\nASSERT_B=TRUE\nRESULT=PASS\n",
            "missing network": "HARNESS=h\nTARGET=t\nCONTROL_A=PASS\nASSERT_B=TRUE\nRESULT=PASS\n",
            "repeated key": head + "CONTROL_A=PASS\nCONTROL_A=PASS\nASSERT_B=TRUE\nRESULT=PASS\n",
            "no result": head + "CONTROL_A=PASS\n",
            "no block": "hello\n",
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertTrue(harness.check_block(text))
        good = head + "CONTROL_A=PASS\nASSERT_B=TRUE\nRESULT=PASS\n"
        self.assertEqual(harness.check_block("debug output\n" + good), [])
        self.assertTrue(harness.check_block(good, exit_code=1))

    def test_check_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "run.txt"
            path.write_text("HARNESS=h\nTARGET=t\nNETWORK=CLOSED\nCONTROL_A=PASS\nASSERT_B=TRUE\nRESULT=PASS\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(harness.main(["check", "--output", str(path), "--exit-code", "0"]), 0)
                self.assertEqual(harness.main(["check", "--output", str(path), "--exit-code", "3"]), 1)
            path.write_text(VULNERABLE.replace("CONTROL_A", "STAND_IN=identity-provider\nCONTROL_A"), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(harness.main(["check", "--output", str(path)]), 0)
            self.assertIn("deferred", json.loads(out.getvalue())["transition"])

    def test_fixed_release_pair(self):
        self.assertEqual(harness.compare_blocks(VULNERABLE, FIXED), [])
        build = "NETWORK=CLOSED\nTARGET_SHA256=" + "a" * 64 + "\n"
        bad = {
            "same release": (VULNERABLE, FIXED.replace("demo 1.1", "demo 1.0")),
            "fixed release still passes": (VULNERABLE, VULNERABLE.replace("demo 1.0", "demo 1.1")),
            "vulnerable release fails": (FIXED.replace("demo 1.1", "demo 1.0"), FIXED),
            "other harness": (VULNERABLE, FIXED.replace("HARNESS=h", "HARNESS=other")),
            "other network": (VULNERABLE, FIXED.replace("CLOSED", "LOOPBACK")),
            "other checks": (VULNERABLE, FIXED.replace("ASSERT_B", "ASSERT_C")),
            "same build": (VULNERABLE.replace("NETWORK=CLOSED\n", build), FIXED.replace("NETWORK=CLOSED\n", build)),
            "invalid run": (VULNERABLE, "hello\n"),
        }
        for name, (old, new) in bad.items():
            with self.subTest(name):
                self.assertTrue(harness.compare_blocks(old, new))
        with tempfile.TemporaryDirectory() as folder:
            old, new = Path(folder) / "old.txt", Path(folder) / "new.txt"
            old.write_text(VULNERABLE, encoding="utf-8")
            new.write_text(FIXED, encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(harness.main(["compare", "--vulnerable", str(old), "--fixed", str(new)]), 0)
                self.assertEqual(harness.main(["compare", "--vulnerable", str(new), "--fixed", str(old)]), 1)

    def test_trials_count_against_a_declared_threshold(self):
        def series(pattern):
            outcomes = iter(pattern)

            def body(run):
                outcome = next(outcomes)
                if outcome == "error":
                    raise harness.HarnessError("setup failed")
                run.control("LEGIT", outcome != "blind")
                run.check("WON_RACE", outcome == "pass")
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = harness.execute_trials(body, harness="race", target="demo 1.0", network="LOOPBACK",
                                              trials=len(pattern), required=2)
            return code, out.getvalue()
        expected = {("pass", "fail", "pass"): (0, "PASS", "2"), ("pass", "fail", "fail"): (1, "FAIL", "1"),
                    ("pass", "blind", "pass"): (3, "INCONCLUSIVE", "2"), ("pass", "error", "pass"): (2, "HARNESS_ERROR", "2")}
        for pattern, (code, result, passed) in expected.items():
            with self.subTest(pattern):
                actual, text = series(pattern)
                block = harness.parse_block(text)
                self.assertEqual((actual, block["RESULT"], block["TRIALS_PASSED"]), (code, result, passed))
                self.assertEqual(harness.check_block(text, actual), [])
        _, text = series(("pass", "fail", "pass"))
        for broken in (text.replace("TRIALS_PASSED=2", "TRIALS_PASSED=3"), text.replace("TRIAL_2=FAIL\n", ""),
                       text.replace("TRIALS_REQUIRED=2", "TRIALS_REQUIRED=9")):
            with self.subTest(broken=broken[:40]):
                self.assertTrue(harness.check_block(broken))
        with self.assertRaises(harness.HarnessError):
            harness.execute_trials(lambda run: None, harness="race", target="t", network="CLOSED", trials=1, required=1)

    def test_target_build_and_file_observations(self):
        with tempfile.TemporaryDirectory() as folder:
            build = Path(folder) / "release.tar"
            build.write_bytes(b"synthetic build")
            run = harness.Run("h", "demo 1.0", "CLOSED")
            digest = run.target_artifact(build)
            run.record_file("UPLOAD", build)
            run.record_file("MISSING", Path(folder) / "absent")
        self.assertEqual(digest, hashlib.sha256(b"synthetic build").hexdigest())
        self.assertEqual((run.records["UPLOAD_EXISTS"], run.records["UPLOAD_SHA256"]), ("TRUE", digest))
        self.assertEqual(run.records["MISSING_EXISTS"], "FALSE")
        self.assertNotIn("MISSING_SHA256", run.records)
        self.assertTrue(harness.check_block(VULNERABLE.replace("CONTROL_A", "TARGET_SHA256=abc\nCONTROL_A")))

    def test_commands_run_hidden_and_bounded(self):
        done = harness.run_command([sys.executable, "-c", "import sys; sys.stdout.write('ok')"], timeout=30)
        self.assertEqual((done.returncode, done.stdout), (0, b"ok"))
        with mock.patch.object(harness.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as run:
            harness.run_command(["tool-under-test"])
        self.assertEqual(run.call_args.kwargs.get("creationflags"), getattr(subprocess, "CREATE_NO_WINDOW", None))
        with mock.patch.object(harness.subprocess, "run", side_effect=subprocess.TimeoutExpired(["tool"], 1)):
            with self.assertRaises(harness.HarnessError):
                harness.run_command(["tool-under-test"], timeout=1)
        with self.assertRaises(harness.HarnessError):
            harness.run_command([str(Path(tempfile.gettempdir()) / "no-such-tool-for-the-harness-test")])

    def test_transcript_redacts_credentials(self):
        session = harness.Session(timeout=5)
        session.get(self.base + "/login", headers={"Authorization": "Bearer synthetic-secret-value"})
        session.get(self.base + "/signin?token=" + "Q" * 40 + "&page=1")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "transcript.jsonl"
            run = harness.Run("h", "demo 1.0", "LOOPBACK")
            digest = run.record_transcript(session, path)
            text = path.read_text(encoding="utf-8")
        self.assertEqual(digest, hashlib.sha256(text.encode("utf-8")).hexdigest())
        self.assertEqual(run.records["TRANSCRIPT_SHA256"], digest)
        hops = [json.loads(line) for line in text.splitlines()]
        self.assertEqual([hop["status"] for hop in hops], [302, 200, 200, 200])
        for secret in ("synthetic-secret-value", "Q" * 40, "session=synthetic"):
            self.assertNotIn(secret, text)
        self.assertEqual(hops[0]["request_headers"]["Authorization"], harness.REDACTED)
        self.assertEqual(hops[0]["response_headers"]["Set-Cookie"], harness.REDACTED)
        self.assertIn("page=1", hops[3]["url"])

    def test_stand_in_serves_routes_and_handlers_and_records_requests(self):
        spec = json.loads(STAND_IN_EXAMPLE.read_text(encoding="utf-8"))
        run = harness.Run("h", "demo 1.0", "LOOPBACK")
        with harness.StandIn.from_spec(spec) as provider:
            session = harness.Session(timeout=5)
            discovery = json.loads(session.get(provider.base_url + "/.well-known/openid-configuration").body)
            missing = session.get(provider.base_url + "/nowhere")
            provider.record(run)
        self.assertEqual(discovery["issuer"], provider.base_url)
        self.assertEqual(missing.status, 404)
        self.assertEqual([item["url"] for item in provider.requests], ["/.well-known/openid-configuration", "/nowhere"])
        self.assertEqual(run.records["STAND_IN"], spec["name"])

        def echo(request):
            return 200, {"Content-Type": "application/json"}, json.dumps({"n": request["query"].get("n")}).encode("utf-8")
        with harness.StandIn("webhook-sender", handlers={("GET", "/echo"): echo}) as sender:
            reply = harness.Session(timeout=5).get(sender.base_url + "/echo?n=7", headers={"Authorization": "Bearer abc.def"})
        self.assertEqual(json.loads(reply.body), {"n": "7"})
        self.assertEqual(sender.requests[0]["headers"]["Authorization"], harness.REDACTED)

        def broken(request):
            raise KeyError("defect")
        with self.assertRaises(harness.HarnessError):
            with harness.StandIn("broken", handlers={("GET", "/x"): broken}) as stand_in:
                self.assertEqual(harness.Session(timeout=5).get(stand_in.base_url + "/x").status, 500)
        bad_specs = ({"routes": []}, {"name": "x", "extra": 1}, {"name": "x", "routes": [{"method": "FETCH", "path": "/"}]},
                     {"name": "x", "routes": [{"method": "GET", "path": "x"}]},
                     {"name": "x", "routes": [{"method": "GET", "path": "/", "json": {}, "text": ""}]},
                     {"name": "x", "routes": [{"method": "GET", "path": "/"}, {"method": "GET", "path": "/"}]})
        for spec in bad_specs:
            with self.subTest(spec=spec), self.assertRaises(harness.HarnessError):
                harness.StandIn.from_spec(spec)

    def test_unmodified_template_reports_a_harness_error(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            shutil.copyfile(SCRIPT, root / "proof_harness.py")
            shutil.copyfile(TEMPLATE, root / "verifier.py")
            run = subprocess.run([sys.executable, "-B", str(root / "verifier.py")], text=True, capture_output=True, check=False,
                                 **({"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}))
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertTrue(run.stdout.endswith("RESULT=HARNESS_ERROR\n"))
        self.assertEqual(harness.check_block(run.stdout, run.returncode), [])


if __name__ == "__main__":
    unittest.main()
