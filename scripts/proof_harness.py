#!/usr/bin/env python3
"""Proof-harness standard: result block, outcomes, controls, trials, loopback HTTP session, stand-ins and checkers.

Import it from a verifier placed beside this file. Run `proof_harness.py check --output <captured stdout>` to validate
the result block of a verifier written in any language, and `proof_harness.py compare --vulnerable <stdout> --fixed
<stdout>` to confirm that one harness passes against the vulnerable release and fails against the fixed one.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import subprocess
import sys
import threading
import time
import traceback
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit
from urllib.request import HTTPCookieProcessor, HTTPRedirectHandler, Request, build_opener

EXIT_CODES = {"PASS": 0, "FAIL": 1, "HARNESS_ERROR": 2, "INCONCLUSIVE": 3}
NETWORK_STATES = ("CLOSED", "LOOPBACK", "LAB")
KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
SECRET_PATTERNS = (
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."),
    re.compile(r"(?i)\bbearer\s+\S"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
LONG_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{32,}")
LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
META_REFRESH = re.compile(r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*>""", re.I)
REFRESH_URL = re.compile(r"""content\s*=\s*["']?\s*\d+\s*;\s*url\s*=\s*['"]?([^"'>\s]+)""", re.I)
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
TRIAL_KEY = re.compile(r"^TRIAL_[0-9]+$")
REDACTED = "[redacted]"
SECRET_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization", "set-cookie", "x-api-key", "x-auth-token"})
SECRET_QUERY = frozenset({"access_token", "code", "id_token", "key", "password", "refresh_token", "secret", "token"})
METHODS = frozenset({"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"})
READABLE = "CONTROL_EVERY_TRIAL_READABLE"


class HarnessError(Exception):
    """The harness, its setup or its tools failed; the run says nothing about the target."""


def hidden_window() -> dict[str, int]:
    """Start console children without opening a console window on Windows."""
    return {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}


def looks_secret(value: str) -> bool:
    if any(pattern.search(value) for pattern in SECRET_PATTERNS):
        return True
    return any(not re.fullmatch(r"[0-9a-f]+", match.group(0)) for match in LONG_TOKEN.finditer(value))


def _value(value: Any) -> str:
    text = str(value).upper() if isinstance(value, bool) else str(value)
    if "\n" in text or "\r" in text:
        raise HarnessError("result values must be one line")
    if looks_secret(text):
        raise HarnessError("refusing to print a value that looks like a credential; record a digest instead")
    return text


def file_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    try:
        with Path(path).open("rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                digest.update(chunk)
    except OSError as exc:
        raise HarnessError(f"cannot read {Path(path).name}: {type(exc).__name__}") from exc
    return digest.hexdigest()


def file_state(path: str | Path) -> dict[str, Any]:
    """Whether a file exists, with its size and SHA-256 when it does."""
    target = Path(path)
    if not target.is_file():
        return {"exists": False, "size": None, "sha256": None}
    return {"exists": True, "size": target.stat().st_size, "sha256": file_sha256(target)}


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {name: REDACTED if name.lower() in SECRET_HEADERS or looks_secret(str(value)) else str(value)
            for name, value in sorted(headers.items())}


def redact_url(url: str) -> str:
    """The URL without its fragment, with credential-like query values replaced."""
    parts = urlsplit(url)
    query = [(key, REDACTED if key.lower() in SECRET_QUERY or looks_secret(value) else value)
             for key, value in parse_qsl(parts.query, keep_blank_values=True)]
    return parts._replace(query=urlencode(query, safe="[]"), fragment="").geturl()


class Run:
    """One harness run: observations, controls and assertions, rendered as the standard result block."""

    def __init__(self, harness: str, target: str, network: str) -> None:
        if network not in NETWORK_STATES:
            raise HarnessError(f"network must be one of {', '.join(NETWORK_STATES)}")
        self.header = {"HARNESS": _value(harness), "TARGET": _value(target), "NETWORK": network}
        self.records: dict[str, str] = {}
        self.controls: dict[str, bool] = {}
        self.assertions: dict[str, bool] = {}
        self.error: str | None = None

    def _key(self, key: str) -> str:
        if not KEY_RE.fullmatch(key) or key in self.header or key in self.records or key == "RESULT":
            raise HarnessError(f"invalid or repeated result key {key!r}")
        return key

    def record(self, key: str, value: Any) -> None:
        """A non-secret observation such as an HTTP status, a final path, a row count or a digest."""
        self.records[self._key(key)] = _value(value)

    def digest(self, key: str, secret: str | bytes) -> str:
        """Record the first 16 hex characters of a secret's SHA-256 so equality can be shown without the secret."""
        data = secret.encode("utf-8") if isinstance(secret, str) else secret
        short = hashlib.sha256(data).hexdigest()[:16]
        self.record(key + "_SHA256_16", short)
        return short

    def target_artifact(self, path: str | Path) -> str:
        """Record the SHA-256 of the tested build, such as a release archive, an image export or a binary."""
        digest = file_sha256(path)
        self.record("TARGET_SHA256", digest)
        return digest

    def record_file(self, name: str, path: str | Path) -> None:
        """Record whether a file the target writes exists and, when it does, its SHA-256."""
        state = file_state(path)
        self.record(name + "_EXISTS", state["exists"])
        if state["exists"]:
            self.record(name + "_SHA256", state["sha256"])

    def record_transcript(self, session: "Session", path: str | Path) -> str:
        """Write the session's redacted transcript and record its SHA-256."""
        digest = session.write_transcript(path)
        self.record("TRANSCRIPT_SHA256", digest)
        return digest

    def stand_in(self, name: str) -> None:
        """Mark the run as using a stand-in for a third-party component; its transition stays deferred."""
        names = set(filter(None, self.records.get("STAND_IN", "").split(","))) | {_value(name).replace(",", "_")}
        self.records["STAND_IN"] = ",".join(sorted(names))

    def control(self, name: str, passed: bool) -> None:
        """A positive or negative control: proof that the harness can see the success and the failure state."""
        self.controls[self._key("CONTROL_" + name)] = bool(passed)
        self.records["CONTROL_" + name] = "PASS" if passed else "FAIL"

    def check(self, name: str, held: bool) -> None:
        """An assertion about the target's behavior under test."""
        self.assertions[self._key("ASSERT_" + name)] = bool(held)
        self.records["ASSERT_" + name] = "TRUE" if held else "FALSE"

    def fail_harness(self, reason: str) -> None:
        self.error = re.sub(r"[^A-Za-z0-9 ._:/-]", "_", reason)[:200] or "unspecified"

    def outcome(self) -> tuple[str, str | None]:
        if self.error is not None:
            return "HARNESS_ERROR", self.error
        if not self.controls or not self.assertions:
            return "INCONCLUSIVE", "a run needs at least one control and one assertion"
        if not all(self.controls.values()):
            return "INCONCLUSIVE", "a control failed, so the assertions cannot be interpreted"
        return ("PASS", None) if all(self.assertions.values()) else ("FAIL", None)

    def block(self) -> str:
        result, reason = self.outcome()
        lines = [f"{key}={value}" for key, value in self.header.items()]
        lines += [f"{key}={value}" for key, value in self.records.items()]
        if result == "HARNESS_ERROR":
            lines.append(f"HARNESS_ERROR={reason}")
        elif reason:
            lines.append(f"INCONCLUSIVE_REASON={reason}")
        lines.append(f"RESULT={result}")
        return "\n".join(lines) + "\n"


def _attempt(body: Callable[[Run], None], run: Run) -> None:
    try:
        body(run)
    except HarnessError as exc:
        run.fail_harness(str(exc))
    except Exception as exc:  # noqa: BLE001 - every unexpected error is a harness error, never a target result
        traceback.print_exc(file=sys.stderr)
        run.fail_harness(type(exc).__name__)


def _emit(run: Run) -> int:
    sys.stdout.write(run.block())
    sys.stdout.flush()
    return EXIT_CODES[run.outcome()[0]]


def execute(body: Callable[[Run], None], *, harness: str, target: str, network: str) -> int:
    """Run a verifier body, print the result block last and return the standard exit code."""
    run = Run(harness, target, network)
    _attempt(body, run)
    return _emit(run)


def execute_trials(body: Callable[[Run], None], *, harness: str, target: str, network: str,
                   trials: int, required: int) -> int:
    """Run a timing-dependent body from fresh state several times against a threshold declared before the run.

    Each trial gets its own Run. Any harness error makes the series a harness error, any trial that could not
    observe success and failure makes it inconclusive, and otherwise it passes when at least `required` trials pass.
    """
    if (not isinstance(trials, int) or isinstance(trials, bool) or trials < 2 or not isinstance(required, int)
            or isinstance(required, bool) or not 1 <= required <= trials):
        raise HarnessError("trials must be at least 2, and required from 1 through trials")
    summary = Run(harness, target, network)
    outcomes, controls = [], {}
    for _ in range(trials):
        run = Run(harness, target, network)
        _attempt(body, run)
        outcomes.append(run.outcome())
        for key, passed in run.controls.items():
            controls[key] = controls.get(key, True) and passed
    passed = sum(result == "PASS" for result, _ in outcomes)
    summary.records.update({"TRIALS": str(trials), "TRIALS_REQUIRED": str(required), "TRIALS_PASSED": str(passed)})
    summary.records.update({f"TRIAL_{index}": result for index, (result, _) in enumerate(outcomes, 1)})
    controls[READABLE] = all(result != "INCONCLUSIVE" for result, _ in outcomes)
    for key, ok in controls.items():
        summary.controls[key] = ok
        summary.records[key] = "PASS" if ok else "FAIL"
    summary.check("TRIALS_REQUIRED_MET", passed >= required)
    errors = [(index, reason) for index, (result, reason) in enumerate(outcomes, 1) if result == "HARNESS_ERROR"]
    if errors:
        summary.fail_harness(f"trial {errors[0][0]}: {errors[0][1]}")
    return _emit(summary)


def run_command(args: list[str], *, timeout: float = 30.0, cwd: str | Path | None = None,
                env: dict[str, str] | None = None, stdin: bytes | None = None) -> subprocess.CompletedProcess:
    """Run a command-line target or tool without a console window, bounded by a timeout, capturing its output."""
    feed = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
    try:
        return subprocess.run(args, cwd=cwd, env=env, capture_output=True, timeout=timeout, check=False,
                              **feed, **hidden_window())
    except subprocess.TimeoutExpired as exc:
        raise HarnessError(f"command timed out after {timeout:g} seconds") from exc
    except OSError as exc:
        raise HarnessError(f"command could not start: {type(exc).__name__}") from exc


class Response:
    """The last response of a request after redirects, with every hop's status and URL."""

    def __init__(self, status: int, final_url: str, body: bytes, headers: dict[str, str],
                 hops: list[tuple[int, str]]) -> None:
        self.status, self.final_url, self.body, self.headers, self.hops = status, final_url, body, headers, hops

    @property
    def final_path(self) -> str:
        return urlsplit(self.final_url).path or "/"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class Session:
    """A cookie-keeping HTTP client that follows status and meta-refresh redirects, stays on allowed hosts and keeps
    a redacted transcript of every hop."""

    def __init__(self, allowed_hosts: frozenset[str] | set[str] = LOOPBACK, timeout: float = 10.0, max_hops: int = 10) -> None:
        self.allowed_hosts = frozenset(allowed_hosts)
        self.timeout, self.max_hops = timeout, max_hops
        self.cookies = CookieJar()
        self.transcript: list[dict[str, Any]] = []
        self._opener = build_opener(HTTPCookieProcessor(self.cookies), _NoRedirect())

    def _allowed(self, url: str) -> None:
        host = urlsplit(url).hostname or ""
        if urlsplit(url).scheme not in ("http", "https") or host not in self.allowed_hosts:
            raise HarnessError(f"refusing a request outside the allowed hosts: {host or url}")

    def cookie(self, name: str) -> str | None:
        return next((c.value for c in self.cookies if c.name == name), None)

    def request(self, method: str, url: str, data: bytes | None = None, headers: dict[str, str] | None = None,
                follow: bool = True) -> Response:
        hops: list[tuple[int, str]] = []
        for _ in range(self.max_hops + 1):
            self._allowed(url)
            request = Request(url, data=data, method=method, headers=headers or {})
            try:
                with self._opener.open(request, timeout=self.timeout) as reply:
                    status, body, reply_headers = reply.status, reply.read(), dict(reply.headers.items())
            except HTTPError as reply:
                status, body, reply_headers = reply.code, reply.read(), dict(reply.headers.items())
            except (URLError, TimeoutError, ConnectionError) as exc:
                raise HarnessError(f"request failed: {type(exc).__name__}") from exc
            hops.append((status, url))
            self.transcript.append({
                "method": method, "url": redact_url(url), "status": status,
                "request_headers": redact_headers(headers or {}),
                "request_body_sha256": hashlib.sha256(data).hexdigest() if data else None,
                "response_headers": redact_headers(reply_headers),
                "response_body_sha256": hashlib.sha256(body).hexdigest(),
            })
            target = None
            if follow and status in (301, 302, 303, 307, 308) and reply_headers.get("Location"):
                target = reply_headers["Location"]
                if status in (301, 302, 303):
                    method, data = "GET", None
            elif follow and status == 200 and (match := META_REFRESH.search(body.decode("utf-8", "replace"))):
                found = REFRESH_URL.search(match.group(0))
                target = html.unescape(found.group(1)) if found else None
                method, data = "GET", None
            if target is None:
                return Response(status, url, body, reply_headers, hops)
            url = urljoin(url, target)
        raise HarnessError(f"more than {self.max_hops} redirects; the harness or target is looping")

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, data: bytes, **kwargs: Any) -> Response:
        return self.request("POST", url, data=data, **kwargs)

    def write_transcript(self, path: str | Path) -> str:
        """Write every hop as one JSON line, with credential headers and query values redacted; return its SHA-256."""
        text = "".join(json.dumps(hop, sort_keys=True, ensure_ascii=False) + "\n" for hop in self.transcript)
        Path(path).write_text(text, encoding="utf-8", newline="\n")
        return hashlib.sha256(text.encode("utf-8")).hexdigest()


def wait_until_ready(session: Session, url: str, statuses: tuple[int, ...] = (200,), timeout: float = 30.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            status = session.get(url, follow=False).status
            if status in statuses:
                return status
        except HarnessError:
            pass
        time.sleep(0.25)
    raise HarnessError(f"service not ready within {timeout:g} seconds: {urlsplit(url).path}")


Handler = Callable[[dict[str, Any]], "tuple[int, dict[str, str], bytes]"]


def _routes(routes: Any) -> dict[tuple[str, str], dict[str, Any]]:
    if not isinstance(routes, list):
        raise HarnessError("stand-in routes must be a list")
    checked: dict[tuple[str, str], dict[str, Any]] = {}
    for index, route in enumerate(routes):
        if not isinstance(route, dict) or set(route) - {"method", "path", "status", "headers", "json", "text"}:
            raise HarnessError(f"route {index} holds only method, path, status, headers and json or text")
        method, path, status = route.get("method"), route.get("path"), route.get("status", 200)
        if method not in METHODS or not isinstance(path, str) or not path.startswith("/"):
            raise HarnessError(f"route {index} needs an HTTP method and a path that starts with /")
        if (method, path) in checked:
            raise HarnessError(f"route {index} repeats {method} {path}")
        if not isinstance(status, int) or isinstance(status, bool) or not 100 <= status <= 599:
            raise HarnessError(f"route {index} status must be an HTTP status code")
        headers = route.get("headers", {})
        if not isinstance(headers, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items()):
            raise HarnessError(f"route {index} headers must map names to strings")
        if ("json" in route and "text" in route) or ("text" in route and not isinstance(route["text"], str)):
            raise HarnessError(f"route {index} answers with json or with text, not both")
        checked[(method, path)] = route
    return checked


class StandIn:
    """A loopback HTTP stand-in for a third-party component, such as an identity provider, webhook sender or API.

    It answers declared routes, with `{base_url}` replaced by its own address, or calls a handler for dynamic
    replies, and records every request with credentials redacted. A stand-in proves the target's code path, not the
    real component's behavior, so a transition shown only through one stays deferred.
    """

    def __init__(self, name: str, routes: list[dict[str, Any]] | None = None,
                 handlers: dict[tuple[str, str], Handler] | None = None, unmatched_status: int = 404) -> None:
        self.name = _value(name)
        self.routes = _routes(routes or [])
        self.handlers = dict(handlers or {})
        for method, path in self.handlers:
            if method not in METHODS or not str(path).startswith("/") or (method, path) in self.routes:
                raise HarnessError(f"handler {method} {path} needs a method, a path that starts with / and no route")
        self.unmatched_status = unmatched_status
        self.requests: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self.base_url = ""
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @classmethod
    def from_spec(cls, spec: Any) -> "StandIn":
        if not isinstance(spec, dict) or set(spec) - {"name", "routes", "unmatched_status"} or "name" not in spec:
            raise HarnessError("a stand-in spec holds name, routes and an optional unmatched_status")
        return cls(spec["name"], spec.get("routes", []), unmatched_status=spec.get("unmatched_status", 404))

    def record(self, run: Run) -> None:
        run.stand_in(self.name)

    def respond(self, request: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
        key = (request["method"], request["path"])
        if key in self.handlers:
            try:
                status, headers, payload = self.handlers[key](request)
            except Exception as exc:  # noqa: BLE001 - a handler defect is a harness defect, reported on exit
                self.errors.append(f"{key[0]} {key[1]}: {type(exc).__name__}")
                return 500, {"Content-Type": "text/plain"}, b"stand-in handler failed"
            return int(status), dict(headers), payload if isinstance(payload, bytes) else str(payload).encode("utf-8")
        route = self.routes.get(key)
        if route is None:
            return self.unmatched_status, {"Content-Type": "text/plain"}, b"no such route"
        fill = lambda text: text.replace("{base_url}", self.base_url)  # noqa: E731
        headers = {name: fill(value) for name, value in route.get("headers", {}).items()}
        if "json" in route:
            headers.setdefault("Content-Type", "application/json")
            payload = fill(json.dumps(route["json"], sort_keys=True)).encode("utf-8")
        else:
            payload = fill(route.get("text", "")).encode("utf-8")
        return route.get("status", 200), headers, payload

    def __enter__(self) -> "StandIn":
        stand_in = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                parts = urlsplit(self.path)
                headers = dict(self.headers.items())
                stand_in.requests.append({"method": self.command, "url": redact_url(self.path),
                                          "headers": redact_headers(headers),
                                          "body_sha256": hashlib.sha256(body).hexdigest() if body else None})
                status, reply_headers, payload = stand_in.respond({
                    "method": self.command, "path": parts.path, "headers": headers, "body": body,
                    "query": dict(parse_qsl(parts.query, keep_blank_values=True))})
                self.send_response(status)
                for name, value in reply_headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_DELETE = do_GET = do_HEAD = do_OPTIONS = do_PATCH = do_POST = do_PUT = _serve

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self.errors and exc_info[0] is None:
            raise HarnessError("stand-in handler failed: " + "; ".join(self.errors[:3]))


def parse_block(text: str) -> dict[str, str]:
    """The last result block in captured output: from its HARNESS line through RESULT."""
    lines = text.replace("\r\n", "\n").split("\n")
    starts = [i for i, line in enumerate(lines) if line.startswith("HARNESS=")]
    if not starts:
        raise ValueError("no HARNESS= line found")
    block: dict[str, str] = {}
    for line in lines[starts[-1]:]:
        if not line:
            continue
        key, sep, value = line.partition("=")
        if not sep or not KEY_RE.fullmatch(key):
            raise ValueError(f"not a KEY=VALUE line inside the block: {line[:60]!r}")
        if key in block:
            raise ValueError(f"repeated key {key}")
        block[key] = value
        if key == "RESULT":
            break
    if "RESULT" not in block:
        raise ValueError("the block has no RESULT line")
    return block


def _trial_problems(block: dict[str, str]) -> list[str]:
    lines = {key: value for key, value in block.items() if TRIAL_KEY.fullmatch(key)}
    counts = ("TRIALS", "TRIALS_REQUIRED", "TRIALS_PASSED")
    if not lines and not any(key in block for key in counts):
        return []
    try:
        trials, required, passed = (int(block[key]) for key in counts)
    except (KeyError, ValueError):
        return ["a trial series needs TRIALS, TRIALS_REQUIRED and TRIALS_PASSED as integers"]
    problems = []
    if trials < 2 or not 1 <= required <= trials:
        problems.append("TRIALS must be at least 2, and TRIALS_REQUIRED from 1 through TRIALS")
    if sorted(lines) != sorted(f"TRIAL_{index}" for index in range(1, trials + 1)):
        problems.append("a trial series needs one TRIAL_<n> line for each trial")
    if any(value not in EXIT_CODES for value in lines.values()):
        problems.append("each TRIAL_<n> must be a result")
    if passed != sum(value == "PASS" for value in lines.values()):
        problems.append("TRIALS_PASSED does not match the TRIAL_<n> lines")
    if block.get("ASSERT_TRIALS_REQUIRED_MET") != ("TRUE" if passed >= required else "FALSE"):
        problems.append("ASSERT_TRIALS_REQUIRED_MET does not match the trial counts")
    if (block.get(READABLE) == "PASS") != all(value != "INCONCLUSIVE" for value in lines.values()):
        problems.append(f"{READABLE} does not match the TRIAL_<n> lines")
    return problems


def check_block(text: str, exit_code: int | None = None) -> list[str]:
    """Problems with a captured result block; an empty list means it meets the standard."""
    try:
        block = parse_block(text)
    except ValueError as exc:
        return [str(exc)]
    problems = [f"missing {key}" for key in ("HARNESS", "TARGET", "NETWORK") if key not in block]
    if block.get("NETWORK") not in NETWORK_STATES:
        problems.append("NETWORK must be CLOSED, LOOPBACK or LAB")
    result = block["RESULT"]
    if result not in EXIT_CODES:
        return problems + [f"RESULT must be one of {', '.join(EXIT_CODES)}"]
    controls = {k: v for k, v in block.items() if k.startswith("CONTROL_")}
    asserts = {k: v for k, v in block.items() if k.startswith("ASSERT_")}
    problems += [f"{k} must be PASS or FAIL" for k, v in controls.items() if v not in ("PASS", "FAIL")]
    problems += [f"{k} must be TRUE or FALSE" for k, v in asserts.items() if v not in ("TRUE", "FALSE")]
    problems += [f"{k} looks like a credential" for k, v in block.items() if looks_secret(v)]
    problems += [f"{k} must be a full lowercase SHA-256" for k, v in block.items()
                 if k.endswith("_SHA256") and not SHA256_HEX.fullmatch(v)]
    problems += _trial_problems(block)
    controls_ok = bool(controls) and all(v == "PASS" for v in controls.values())
    if result == "HARNESS_ERROR" and "HARNESS_ERROR" not in block:
        problems.append("RESULT=HARNESS_ERROR needs a HARNESS_ERROR reason line")
    if result in ("PASS", "FAIL") and (not controls_ok or not asserts):
        problems.append(f"RESULT={result} needs passing controls and at least one assertion")
    if result == "PASS" and any(v != "TRUE" for v in asserts.values()):
        problems.append("RESULT=PASS with a false assertion")
    if result == "FAIL" and asserts and all(v == "TRUE" for v in asserts.values()):
        problems.append("RESULT=FAIL with every assertion true")
    if result == "INCONCLUSIVE" and controls_ok and asserts:
        problems.append("RESULT=INCONCLUSIVE although every control passed")
    if exit_code is not None and exit_code != EXIT_CODES[result]:
        problems.append(f"exit code {exit_code} does not match RESULT={result} ({EXIT_CODES[result]})")
    return problems


def compare_blocks(vulnerable: str, fixed: str) -> list[str]:
    """Problems with a vulnerable-release run and a fixed-release run of one harness; empty means the pair holds."""
    problems = [f"vulnerable run: {p}" for p in check_block(vulnerable)] + [f"fixed run: {p}" for p in check_block(fixed)]
    if problems:
        return problems
    old, new = parse_block(vulnerable), parse_block(fixed)
    checks = lambda block: sorted(key for key in block if key.startswith(("CONTROL_", "ASSERT_")))  # noqa: E731
    if old["HARNESS"] != new["HARNESS"]:
        problems.append("the two runs come from different harnesses")
    if old["TARGET"] == new["TARGET"]:
        problems.append("both runs name the same target release")
    if "TARGET_SHA256" in old and old["TARGET_SHA256"] == new.get("TARGET_SHA256"):
        problems.append("both runs tested the same build")
    if old["NETWORK"] != new["NETWORK"]:
        problems.append("the two runs used different network states")
    if checks(old) != checks(new):
        problems.append("the two runs check different controls or assertions")
    if old["RESULT"] != "PASS":
        problems.append("the vulnerable release must give RESULT=PASS")
    if new["RESULT"] != "FAIL":
        problems.append("the fixed release must give RESULT=FAIL with its controls passing")
    return problems


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="validate a captured result block")
    check.add_argument("--output", required=True, type=Path, help="captured stdout of one verifier run")
    check.add_argument("--exit-code", type=int, help="the verifier's recorded exit code")
    compare = sub.add_parser("compare", help="check a vulnerable-release run against a fixed-release run")
    compare.add_argument("--vulnerable", required=True, type=Path, help="captured stdout against the vulnerable release")
    compare.add_argument("--fixed", required=True, type=Path, help="captured stdout against the fixed release")
    args = parser.parse_args(argv)
    try:
        texts = [_read(args.output)] if args.command == "check" else [_read(args.vulnerable), _read(args.fixed)]
    except (OSError, UnicodeDecodeError) as exc:
        print(f"ERROR={exc}", file=sys.stderr)
        return 2
    if args.command == "compare":
        problems = compare_blocks(*texts)
        print(json.dumps({"valid": not problems, "problems": problems}, indent=2))
        return 0 if not problems else 1
    problems = check_block(texts[0], args.exit_code)
    try:
        block = parse_block(texts[0])
    except ValueError:
        block = {}
    report = {"valid": not problems, "result": block.get("RESULT"), "problems": problems}
    if "STAND_IN" in block:
        report.update({"stand_in": block["STAND_IN"], "transition": "deferred until the real component is evidenced"})
    print(json.dumps(report, indent=2))
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
