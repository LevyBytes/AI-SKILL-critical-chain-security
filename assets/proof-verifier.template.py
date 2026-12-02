#!/usr/bin/env python3
"""Verifier template for one closure-table transition.

Copy this file and scripts/proof_harness.py into the OpenVMM guest, side by side, then replace every function
marked REPLACE; run it only inside the guest, never on the host. Unmodified, it prints a valid result block with RESULT=HARNESS_ERROR and exits 2.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from proof_harness import HarnessError, Run, Session, execute, wait_until_ready  # noqa: E402

HARNESS = "transition-verifier"
TARGET = "REPLACE with the product and the version read from the running artifact"
NETWORK = "CLOSED"
BASE = "http://127.0.0.1:8080"


def prepare(session: Session) -> None:
    """REPLACE: reset to a known state, create synthetic identities and wait for readiness."""
    raise HarnessError("prepare is not implemented; replace the template functions first")
    wait_until_ready(session, BASE + "/")


def positive_control(session: Session) -> bool:
    """REPLACE: a legitimate actor reaches the protected state through the same observation the assertion uses."""
    response = session.get(BASE + "/protected")
    return response.status == 200 and response.final_path == "/protected"


def negative_control(session: Session) -> bool:
    """REPLACE: an actor who must be refused is refused, observed the same way."""
    response = session.get(BASE + "/protected")
    return response.final_path != "/protected"


def attempt(run: Run, session: Session) -> bool:
    """REPLACE: perform the transition once and return whether the vulnerable behavior held."""
    response = session.get(BASE + "/protected")
    run.record("ATTEMPT_HTTP", response.status)
    run.record("ATTEMPT_FINAL_PATH", response.final_path)
    return response.final_path == "/protected"


def body(run: Run) -> None:
    prepare(Session())
    run.control("LEGITIMATE_ACCESS_OBSERVED", positive_control(Session()))
    run.control("UNAUTHORIZED_ACCESS_REFUSED", negative_control(Session()))
    run.check("TRANSITION_HELD", attempt(run, Session()))


if __name__ == "__main__":
    raise SystemExit(execute(body, harness=HARNESS, target=TARGET, network=NETWORK))
