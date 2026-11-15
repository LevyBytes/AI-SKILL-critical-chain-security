from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "compose_chains.py"
SPEC = importlib.util.spec_from_file_location("compose_chains", MODULE_PATH)
assert SPEC and SPEC.loader
compose_chains = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compose_chains)


def finding(finding_id, preconditions, effects, *, deployment="lab", confidence="high"):
    return {
        "id": finding_id,
        "title": finding_id,
        "preconditions": preconditions,
        "effects": effects,
        "context": {"product": "demo", "deployment": deployment, "tenant": "one", "lifecycle": "current"},
        "evidence": [f"source:{finding_id}"],
        "confidence": confidence,
    }


def ledger(findings):
    return compose_chains.validate_ledger(
        {
            "schema_version": 1,
            "initial_capabilities": ["network_unauthenticated"],
            "critical_effects": ["administrator_control"],
            "max_depth": 4,
            "findings": findings,
        }
    )


class ComposeChainsTests(unittest.TestCase):
    def test_two_primitives_form_critical_chain(self):
        data = ledger(
            [
                finding("F1", ["network_unauthenticated"], ["read_reset_token"]),
                finding("F2", ["read_reset_token"], ["administrator_control"]),
            ]
        )
        result = compose_chains.compose(data)
        self.assertEqual(result["candidate_count"], 1)
        self.assertEqual(result["chains"][0]["finding_ids"], ["F1", "F2"])

    def test_context_mismatch_blocks_composition(self):
        data = ledger(
            [
                finding("F1", ["network_unauthenticated"], ["read_reset_token"], deployment="one"),
                finding("F2", ["read_reset_token"], ["administrator_control"], deployment="two"),
            ]
        )
        self.assertEqual(compose_chains.compose(data)["candidate_count"], 0)

    def test_all_preconditions_are_required(self):
        data = ledger(
            [
                finding("F1", ["network_unauthenticated"], ["read_reset_token"]),
                finding("F2", ["read_reset_token", "user_interaction"], ["administrator_control"]),
            ]
        )
        self.assertEqual(compose_chains.compose(data)["candidate_count"], 0)

    def test_output_is_deterministic(self):
        data = ledger(
            [
                finding("F2", ["read_reset_token"], ["administrator_control"], confidence="medium"),
                finding("F1", ["network_unauthenticated"], ["read_reset_token"]),
            ]
        )
        first = compose_chains.compose(data)
        second = compose_chains.compose(data)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        self.assertEqual(first["chains"][0]["confidence_floor"], "medium")

    def test_duplicate_ids_are_rejected(self):
        with self.assertRaises(compose_chains.InputError):
            ledger(
                [
                    finding("F1", ["network_unauthenticated"], ["read_reset_token"]),
                    finding("F1", ["read_reset_token"], ["administrator_control"]),
                ]
            )

    def test_unknown_fields_are_rejected(self):
        data = {
            "schema_version": 1,
            "initial_capabilities": [],
            "critical_effects": ["administrator_control"],
            "max_depth": 2,
            "findings": [finding("F1", [], ["administrator_control"])],
            "unexpected": True,
        }
        with self.assertRaises(compose_chains.InputError):
            compose_chains.validate_ledger(data)

    def test_cli_writes_hash_and_candidate(self):
        data = {
            "schema_version": 1,
            "initial_capabilities": ["network_unauthenticated"],
            "critical_effects": ["administrator_control"],
            "max_depth": 4,
            "findings": [
                finding("F1", ["network_unauthenticated"], ["read_reset_token"]),
                finding("F2", ["read_reset_token"], ["administrator_control"]),
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_path = root / "ledger.json"
            output_path = root / "chains.json"
            input_path.write_text(json.dumps(data), encoding="utf-8")
            code = compose_chains.main(["--input", str(input_path), "--output", str(output_path), "--pretty"])
            self.assertEqual(code, 0)
            result = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(result["candidate_count"], 1)
            self.assertRegex(result["input_sha256"], r"^[A-F0-9]{64}$")


if __name__ == "__main__":
    unittest.main()
