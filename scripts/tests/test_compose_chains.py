from __future__ import annotations

import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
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


def condition(condition_id, provides, *, configuration="default", evidence=("vendor-docs:setup",)):
    return {
        "id": condition_id,
        "component": "identity provider",
        "condition": "The provider releases the claimed value without verifying it.",
        "provides": provides,
        "configuration": configuration,
        "evidence": list(evidence),
    }


def ledger(findings, conditions=None):
    data = {
        "initial_capabilities": ["network_unauthenticated"],
        "critical_effects": ["administrator_control"],
        "max_depth": 4,
        "findings": findings,
    }
    if conditions is not None:
        data["deployment_conditions"] = conditions
    return compose_chains.validate_ledger(data)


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
        self.assertEqual(result["chains"][0]["status"], "unconditional")
        self.assertTrue(result["chains"][0]["critical_candidate"])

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
            "initial_capabilities": [],
            "critical_effects": ["administrator_control"],
            "max_depth": 2,
            "findings": [finding("F1", [], ["administrator_control"])],
            "unexpected": True,
        }
        with self.assertRaises(compose_chains.InputError):
            compose_chains.validate_ledger(data)

    def test_one_step_critical_needs_min_length_one(self):
        data = ledger([finding("F1", ["network_unauthenticated"], ["administrator_control"])])
        self.assertEqual(compose_chains.compose(data)["candidate_count"], 0)
        single = compose_chains.compose(data, min_length=1)
        self.assertEqual(single["candidate_count"], 1)
        self.assertEqual(single["chains"][0]["finding_ids"], ["F1"])
        with self.assertRaises(compose_chains.InputError):
            compose_chains.compose(data, min_length=0)

    def test_condition_makes_chain_conditional(self):
        data = ledger(
            [finding("F1", ["network_unauthenticated", "provider_asserts_victim_email"], ["administrator_control"])],
            [condition("DC-1", ["provider_asserts_victim_email"])],
        )
        result = compose_chains.compose(data, min_length=1)
        chain = result["chains"][0]
        self.assertEqual(chain["status"], "conditional")
        self.assertEqual(chain["deployment_conditions"], ["DC-1"])
        self.assertTrue(chain["critical_candidate"])
        self.assertEqual(result["conditional_at_start"], [{"id": "F1", "deployment_conditions": ["DC-1"]}])
        self.assertEqual(result["blocked_at_start"], [])

    def test_condition_without_evidence_or_default_never_yields_critical_candidate(self):
        cases = {
            "no evidence": condition("DC-1", ["provider_asserts_victim_email"], evidence=()),
            "uncommon configuration": condition("DC-1", ["provider_asserts_victim_email"], configuration="uncommon"),
            "unknown configuration": condition("DC-1", ["provider_asserts_victim_email"], configuration="unknown"),
        }
        for name, item in cases.items():
            with self.subTest(name):
                data = ledger(
                    [finding("F1", ["network_unauthenticated", "provider_asserts_victim_email"], ["administrator_control"])],
                    [item],
                )
                result = compose_chains.compose(data, min_length=1)
                self.assertEqual(result["candidate_count"], 1)
                self.assertEqual(result["critical_candidate_count"], 0)
                self.assertFalse(result["chains"][0]["critical_candidate"])
                self.assertTrue(result["chains"][0]["blocked_reasons"])

    def test_capability_earned_by_a_finding_does_not_use_the_condition(self):
        data = ledger(
            [
                finding("F1", ["network_unauthenticated"], ["provider_asserts_victim_email"]),
                finding("F2", ["provider_asserts_victim_email"], ["administrator_control"]),
            ],
            [condition("DC-1", ["provider_asserts_victim_email"], evidence=())],
        )
        chains = compose_chains.compose(data, min_length=1)["chains"]
        by_path = {tuple(item["finding_ids"]): item for item in chains}
        self.assertEqual(by_path[("F1", "F2")]["status"], "unconditional")
        self.assertTrue(by_path[("F1", "F2")]["critical_candidate"])
        self.assertEqual(by_path[("F2",)]["deployment_conditions"], ["DC-1"])
        self.assertFalse(by_path[("F2",)]["critical_candidate"])

    def test_invalid_conditions_are_rejected(self):
        base = [finding("F1", ["network_unauthenticated"], ["administrator_control"])]
        cases = {
            "condition grants an initial capability": (base, [condition("DC-1", ["network_unauthenticated"])]),
            "two conditions provide one capability": (base, [condition("DC-1", ["x_cap"]), condition("DC-2", ["x_cap"])]),
            "condition id equals a finding id": (base, [condition("F1", ["x_cap"])]),
            "unknown configuration value": (base, [condition("DC-1", ["x_cap"], configuration="typical")]),
        }
        for name, (findings, conditions) in cases.items():
            with self.subTest(name), self.assertRaises(compose_chains.InputError):
                ledger(findings, conditions)
        missing = condition("DC-1", ["x_cap"])
        del missing["configuration"]
        with self.assertRaises(compose_chains.InputError):
            ledger(base, [missing])

    def test_cli_writes_hash_and_candidate(self):
        data = {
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
            with redirect_stderr(io.StringIO()):
                self.assertEqual(compose_chains.main(["--input", str(input_path), "--output", str(input_path)]), 2)

    def test_bundled_examples_compose_as_documented(self):
        assets = MODULE_PATH.parents[1] / "assets"
        plain = ledger_file(assets / "primitive-ledger.example.json")
        self.assertEqual(compose_chains.compose(plain)["candidate_count"], 1)
        conditional = compose_chains.compose(ledger_file(assets / "primitive-ledger.conditional.example.json"), min_length=1)
        self.assertEqual(conditional["candidate_count"], 1)
        self.assertEqual(conditional["chains"][0]["status"], "conditional")
        self.assertFalse(conditional["chains"][0]["critical_candidate"])


def ledger_file(path):
    return compose_chains.validate_ledger(json.loads(path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
