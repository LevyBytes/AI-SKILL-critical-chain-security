"""The hard requirement: every security testing tool and all vulnerability testing run inside an OpenVMM guest."""
from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RULE = "inside an OpenVMM guest, never on the host"
GUEST_REFERENCES = (
    "references/safe-authority-boundaries.md",
    "references/codex-security-baseline.md",
    "references/lab-phases.md",
    "references/proof-harness-standard.md",
    "references/stand-in-components.md",
    "references/chain-validation.md",
    "references/affected-version-range.md",
    "references/interceptor-vm-adapter.md",
    "references/reporting/severity-scoring.md",
    "references/script-command-reference.md",
)
SHIPPED_TEXT = ("SKILL.md", "README.md", "references", "evals", "assets")


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def script_rows() -> dict[str, str]:
    rows: dict[str, str] = {}
    for line in read("references/script-command-reference.md").splitlines():
        match = re.match(r"\| `([a-z_]+\.py)` \|.*\| ([^|]+) \|$", line)
        if match:
            rows[match.group(1)] = match.group(2).strip()
    return rows


def host_list() -> set[str]:
    rules = read("references/safe-authority-boundaries.md").split("## Host and containment rules", 1)[1].split("## ", 1)[0]
    line = next(item for item in rules.splitlines() if item.startswith("- On the host, run only"))
    return set(re.findall(r"`([a-z_]+\.py)", line))


class GuestBoundary(unittest.TestCase):
    def test_router_and_description_state_the_requirement(self):
        skill = read("SKILL.md")
        description = re.search(r'^description: "(.*)"$', skill, re.MULTILINE).group(1)
        self.assertIn(RULE, description)
        router = skill.split("# Context Router", 1)[1].strip().splitlines()
        self.assertEqual(router[0], "Run every security testing tool and all vulnerability testing " + RULE + ".")
        readme = read("README.md").split("## When agents load this skill", 1)[1].strip().splitlines()[0]
        self.assertEqual(readme, description)

    def test_boundaries_forbid_a_host_fallback(self):
        rules = read("references/safe-authority-boundaries.md")
        self.assertIn("Run every security testing tool and all vulnerability testing inside an [OpenVMM](source-provenance.md#openvmm) guest, never on the host", rules)
        self.assertIn("never fall back to the host, a container on the host, or another hypervisor", rules)
        self.assertIn("no OpenVMM guest is available", rules)

    def test_every_testing_reference_names_the_guest(self):
        for relative in GUEST_REFERENCES:
            self.assertIn("OpenVMM", read(relative), relative)

    def test_no_generic_disposable_lab_wording_remains(self):
        pattern = re.compile(r"disposable (VM|lab|workspace|environment)", re.IGNORECASE)
        for entry in SHIPPED_TEXT:
            path = ROOT / entry
            files = [path] if path.is_file() else [p for p in path.rglob("*") if p.suffix in {".md", ".json", ".py"}]
            for item in files:
                self.assertIsNone(pattern.search(item.read_text(encoding="utf-8")), item.relative_to(ROOT).as_posix())

    def test_every_script_has_a_guest_placement_and_the_host_list_matches(self):
        rows = script_rows()
        shipped = {p.name for p in (ROOT / "scripts").glob("*.py")}
        self.assertEqual(set(rows), shipped)
        for script, place in rows.items():
            self.assertRegex(place, r"^Guest( or host)?(;|$)", script)
        self.assertEqual(host_list(), {script for script, place in rows.items() if "host" in place})
        self.assertEqual({script for script, place in rows.items() if place == "Guest"}, {"calculate_severity.py", "range_check.py"})

    def test_dependency_provenance_gives_only_the_upstream_source(self):
        provenance = read("references/source-provenance.md")
        for heading in ("## Codex Security", "## OpenVMM", "## Interceptor"):
            section = provenance.split(heading + "\n", 1)[1].split("\n## ", 1)[0]
            bullets = [line for line in section.splitlines() if line.startswith("- ")]
            self.assertEqual(len(bullets), 1, heading)
            self.assertTrue(bullets[0].startswith("- Upstream source: [") and "revision" not in bullets[0], heading)
        for marker in ("Revision:", "Commit date", "Retrieved:", "Upstream license"):
            self.assertNotIn(marker, provenance)
        self.assertIsNone(re.search(r"\b[0-9a-f]{40}\b", read("references/interceptor-vm-adapter.md")))

    def test_verifier_template_is_guest_only(self):
        self.assertIn("into the OpenVMM guest", read("assets/proof-verifier.template.py"))


if __name__ == "__main__":
    unittest.main()
