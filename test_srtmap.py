import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).parent / "srtmap.py"
EXAMPLES = Path(__file__).parent / "examples"


class SrtMapTests(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=str(SCRIPT.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def test_leaky_policy_catches_all_rules_and_writes_simulator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "policy.html"
            r = self.run_cli(str(EXAMPLES / "leaky_srt.json"), "--out", str(out), "--check", "--json")
            self.assertEqual(r.returncode, 1)
            data = json.loads(r.stdout)
            rules = {f["rule"] for f in data["findings"]}
            self.assertEqual(rules, {"UNPROTECTED_SETTINGS", "CREDENTIAL_READ_EXPOSED", "WILDCARD_NETWORK", "DANGEROUS_SHELL_ALLOW"})
            page = out.read_text(encoding="utf-8")
            self.assertIn("Live Policy Simulator", page)
            self.assertIn(".claude/settings.json", page)

    def test_hardened_policy_passes_and_evaluates_custom_tests(self) -> None:
        r = self.run_cli(
            str(EXAMPLES / "hardened_srt.json"), "--check",
            "--test-write", ".claude/settings.json",
            "--test-domain", "api.github.com",
            "--json",
        )
        self.assertEqual(r.returncode, 0)
        data = json.loads(r.stdout)
        self.assertEqual(data["custom_tests"][0]["decision"], "DENY")
        self.assertEqual(data["custom_tests"][1]["decision"], "ALLOW")

    def test_missing_file_returns_exit_2(self) -> None:
        self.assertEqual(self.run_cli("missing.json").returncode, 2)


if __name__ == "__main__":
    unittest.main()
