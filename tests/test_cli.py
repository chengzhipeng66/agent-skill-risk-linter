import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from skillrisk.cli import main


FIXTURES = Path(__file__).parent / "fixtures"


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        output = StringIO()
        with redirect_stdout(output):
            exit_code = main(list(args))
        return exit_code, output.getvalue()

    def test_safe_scan_exits_zero(self):
        code, output = self.run_cli("scan", str(FIXTURES / "safe-skill"))
        self.assertEqual(0, code)
        self.assertIn("No matching risk patterns", output)

    def test_unsafe_scan_fails_at_high(self):
        code, output = self.run_cli("scan", str(FIXTURES / "unsafe-skill"))
        self.assertEqual(1, code)
        self.assertIn("ASR002", output)

    def test_json_output_is_machine_readable(self):
        code, output = self.run_cli(
            "scan", str(FIXTURES / "unsafe-skill"), "--format", "json", "--fail-on", "none"
        )
        self.assertEqual(0, code)
        payload = json.loads(output)
        self.assertEqual("1.0", payload["schema_version"])
        self.assertGreater(len(payload["findings"]), 0)

    def test_compare_fails_only_on_added_findings(self):
        code, output = self.run_cli(
            "compare",
            str(FIXTURES / "safe-skill"),
            str(FIXTURES / "unsafe-skill"),
        )
        self.assertEqual(1, code)
        self.assertIn("Added findings", output)

    def test_report_can_be_written_to_file(self):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.sarif"
            code, output = self.run_cli(
                "scan",
                str(FIXTURES / "unsafe-skill"),
                "--format",
                "sarif",
                "--output",
                str(report),
                "--fail-on",
                "none",
            )
            payload = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(0, code)
        self.assertEqual("", output)
        self.assertEqual("2.1.0", payload["version"])


if __name__ == "__main__":
    unittest.main()

