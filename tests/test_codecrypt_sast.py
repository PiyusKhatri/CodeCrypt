import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from codecrypt_sast import analyze_path, analyze_text


class CodeCryptSastTests(unittest.TestCase):
    def test_detects_eval_usage(self) -> None:
        findings = analyze_text("result = eval(user_input)\n", "sample.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "PY-EVAL-001")

    def test_detects_shell_true_usage(self) -> None:
        findings = analyze_text(
            "subprocess.run(user_cmd, shell=True, check=False)\n", "sample.py"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "CMD-INJECTION-001")

    def test_ignores_matches_inside_string_literals(self) -> None:
        findings = analyze_text('message = "do not call eval(user_input)"\n', "sample.py")
        self.assertEqual(len(findings), 0)

    def test_analyze_path_scans_supported_extensions_only(self) -> None:
        with TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "unsafe.py").write_text("exec(user_code)\n", encoding="utf-8")
            (root / "note.txt").write_text("eval(not_scanned)\n", encoding="utf-8")
            findings = analyze_path(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file, str(root / "unsafe.py"))


if __name__ == "__main__":
    unittest.main()
