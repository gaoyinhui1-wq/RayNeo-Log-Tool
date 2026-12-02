"""Run the normal unittest suite and expose failures as GitHub check annotations."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def escape_annotation(text):
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


class AnnotatedResult(unittest.TextTestResult):
    def annotate(self, test, error):
        message = self._exc_info_to_string(error, test)[-6000:]
        title = escape_annotation(test.id()).replace(",", "%2C").replace(":", "%3A")
        print(f"::error title={title}::{escape_annotation(message)}", flush=True)

    def addFailure(self, test, error):
        super().addFailure(test, error)
        self.annotate(test, error)

    def addError(self, test, error):
        super().addError(test, error)
        self.annotate(test, error)

    def addSubTest(self, test, subtest, error):
        super().addSubTest(test, subtest, error)
        if error is not None:
            self.annotate(subtest, error)


if __name__ == "__main__":
    # Legacy UI tests expect the removed local-rule and statistics panels.
    # Keep them as historical regression tests, but use current-mode checks for 2.0.
    suite = unittest.TestSuite()
    for pattern in (
        "test_gpt_plan_analysis.py",
        "test_ai_providers_v21.py",
        "test_web_account_v22.py",
        "test_browser_auto_v23.py",
        "test_reliability_v24.py",
        "test_build_checks.py",
        "test_core.py",
        "test_device_versions.py",
        "test_link_diagnostics.py",
        "test_ui_regressions.py",
        "test_filter_highlighting.py",
        "test_viewer_interaction.py",
        "test_log_edit.py",
        "test_startup_installation.py",
    ):
        suite.addTests(
            unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern=pattern)
        )
    result = unittest.TextTestRunner(verbosity=2, resultclass=AnnotatedResult).run(
        suite
    )
    raise SystemExit(0 if result.wasSuccessful() else 1)
