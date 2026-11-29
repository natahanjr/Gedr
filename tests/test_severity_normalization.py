"""Malformed severity/score values must not crash scans or AI prompts."""
from backend.custom_rule_engine import _normalise_rule
from backend.scanner_manager import ScannerManager, finding_score, severity_breakdown


class TestSeverityNormalization:
    def test_unknown_severity_is_counted_as_low(self):
        findings = [{"severity": "Critical"}, {"severity": "Info"}, {"severity": "High "}]
        assert severity_breakdown(findings) == {
            "Critical": 1, "High": 0, "Medium": 0, "Low": 2,
        }

    def test_summary_does_not_crash_on_unknown_severity(self):
        summary = ScannerManager._build_summary([{"severity": "Info"}], 98)
        assert "1 findings" in summary
        assert "1 low" in summary

    def test_malformed_scores_sort_safely(self):
        findings = [
            {"severity_score": "high"},
            {"severity_score": 9},
            {"severity_score": None},
        ]
        assert [finding_score(f) for f in findings] == [0, 9, 0]
        assert sorted(findings, key=finding_score, reverse=True)[0]["severity_score"] == 9

    def test_custom_rule_severity_is_normalised(self):
        rule = _normalise_rule({"id": "r1", "severity": "Info", "severity_score": "not-a-number"})
        assert rule["severity"] == "Medium"
        assert rule["severity_score"] == 5

    def test_malformed_custom_rule_is_skipped(self):
        assert _normalise_rule(["not", "a", "rule"]) is None
