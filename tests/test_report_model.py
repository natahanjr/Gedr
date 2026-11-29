"""The report integrity digest must cover all normalised report content."""
import copy

from reports.report_model import ReportModel

_BASE_PROJECT = {
    "id": "p1", "name": "Alpha", "language": "python",
    "source_path": "/work/alpha", "created_at": "2026-01-01T00:00:00",
}
_BASE_SCAN = {
    "id": "s1", "project_id": "p1", "status": "completed",
    "started_at": "2026-01-01T00:00:00", "finished_at": "2026-01-01T00:01:00",
    "security_score": 70, "files_scanned": 5, "findings_count": 1,
    "summary": "summary A",
}
_BASE_FINDINGS = [{
    "id": 1, "scan_id": "s1", "file": "a.py", "line": 1,
    "code": "password = 'secret'", "scanner": "python", "rule_id": "R1",
    "title": "Hardcoded secret", "severity": "High", "severity_score": 8,
    "cwe": "CWE-798", "owasp": "A07:2021",
    "description": "description A", "raw": "{}",
}]
_BASE_RECOMMENDATIONS = {1: {"explanation": "E", "recommended_fix": "FIX A"}}


def _model(*, project=None, scan=None, findings=None, recommendations=None):
    return ReportModel(
        report_type="Security Assessment", classification="Confidential",
        project=copy.deepcopy(project or _BASE_PROJECT),
        scan=copy.deepcopy(scan or _BASE_SCAN),
        findings=copy.deepcopy(findings or _BASE_FINDINGS),
        recommendations=copy.deepcopy(recommendations or _BASE_RECOMMENDATIONS),
    )


class TestIntegrityDigest:
    def test_digest_is_stable_for_identical_inputs(self):
        assert _model().meta.data_digest == _model().meta.data_digest

    def test_digest_changes_with_project_identity(self):
        project = dict(_BASE_PROJECT, name="Beta", source_path="/work/beta")
        assert _model(project=project).meta.data_digest != _model().meta.data_digest

    def test_digest_changes_with_evidence_and_description(self):
        findings = copy.deepcopy(_BASE_FINDINGS)
        findings[0]["code"] = "DIFFERENT"
        findings[0]["description"] = "different"
        assert _model(findings=findings).meta.data_digest != _model().meta.data_digest

    def test_digest_changes_with_recommendation_content(self):
        recs = {1: {"explanation": "E", "recommended_fix": "COMPLETELY DIFFERENT FIX"}}
        assert _model(recommendations=recs).meta.data_digest != _model().meta.data_digest

    def test_digest_changes_with_scan_summary(self):
        scan = dict(_BASE_SCAN, summary="summary B")
        assert _model(scan=scan).meta.data_digest != _model().meta.data_digest
