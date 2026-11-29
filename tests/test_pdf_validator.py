"""PDF validation must not abort valid reports on extractor failures."""
from pathlib import Path

import reports.validator as validator


class _BrokenPage:
    def extract_text(self):
        raise RuntimeError("unsupported font encoding")


class _BrokenReader:
    def __init__(self, _path):
        self.pages = [_BrokenPage()]
        self.metadata = {"/Title": "GDR-1234"}

    def __len__(self):
        return 1


class _FakePyPDF:
    PdfReader = _BrokenReader


def _pdf(tmp_path: Path) -> Path:
    path = tmp_path / "report.pdf"
    path.write_bytes(b"%PDF-1.4\n" + b"x" * 2048 + b"\n%%EOF\n")
    return path


def test_extractor_failure_does_not_fail_content_gate(tmp_path, monkeypatch):
    monkeypatch.setattr(validator, "_try_pypdf", lambda: _FakePyPDF)
    result = validator.validate_report(
        _pdf(tmp_path), expected_report_id="GDR-1234",
        expected_tokens=["GDR-F-001"],
    )
    assert result.ok, result.issues
    assert result.critical_issues == []
    assert any("text extraction failed" in msg for msg in result.warnings)


def test_missing_pypdf_is_only_a_warning(tmp_path, monkeypatch):
    monkeypatch.setattr(validator, "_try_pypdf", lambda: None)
    result = validator.validate_report(
        _pdf(tmp_path), expected_report_id="GDR-1234",
        expected_tokens=["GDR-F-001"],
    )
    assert result.ok
    assert result.warnings
