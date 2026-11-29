"""Connector results must use the real ScanResult field names."""
from types import SimpleNamespace

from scanner_connectors.base import ScanResult
from scanner_connectors.custom import CustomScannerConnector


class TestScanResult:
    def test_raw_output_is_accepted(self):
        result = ScanResult(scanner_name="x", success=True, raw_output="data")
        assert result.raw_output == "data"
        assert result.finding_count == 0


class TestCustomConnector:
    def test_successful_command_scan_is_not_reported_as_failure(self, monkeypatch):
        monkeypatch.setattr("shutil.which", lambda _cmd: "/usr/bin/fake")
        monkeypatch.setattr(
            "scanner_connectors.custom.subprocess.run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="[]", stderr=""),
        )
        connector = CustomScannerConnector(
            config={"command": "fake {target}", "output_format": "json"}
        )
        result = connector.scan("example.com")
        assert result.success is True, result.error
        assert result.error is None
        assert result.raw_output == "[]"
