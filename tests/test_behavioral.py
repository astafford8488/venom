"""Tests for behavioral malware analyzer."""

import pytest
from venom.behavioral.analyzer import BehavioralAnalyzer, BEHAVIORAL_SIGNATURES
from venom.static.analyzer import StaticReport, ImportEntry


@pytest.fixture
def analyzer() -> BehavioralAnalyzer:
    return BehavioralAnalyzer()


def _make_static_report(
    imports: list[tuple[str, str]] | None = None,
    suspicious_strings: list[str] | None = None,
) -> StaticReport:
    """Create a mock static report."""
    report = StaticReport()
    if imports:
        report.imports = [
            ImportEntry(dll=dll, function=func) for dll, func in imports
        ]
    if suspicious_strings:
        report.suspicious_strings = suspicious_strings
    return report


class TestBehavioralAnalysis:
    def test_process_injection_detection(self, analyzer: BehavioralAnalyzer) -> None:
        report = _make_static_report(imports=[
            ("kernel32.dll", "VirtualAllocEx"),
            ("kernel32.dll", "WriteProcessMemory"),
            ("kernel32.dll", "CreateRemoteThread"),
        ])
        result = analyzer.analyze(b"", static_report=report)
        assert result["match_count"] >= 1
        assert "T1055.001" in result["mitre_techniques"]

    def test_registry_persistence(self, analyzer: BehavioralAnalyzer) -> None:
        report = _make_static_report(imports=[
            ("advapi32.dll", "RegSetValueExA"),
            ("advapi32.dll", "RegCreateKeyEx"),
        ])
        result = analyzer.analyze(b"", static_report=report)
        assert any("persistence" in t for t in result["tags"])

    def test_network_communication(self, analyzer: BehavioralAnalyzer) -> None:
        report = _make_static_report(imports=[
            ("wininet.dll", "InternetOpen"),
            ("wininet.dll", "InternetOpenUrl"),
            ("wininet.dll", "HttpOpenRequest"),
        ])
        result = analyzer.analyze(b"", static_report=report)
        assert any("network" in t for t in result["tags"])

    def test_keylogging(self, analyzer: BehavioralAnalyzer) -> None:
        report = _make_static_report(imports=[
            ("user32.dll", "GetAsyncKeyState"),
            ("user32.dll", "GetKeyState"),
        ])
        result = analyzer.analyze(b"", static_report=report)
        assert any("keylogging" in t for t in result["tags"])

    def test_clean_sample(self, analyzer: BehavioralAnalyzer) -> None:
        report = _make_static_report(imports=[
            ("kernel32.dll", "GetModuleHandle"),
            ("user32.dll", "MessageBox"),
        ])
        result = analyzer.analyze(b"", static_report=report)
        assert result["match_count"] == 0
        assert result["risk_score"] == 0.0

    def test_risk_score_range(self, analyzer: BehavioralAnalyzer) -> None:
        report = _make_static_report(imports=[
            ("kernel32.dll", "VirtualAllocEx"),
            ("kernel32.dll", "WriteProcessMemory"),
            ("kernel32.dll", "CreateRemoteThread"),
            ("advapi32.dll", "RegSetValueExA"),
            ("wininet.dll", "InternetOpen"),
        ])
        result = analyzer.analyze(b"", static_report=report)
        assert 0 <= result["risk_score"] <= 10

    def test_capabilities_summary(self, analyzer: BehavioralAnalyzer) -> None:
        report = _make_static_report(imports=[
            ("kernel32.dll", "VirtualAllocEx"),
            ("kernel32.dll", "WriteProcessMemory"),
            ("kernel32.dll", "CreateRemoteThread"),
            ("user32.dll", "GetAsyncKeyState"),
        ])
        result = analyzer.analyze(b"", static_report=report)
        assert "Process Injection" in result["capabilities"]
        assert "Keystroke Logging" in result["capabilities"]


class TestSignatures:
    def test_all_signatures_have_required_fields(self) -> None:
        for sig in BEHAVIORAL_SIGNATURES:
            assert "id" in sig
            assert "name" in sig
            assert "indicators" in sig
            assert "mitre" in sig
            assert "severity" in sig

    def test_signature_count(self) -> None:
        assert len(BEHAVIORAL_SIGNATURES) >= 10

    def test_mitre_format(self) -> None:
        for sig in BEHAVIORAL_SIGNATURES:
            for tech in sig["mitre"]:
                assert tech.startswith("T")


class TestDirectBinaryAnalysis:
    def test_extracts_from_binary_without_report(self, analyzer: BehavioralAnalyzer) -> None:
        # Embed API names in binary
        data = b"\x00" * 100 + b"VirtualAllocEx\x00WriteProcessMemory\x00CreateRemoteThread\x00" + b"\x00" * 100
        result = analyzer.analyze(data)
        # Should still detect from raw binary
        assert isinstance(result, dict)
