"""Tests for static malware analyzer."""

import struct
import pytest
from venom.static.analyzer import StaticAnalyzer, SUSPICIOUS_APIS


@pytest.fixture
def analyzer() -> StaticAnalyzer:
    return StaticAnalyzer()


def _make_pe_stub() -> bytes:
    """Create a minimal PE file stub for testing."""
    # DOS header
    dos_header = bytearray(64)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 64)  # PE offset

    # PE signature + COFF header
    pe_header = bytearray(24)
    pe_header[0:4] = b"PE\x00\x00"
    struct.pack_into("<H", pe_header, 4, 0x14C)  # x86
    struct.pack_into("<H", pe_header, 6, 1)  # 1 section
    struct.pack_into("<H", pe_header, 20, 96)  # Optional header size

    # Minimal optional header (96 bytes)
    opt_header = bytearray(96)
    struct.pack_into("<H", opt_header, 0, 0x10B)  # PE32
    struct.pack_into("<I", opt_header, 16, 0x1000)  # Entry point
    struct.pack_into("<I", opt_header, 28, 0x400000)  # Image base

    # Section header (.text)
    section = bytearray(40)
    section[0:5] = b".text"
    struct.pack_into("<I", section, 8, 0x1000)  # Virtual size
    struct.pack_into("<I", section, 12, 0x1000)  # Virtual address
    struct.pack_into("<I", section, 16, 512)  # Raw size
    struct.pack_into("<I", section, 20, 184)  # Raw offset
    struct.pack_into("<I", section, 36, 0xE0000020)  # RWX

    # Section data (some varied bytes)
    section_data = bytes(range(256)) * 2

    return bytes(dos_header) + bytes(pe_header) + bytes(opt_header) + bytes(section) + section_data


class TestStaticAnalysis:
    def test_analyze_pe(self, analyzer: StaticAnalyzer) -> None:
        data = _make_pe_stub()
        report = analyzer.analyze(data, file_name="test.exe")
        assert report.is_pe is True
        assert report.file_size == len(data)
        assert report.sha256 != ""
        assert report.md5 != ""
        assert report.file_type == "PE Executable"

    def test_analyze_non_pe(self, analyzer: StaticAnalyzer) -> None:
        data = b"This is just a text file with some content in it."
        report = analyzer.analyze(data, file_name="test.txt")
        assert report.is_pe is False
        assert report.file_size == len(data)

    def test_analyze_empty(self, analyzer: StaticAnalyzer) -> None:
        report = analyzer.analyze(b"", file_name="empty")
        assert report.file_size == 0
        assert report.entropy == 0.0

    def test_hashes_computed(self, analyzer: StaticAnalyzer) -> None:
        data = b"test content for hashing"
        report = analyzer.analyze(data)
        assert len(report.md5) == 32
        assert len(report.sha1) == 40
        assert len(report.sha256) == 64


class TestEntropy:
    def test_high_entropy(self, analyzer: StaticAnalyzer) -> None:
        # Random-ish data should have high entropy
        import os
        data = os.urandom(1024)
        entropy = analyzer._entropy(data)
        assert entropy > 7.0

    def test_low_entropy(self, analyzer: StaticAnalyzer) -> None:
        data = b"\x00" * 1024
        entropy = analyzer._entropy(data)
        assert entropy == 0.0

    def test_packing_detection(self, analyzer: StaticAnalyzer) -> None:
        import os
        data = b"MZ" + os.urandom(10000)
        report = analyzer.analyze(data, file_name="packed.exe")
        assert report.is_packed is True


class TestStringExtraction:
    def test_extracts_urls(self, analyzer: StaticAnalyzer) -> None:
        data = b"\x00\x00http://evil.com/malware.exe\x00\x00" + b"\x00" * 100
        report = analyzer.analyze(data)
        assert any("http://evil.com" in s for s in report.suspicious_strings)

    def test_extracts_registry(self, analyzer: StaticAnalyzer) -> None:
        data = b"\x00HKEY_LOCAL_MACHINE\\Software\\Test\x00" + b"\x00" * 100
        report = analyzer.analyze(data)
        assert any("HKEY_" in s for s in report.suspicious_strings)


class TestIOCExtraction:
    def test_extract_urls(self, analyzer: StaticAnalyzer) -> None:
        data = b"GET https://malware.evil.com/payload.exe HTTP/1.1"
        iocs = analyzer.extract_iocs(data)
        urls = [i for i in iocs if i["type"] == "url"]
        assert len(urls) >= 1

    def test_extract_ips(self, analyzer: StaticAnalyzer) -> None:
        data = b"connect to 203.0.113.50 on port 4444"
        iocs = analyzer.extract_iocs(data)
        ips = [i for i in iocs if i["type"] == "ip"]
        assert any("203.0.113.50" in i["value"] for i in ips)

    def test_extract_emails(self, analyzer: StaticAnalyzer) -> None:
        data = b"Contact: attacker@evil.com for ransom payment"
        iocs = analyzer.extract_iocs(data)
        emails = [i for i in iocs if i["type"] == "email"]
        assert len(emails) >= 1

    def test_deduplication(self, analyzer: StaticAnalyzer) -> None:
        data = b"http://evil.com " * 10
        iocs = analyzer.extract_iocs(data)
        urls = [i for i in iocs if i["type"] == "url"]
        assert len(urls) == 1  # Deduplicated


class TestFeatureExtraction:
    def test_basic_features(self, analyzer: StaticAnalyzer) -> None:
        data = _make_pe_stub()
        features = analyzer.extract_features(data)
        assert "file_size" in features
        assert "entropy" in features
        assert "has_mz" in features
        assert features["has_mz"] == 1.0

    def test_byte_histogram(self, analyzer: StaticAnalyzer) -> None:
        data = b"\x00" * 100 + b"\xff" * 100
        features = analyzer.extract_features(data)
        assert features.get("byte_000", 0) > 0
        assert features.get("byte_255", 0) > 0

    def test_non_pe_features(self, analyzer: StaticAnalyzer) -> None:
        data = b"plain text file content"
        features = analyzer.extract_features(data)
        assert features["has_mz"] == 0.0


class TestFileTypeDetection:
    def test_pe(self, analyzer: StaticAnalyzer) -> None:
        assert analyzer._detect_type(b"MZ\x90\x00") == "PE Executable"

    def test_elf(self, analyzer: StaticAnalyzer) -> None:
        assert analyzer._detect_type(b"\x7fELF") == "ELF Executable"

    def test_pdf(self, analyzer: StaticAnalyzer) -> None:
        assert analyzer._detect_type(b"%PDF-1.4") == "PDF Document"

    def test_zip(self, analyzer: StaticAnalyzer) -> None:
        assert analyzer._detect_type(b"PK\x03\x04") == "ZIP Archive"

    def test_unknown(self, analyzer: StaticAnalyzer) -> None:
        assert analyzer._detect_type(b"\x01\x02\x03\x04") == "unknown"


class TestSuspiciousAPIs:
    def test_api_catalog_coverage(self) -> None:
        total = sum(len(apis) for apis in SUSPICIOUS_APIS.values())
        assert total > 50

    def test_all_categories_present(self) -> None:
        expected = {"process_injection", "network", "crypto", "anti_debug", "registry"}
        assert expected.issubset(SUSPICIOUS_APIS.keys())
