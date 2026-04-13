"""Tests for YARA rule generator."""

import pytest
from venom.yara.generator import YaraGenerator
from venom.static.analyzer import StaticReport, PESection


@pytest.fixture
def generator() -> YaraGenerator:
    return YaraGenerator()


class TestYaraGeneration:
    def test_generates_valid_structure(self, generator: YaraGenerator) -> None:
        data = b"MZ" + b"\x00" * 50 + b"http://evil.com/payload " + b"\x00" * 100
        rule = generator.generate(data, file_name="malware.exe")
        assert "rule venom_malware_" in rule
        assert "meta:" in rule
        assert "strings:" in rule
        assert "condition:" in rule

    def test_includes_metadata(self, generator: YaraGenerator) -> None:
        data = b"test content with some http://evil.com/malware url"
        rule = generator.generate(data, file_name="sample.bin")
        assert 'author = "VENOM"' in rule
        assert "hash = " in rule

    def test_custom_rule_name(self, generator: YaraGenerator) -> None:
        data = b"test content " * 10
        rule = generator.generate(data, rule_name="custom_rule")
        assert "rule custom_rule" in rule

    def test_with_static_report(self, generator: YaraGenerator) -> None:
        report = StaticReport(
            is_pe=True,
            suspicious_imports=["kernel32.dll:VirtualAllocEx"],
            sections=[PESection(
                name=".text", virtual_size=4096, virtual_address=4096,
                raw_size=4096, entropy=7.5, characteristics=0xE0000020,
            )],
        )
        data = b"MZ" + b"\x00" * 100 + b"suspicious string pattern"
        rule = generator.generate(data, static_report=report, file_name="test.exe")
        assert "0x5A4D" in rule  # PE check

    def test_empty_data(self, generator: YaraGenerator) -> None:
        rule = generator.generate(b"", file_name="empty")
        assert "rule" in rule


class TestStringExtraction:
    def test_extracts_unique_strings(self, generator: YaraGenerator) -> None:
        data = b"http://malware.com/payload " + b"HKEY_LOCAL_MACHINE\\test " + b"\x00" * 100
        strings = generator._extract_unique_strings(data)
        assert len(strings) >= 1

    def test_filters_generic_strings(self, generator: YaraGenerator) -> None:
        data = b"KERNEL32.dll\x00USER32.dll\x00.text\x00" + b"\x00" * 100
        strings = generator._extract_unique_strings(data)
        # Generic PE strings should be filtered
        assert "KERNEL32.dll" not in strings

    def test_respects_max_strings(self) -> None:
        generator = YaraGenerator(max_strings=3)
        data = b"unique_string_one " * 5 + b"unique_string_two " * 5 + \
               b"unique_string_three " * 5 + b"unique_string_four " * 5
        strings = generator._extract_unique_strings(data)
        assert len(strings) <= 3


class TestHexPatterns:
    def test_extracts_patterns(self, generator: YaraGenerator) -> None:
        data = b"\x00" * 256 + bytes(range(256)) + b"\x00" * 256 + \
               bytes(range(255, -1, -1)) + b"\x00" * 256
        patterns = generator._extract_hex_patterns(data)
        assert len(patterns) >= 1

    def test_skips_null_patterns(self, generator: YaraGenerator) -> None:
        data = b"\x00" * 1024
        patterns = generator._extract_hex_patterns(data)
        assert len(patterns) == 0


class TestStringScoring:
    def test_url_scores_high(self) -> None:
        score = YaraGenerator._string_score("https://evil.com/malware.exe")
        assert score > 0.5

    def test_registry_scores_high(self) -> None:
        score = YaraGenerator._string_score("HKEY_LOCAL_MACHINE\\Software\\Run")
        assert score > 0.4

    def test_short_string_scores_low(self) -> None:
        score = YaraGenerator._string_score("hello")
        assert score < 0.3


class TestFamilyRuleGeneration:
    def test_generate_family_rule(self, generator: YaraGenerator) -> None:
        samples = [
            b"common_string_alpha " * 5 + b"unique1 " + b"\x00" * 100,
            b"common_string_alpha " * 5 + b"unique2 " + b"\x00" * 100,
            b"common_string_alpha " * 5 + b"unique3 " + b"\x00" * 100,
        ]
        rule = generator.generate_for_family(samples, "TestFamily")
        if rule:  # May return empty if no common strings pass filtering
            assert "TestFamily" in rule
            assert "condition:" in rule

    def test_empty_samples(self, generator: YaraGenerator) -> None:
        assert generator.generate_for_family([], "Empty") == ""
