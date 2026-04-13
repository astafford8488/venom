"""YARA rule generator — automated signature creation from malware samples.

Generates YARA rules based on:
    - Unique string patterns
    - Byte sequence signatures
    - PE structure indicators
    - Import table patterns
    - LLM-powered rule generation from descriptions
"""

from __future__ import annotations

import hashlib
import re
import time
from typing import Any

from venom.utils.logging import get_logger

logger = get_logger("yara")


class YaraGenerator:
    """Automated YARA rule generator.

    Creates detection signatures from malware samples using
    string extraction, byte patterns, and PE structure analysis.
    """

    def __init__(self, min_string_length: int = 8, max_strings: int = 20) -> None:
        self.min_string_length = min_string_length
        self.max_strings = max_strings

    def generate(
        self,
        data: bytes,
        static_report: Any = None,
        file_name: str = "unknown",
        rule_name: str | None = None,
    ) -> str:
        """Generate a YARA rule from a malware sample.

        Args:
            data: Raw binary data.
            static_report: Optional StaticReport from static analysis.
            file_name: Original file name.
            rule_name: Custom rule name (auto-generated if None).

        Returns:
            Complete YARA rule as a string.
        """
        sha256 = hashlib.sha256(data).hexdigest()

        if not rule_name:
            # Generate name from file and hash
            safe_name = re.sub(r"[^a-zA-Z0-9]", "_", file_name.split(".")[0])
            rule_name = f"venom_{safe_name}_{sha256[:8]}"

        # Collect strings for the rule
        yara_strings: list[str] = []
        conditions: list[str] = []

        # Add unique suspicious strings
        unique_strings = self._extract_unique_strings(data)
        for i, s in enumerate(unique_strings[:self.max_strings]):
            escaped = s.replace("\\", "\\\\").replace('"', '\\"')
            yara_strings.append(f'        $s{i} = "{escaped}"')

        # Add hex byte patterns (unique sequences)
        hex_patterns = self._extract_hex_patterns(data)
        for i, pattern in enumerate(hex_patterns[:5]):
            yara_strings.append(f"        $hex{i} = {{ {pattern} }}")

        # PE-specific conditions
        if static_report and getattr(static_report, "is_pe", False):
            conditions.append("uint16(0) == 0x5A4D")  # MZ header

            # Section-based conditions
            sections = getattr(static_report, "sections", [])
            for section in sections:
                if section.entropy > 7.2:
                    conditions.append(
                        f'// High entropy section: {section.name} ({section.entropy:.2f})'
                    )

            # Import-based conditions
            suspicious = getattr(static_report, "suspicious_imports", [])
            if suspicious:
                for imp in suspicious[:5]:
                    func = imp.split(":")[-1] if ":" in imp else imp
                    escaped = func.replace("\\", "\\\\").replace('"', '\\"')
                    idx = len(yara_strings)
                    yara_strings.append(f'        $api{idx} = "{escaped}"')

        # Build condition expression
        if yara_strings:
            n_strings = len(yara_strings)
            if n_strings >= 5:
                threshold = max(3, n_strings // 2)
                match_condition = f"{threshold} of ($s*, $hex*, $api*)"
            else:
                match_condition = "any of them"

            if conditions:
                pe_conditions = [c for c in conditions if not c.startswith("//")]
                if pe_conditions:
                    match_condition = f"({' and '.join(pe_conditions)}) and ({match_condition})"
        else:
            match_condition = "filesize > 0"

        # Build rule
        meta_lines = [
            f'        description = "Auto-generated YARA rule for {file_name}"',
            f'        author = "VENOM"',
            f'        date = "{time.strftime("%Y-%m-%d")}"',
            f'        hash = "{sha256}"',
        ]

        if static_report:
            family = ""
            if hasattr(static_report, "file_type"):
                meta_lines.append(f'        filetype = "{static_report.file_type}"')

        rule = f"""rule {rule_name}
{{
    meta:
{chr(10).join(meta_lines)}

    strings:
{chr(10).join(yara_strings) if yara_strings else "        $dummy = {{ 4D 5A }}"}

    condition:
        {match_condition}
}}"""

        logger.info("YARA rule generated", name=rule_name, strings=len(yara_strings))
        return rule

    def _extract_unique_strings(self, data: bytes) -> list[str]:
        """Extract unique, high-value strings for YARA signatures."""
        # Extract ASCII strings
        ascii_strings = re.findall(
            rb"[\x20-\x7E]{" + str(self.min_string_length).encode() + rb",}",
            data[:524288],
        )

        candidates: list[tuple[str, float]] = []

        for raw in ascii_strings:
            s = raw.decode("utf-8", errors="ignore")

            # Skip common/generic strings
            if self._is_generic(s):
                continue

            # Score uniqueness
            score = self._string_score(s)
            if score > 0.3:
                candidates.append((s, score))

        # Sort by score and deduplicate
        candidates.sort(key=lambda x: x[1], reverse=True)

        seen: set[str] = set()
        unique: list[str] = []
        for s, _ in candidates:
            if s not in seen and len(s) <= 200:
                seen.add(s)
                unique.append(s)
                if len(unique) >= self.max_strings:
                    break

        return unique

    def _extract_hex_patterns(self, data: bytes, pattern_len: int = 16) -> list[str]:
        """Extract unique hex byte patterns from binary."""
        patterns: list[str] = []

        if len(data) < pattern_len * 2:
            return patterns

        # Look for patterns near the entry point (if PE)
        offsets = [0x100, 0x200, 0x400]  # Common interesting offsets

        for offset in offsets:
            if offset + pattern_len <= len(data):
                chunk = data[offset:offset + pattern_len]
                # Skip null/padding patterns
                if len(set(chunk)) > 4:
                    hex_str = " ".join(f"{b:02X}" for b in chunk)
                    patterns.append(hex_str)

        return patterns[:5]

    @staticmethod
    def _is_generic(s: str) -> bool:
        """Check if a string is too generic for YARA rules."""
        generic = {
            "This program cannot be run in DOS mode",
            ".text", ".data", ".rdata", ".rsrc", ".reloc",
            "KERNEL32.dll", "USER32.dll", "ADVAPI32.dll",
            "ntdll.dll", "msvcrt.dll", "SHELL32.dll",
            "GetProcAddress", "LoadLibrary", "GetModuleHandle",
            "Rich", "PE", "MZ",
        }
        if s in generic:
            return True
        if len(s) < 6:
            return True
        # All same character
        if len(set(s)) <= 2:
            return True
        return False

    @staticmethod
    def _string_score(s: str) -> float:
        """Score a string's value as a YARA indicator."""
        score = 0.0

        # Longer strings are more specific
        if len(s) > 20:
            score += 0.3
        elif len(s) > 10:
            score += 0.1

        # URLs and paths are valuable
        if re.match(r"https?://", s):
            score += 0.5
        if "\\" in s or "/" in s:
            score += 0.2

        # API names
        if re.match(r"[A-Z][a-z]+[A-Z]", s):
            score += 0.2

        # Registry paths
        if "HKEY_" in s:
            score += 0.4

        # Contains mixed case and special chars (likely meaningful)
        has_upper = any(c.isupper() for c in s)
        has_lower = any(c.islower() for c in s)
        has_special = any(not c.isalnum() for c in s)
        if has_upper and has_lower and has_special:
            score += 0.2

        # Command-like strings
        if any(kw in s.lower() for kw in ["cmd", "powershell", "exec", "shell", "download"]):
            score += 0.3

        return min(score, 1.0)

    async def generate_from_nl(
        self, description: str, model: str = "claude-sonnet-4-20250514"
    ) -> str:
        """Generate a YARA rule from natural language using LLM."""
        import anthropic

        prompt = f"""Generate a valid YARA detection rule for the following threat:

"{description}"

Requirements:
- Valid YARA syntax
- Include: meta (description, author, date), strings, condition
- Use a mix of text strings and hex patterns where appropriate
- Include comments explaining detection logic
- Output ONLY the YARA rule, no explanation

Example format:
rule Example_Malware
{{
    meta:
        description = "Detects Example Malware"
        author = "VENOM"
        date = "2024-01-15"

    strings:
        $s1 = "malicious_string"
        $s2 = {{ 4D 5A 90 00 }}

    condition:
        uint16(0) == 0x5A4D and 2 of ($s*)
}}
"""

        client = anthropic.AsyncAnthropic()
        response = await client.messages.create(
            model=model,
            max_tokens=1024,
            messages=[{"role": "user", "content": prompt}],
            system="You are a malware analysis expert. Generate valid YARA rules.",
        )

        rule_text = response.content[0].text
        # Clean markdown fences
        rule_text = re.sub(r"^```(?:yara)?\n", "", rule_text)
        rule_text = re.sub(r"\n```$", "", rule_text)

        logger.info("LLM YARA rule generated")
        return rule_text

    def generate_for_family(
        self,
        samples: list[bytes],
        family_name: str,
    ) -> str:
        """Generate a YARA rule for a malware family from multiple samples.

        Finds common strings/patterns across all samples.
        """
        # Extract strings from each sample
        sample_strings: list[set[str]] = []
        for data in samples:
            strings = set(self._extract_unique_strings(data))
            sample_strings.append(strings)

        # Find strings common to majority of samples
        if not sample_strings:
            return ""

        threshold = max(1, len(samples) // 2)
        string_counts: dict[str, int] = {}
        for ss in sample_strings:
            for s in ss:
                string_counts[s] = string_counts.get(s, 0) + 1

        common = [s for s, count in string_counts.items() if count >= threshold]
        common.sort(key=lambda s: string_counts[s], reverse=True)

        # Build family rule
        safe_name = re.sub(r"[^a-zA-Z0-9]", "_", family_name)
        rule_name = f"venom_family_{safe_name}"

        string_lines = []
        for i, s in enumerate(common[:self.max_strings]):
            escaped = s.replace("\\", "\\\\").replace('"', '\\"')
            string_lines.append(f'        $s{i} = "{escaped}"')

        if not string_lines:
            return ""

        n = len(string_lines)
        match_count = max(2, n // 2)

        rule = f"""rule {rule_name}
{{
    meta:
        description = "Detects {family_name} malware family"
        author = "VENOM"
        date = "{time.strftime('%Y-%m-%d')}"
        samples = "{len(samples)}"

    strings:
{chr(10).join(string_lines)}

    condition:
        {match_count} of them
}}"""

        return rule
