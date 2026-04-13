"""Behavioral malware analyzer — API call sequence and system modification analysis.

Analyzes malware behavior through:
    - Imported API call sequence patterns (static approximation)
    - System modification indicators (file, registry, network, process)
    - MITRE ATT&CK technique mapping from behavioral indicators
    - Behavioral similarity scoring against known malware patterns
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from venom.utils.logging import get_logger

logger = get_logger("behavioral")


# Behavioral indicators mapped to MITRE ATT&CK techniques
BEHAVIORAL_SIGNATURES: list[dict[str, Any]] = [
    {
        "id": "behav-inject-001",
        "name": "Process Injection via Remote Thread",
        "indicators": {
            "imports": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
            "require_all": True,
        },
        "mitre": ["T1055.001"],
        "severity": 8,
        "tags": ["injection", "evasion"],
    },
    {
        "id": "behav-inject-002",
        "name": "APC Queue Injection",
        "indicators": {
            "imports": ["QueueUserAPC", "NtTestAlert"],
            "require_all": False,
        },
        "mitre": ["T1055.004"],
        "severity": 8,
        "tags": ["injection", "evasion"],
    },
    {
        "id": "behav-hook-001",
        "name": "API Hooking via SetWindowsHookEx",
        "indicators": {
            "imports": ["SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW"],
            "require_all": False,
        },
        "mitre": ["T1056.004"],
        "severity": 7,
        "tags": ["hooking", "keylogging"],
    },
    {
        "id": "behav-persist-001",
        "name": "Registry Persistence",
        "indicators": {
            "imports": ["RegSetValueEx", "RegSetValueExA", "RegSetValueExW", "RegCreateKeyEx"],
            "strings": ["CurrentVersion\\\\Run", "Startup"],
            "require_all": False,
        },
        "mitre": ["T1547.001"],
        "severity": 7,
        "tags": ["persistence", "registry"],
    },
    {
        "id": "behav-persist-002",
        "name": "Service Creation for Persistence",
        "indicators": {
            "imports": ["CreateService", "CreateServiceA", "CreateServiceW", "OpenSCManager"],
            "require_all": False,
        },
        "mitre": ["T1543.003"],
        "severity": 7,
        "tags": ["persistence", "service"],
    },
    {
        "id": "behav-cred-001",
        "name": "Credential Access via Token Manipulation",
        "indicators": {
            "imports": ["OpenProcessToken", "AdjustTokenPrivileges", "ImpersonateLoggedOnUser"],
            "require_all": False,
        },
        "mitre": ["T1134"],
        "severity": 8,
        "tags": ["credential", "privilege"],
    },
    {
        "id": "behav-net-001",
        "name": "Network Communication",
        "indicators": {
            "imports": ["InternetOpen", "InternetOpenUrl", "HttpOpenRequest", "URLDownloadToFile"],
            "require_all": False,
        },
        "mitre": ["T1071.001"],
        "severity": 5,
        "tags": ["network", "c2"],
    },
    {
        "id": "behav-net-002",
        "name": "Raw Socket Communication",
        "indicators": {
            "imports": ["WSAStartup", "socket", "connect", "send", "recv"],
            "require_all": False,
        },
        "mitre": ["T1095"],
        "severity": 6,
        "tags": ["network", "raw-socket"],
    },
    {
        "id": "behav-crypto-001",
        "name": "Cryptographic Operations",
        "indicators": {
            "imports": ["CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptDeriveKey"],
            "require_all": False,
        },
        "mitre": ["T1486"],
        "severity": 6,
        "tags": ["crypto", "ransomware"],
    },
    {
        "id": "behav-evasion-001",
        "name": "Anti-Debug Techniques",
        "indicators": {
            "imports": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                       "NtQueryInformationProcess"],
            "require_all": False,
        },
        "mitre": ["T1622"],
        "severity": 6,
        "tags": ["anti-debug", "evasion"],
    },
    {
        "id": "behav-evasion-002",
        "name": "Timing-Based Anti-Analysis",
        "indicators": {
            "imports": ["GetTickCount", "QueryPerformanceCounter", "Sleep"],
            "strings": ["vmware", "virtualbox", "sandbox", "qemu"],
            "require_all": False,
        },
        "mitre": ["T1497"],
        "severity": 5,
        "tags": ["anti-vm", "evasion"],
    },
    {
        "id": "behav-keylog-001",
        "name": "Keylogging Capability",
        "indicators": {
            "imports": ["GetAsyncKeyState", "GetKeyState"],
            "require_all": False,
        },
        "mitre": ["T1056.001"],
        "severity": 8,
        "tags": ["keylogging", "spyware"],
    },
    {
        "id": "behav-exec-001",
        "name": "Process Execution",
        "indicators": {
            "imports": ["CreateProcess", "CreateProcessA", "CreateProcessW",
                       "ShellExecute", "ShellExecuteA", "ShellExecuteW", "WinExec"],
            "require_all": False,
        },
        "mitre": ["T1059"],
        "severity": 4,
        "tags": ["execution"],
    },
    {
        "id": "behav-file-001",
        "name": "File System Manipulation",
        "indicators": {
            "imports": ["DeleteFileA", "DeleteFileW", "MoveFileA", "MoveFileW"],
            "require_all": False,
        },
        "mitre": ["T1070.004"],
        "severity": 5,
        "tags": ["file", "cleanup"],
    },
    {
        "id": "behav-screen-001",
        "name": "Screen Capture Capability",
        "indicators": {
            "imports": ["BitBlt", "GetDC", "CreateCompatibleBitmap", "GetDesktopWindow"],
            "require_all": False,
        },
        "mitre": ["T1113"],
        "severity": 7,
        "tags": ["surveillance", "screenshot"],
    },
]


@dataclass
class BehavioralMatch:
    """A matched behavioral signature."""

    signature_id: str
    name: str
    severity: int
    mitre_techniques: list[str]
    tags: list[str]
    matched_imports: list[str]
    matched_strings: list[str]
    confidence: float


class BehavioralAnalyzer:
    """Behavioral malware analysis engine.

    Analyzes import tables and embedded strings to identify
    malware capabilities and map to MITRE ATT&CK techniques.
    """

    def __init__(self) -> None:
        self._signatures = BEHAVIORAL_SIGNATURES

    def analyze(
        self,
        data: bytes,
        static_report: Any = None,
    ) -> dict[str, Any]:
        """Analyze behavioral indicators from static artifacts.

        Args:
            data: Raw binary data.
            static_report: Optional StaticReport from static analysis.

        Returns:
            Behavioral analysis report dict.
        """
        # Collect imports and strings
        imports = set()
        strings_lower: set[str] = set()

        if static_report:
            for imp in getattr(static_report, "imports", []):
                imports.add(imp.function)
            for s in getattr(static_report, "suspicious_strings", []):
                strings_lower.add(s.lower())

        # If no static report, extract directly
        if not imports:
            imports = self._extract_import_names(data)
        if not strings_lower:
            strings_lower = self._extract_string_set(data)

        # Match behavioral signatures
        matches: list[BehavioralMatch] = []
        for sig in self._signatures:
            match = self._match_signature(sig, imports, strings_lower)
            if match:
                matches.append(match)

        # Aggregate results
        all_techniques: list[str] = []
        all_tags: list[str] = []
        total_severity = 0

        for m in matches:
            all_techniques.extend(m.mitre_techniques)
            all_tags.extend(m.tags)
            total_severity += m.severity

        # Compute risk score (0-10)
        if matches:
            avg_severity = total_severity / len(matches)
            coverage_factor = min(len(matches) / 5, 1.0)
            risk_score = min(avg_severity * (0.5 + 0.5 * coverage_factor), 10.0)
        else:
            risk_score = 0.0

        report = {
            "matches": [
                {
                    "id": m.signature_id,
                    "name": m.name,
                    "severity": m.severity,
                    "mitre": m.mitre_techniques,
                    "tags": m.tags,
                    "confidence": m.confidence,
                    "imports": m.matched_imports,
                }
                for m in matches
            ],
            "match_count": len(matches),
            "risk_score": risk_score,
            "mitre_techniques": list(set(all_techniques)),
            "tags": list(set(all_tags)),
            "capabilities": self._summarize_capabilities(matches),
        }

        logger.info(
            "Behavioral analysis complete",
            matches=len(matches),
            risk=f"{risk_score:.1f}",
        )

        return report

    def _match_signature(
        self,
        sig: dict[str, Any],
        imports: set[str],
        strings: set[str],
    ) -> BehavioralMatch | None:
        """Match a single behavioral signature."""
        indicators = sig.get("indicators", {})
        sig_imports = indicators.get("imports", [])
        sig_strings = indicators.get("strings", [])
        require_all = indicators.get("require_all", False)

        # Check import matches
        matched_imports = [imp for imp in sig_imports if imp in imports]

        # Check string matches
        matched_strings = []
        for pattern in sig_strings:
            for s in strings:
                if re.search(pattern, s, re.IGNORECASE):
                    matched_strings.append(pattern)
                    break

        total_indicators = len(sig_imports) + len(sig_strings)
        total_matched = len(matched_imports) + len(matched_strings)

        if total_indicators == 0:
            return None

        if require_all:
            if total_matched < total_indicators:
                return None
            confidence = 1.0
        else:
            if total_matched == 0:
                return None
            confidence = total_matched / total_indicators

        # Minimum threshold
        if confidence < 0.3 and len(matched_imports) < 2:
            return None

        return BehavioralMatch(
            signature_id=sig["id"],
            name=sig["name"],
            severity=sig["severity"],
            mitre_techniques=sig.get("mitre", []),
            tags=sig.get("tags", []),
            matched_imports=matched_imports,
            matched_strings=matched_strings,
            confidence=confidence,
        )

    @staticmethod
    def _extract_import_names(data: bytes) -> set[str]:
        """Extract function names from binary (simplified)."""
        names: set[str] = set()
        # Look for common API name patterns in binary
        for match in re.finditer(rb"[A-Z][a-zA-Z]+(?:A|W|Ex)?\x00", data[:524288]):
            name = match.group()[:-1].decode("utf-8", errors="ignore")
            if 4 <= len(name) <= 50:
                names.add(name)
        return names

    @staticmethod
    def _extract_string_set(data: bytes) -> set[str]:
        """Extract printable strings from binary."""
        strings: set[str] = set()
        for match in re.finditer(rb"[\x20-\x7E]{6,}", data[:524288]):
            strings.add(match.group().decode("utf-8", errors="ignore").lower())
        return strings

    @staticmethod
    def _summarize_capabilities(matches: list[BehavioralMatch]) -> list[str]:
        """Summarize detected capabilities from behavioral matches."""
        capabilities = set()
        tag_to_capability = {
            "injection": "Process Injection",
            "hooking": "API Hooking",
            "keylogging": "Keystroke Logging",
            "persistence": "System Persistence",
            "credential": "Credential Theft",
            "network": "Network Communication",
            "c2": "Command & Control",
            "crypto": "Cryptographic Operations",
            "anti-debug": "Anti-Debug",
            "anti-vm": "Anti-VM/Sandbox",
            "evasion": "Detection Evasion",
            "surveillance": "Surveillance",
            "execution": "Process Execution",
            "file": "File Manipulation",
            "service": "Service Manipulation",
            "screenshot": "Screen Capture",
            "ransomware": "Ransomware Behavior",
            "privilege": "Privilege Escalation",
        }
        for m in matches:
            for tag in m.tags:
                if tag in tag_to_capability:
                    capabilities.add(tag_to_capability[tag])
        return sorted(capabilities)
