"""Static malware analyzer — PE parsing, entropy analysis, string extraction.

Capabilities:
    - PE header parsing (sections, imports, exports, resources)
    - Shannon entropy analysis (packing/encryption detection)
    - Suspicious string extraction (URLs, IPs, registry keys, commands)
    - Import table analysis (suspicious API call detection)
    - IOC extraction (IPs, domains, URLs, emails, hashes)
    - Feature vector extraction for ML classification
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from dataclasses import dataclass, field
from typing import Any

from venom.utils.logging import get_logger

logger = get_logger("static")


# Suspicious Windows API calls by category
SUSPICIOUS_APIS: dict[str, list[str]] = {
    "process_injection": [
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC",
        "SetWindowsHookEx", "NtMapViewOfSection",
    ],
    "process_manipulation": [
        "OpenProcess", "TerminateProcess", "CreateProcess",
        "CreateProcessA", "CreateProcessW", "ShellExecute",
        "ShellExecuteA", "ShellExecuteW", "WinExec",
    ],
    "file_operations": [
        "DeleteFileA", "DeleteFileW", "MoveFileA", "MoveFileW",
        "CopyFileA", "CopyFileW", "CreateFileA", "CreateFileW",
    ],
    "registry": [
        "RegSetValueEx", "RegCreateKeyEx", "RegDeleteKey",
        "RegOpenKeyEx", "RegSetValueExA", "RegSetValueExW",
    ],
    "network": [
        "InternetOpen", "InternetOpenUrl", "HttpOpenRequest",
        "HttpSendRequest", "URLDownloadToFile", "WSAStartup",
        "connect", "send", "recv", "socket", "bind", "listen",
        "InternetOpenA", "InternetOpenW",
    ],
    "crypto": [
        "CryptEncrypt", "CryptDecrypt", "CryptCreateHash",
        "CryptDeriveKey", "CryptGenKey", "CryptAcquireContext",
    ],
    "anti_debug": [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess", "OutputDebugString",
        "GetTickCount", "QueryPerformanceCounter",
    ],
    "privilege": [
        "AdjustTokenPrivileges", "OpenProcessToken",
        "LookupPrivilegeValue", "ImpersonateLoggedOnUser",
    ],
    "service": [
        "CreateService", "OpenSCManager", "StartService",
        "ControlService", "DeleteService",
    ],
    "keylogging": [
        "GetAsyncKeyState", "GetKeyState", "SetWindowsHookExA",
        "GetForegroundWindow", "GetWindowText",
    ],
}


@dataclass
class PESection:
    """Parsed PE section information."""

    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    entropy: float
    characteristics: int


@dataclass
class ImportEntry:
    """Imported function entry."""

    dll: str
    function: str
    suspicious: bool = False
    category: str = ""


@dataclass
class StaticReport:
    """Results from static analysis."""

    file_name: str = ""
    file_size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    ssdeep: str = ""
    file_type: str = ""
    entropy: float = 0.0
    is_pe: bool = False
    is_packed: bool = False

    # PE-specific
    machine: str = ""
    compile_time: str = ""
    entry_point: int = 0
    image_base: int = 0
    subsystem: str = ""
    sections: list[PESection] = field(default_factory=list)
    imports: list[ImportEntry] = field(default_factory=list)
    imported_dlls: list[str] = field(default_factory=list)
    import_count: int = 0
    export_count: int = 0

    # Extracted artifacts
    suspicious_strings: list[str] = field(default_factory=list)
    suspicious_imports: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    ip_addresses: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    registry_keys: list[str] = field(default_factory=list)
    embedded_pe: bool = False

    # Risk indicators
    risk_indicators: list[str] = field(default_factory=list)


class StaticAnalyzer:
    """Static malware analysis engine.

    Performs PE parsing, entropy analysis, string extraction,
    and feature extraction for ML classifiers.
    """

    def __init__(self) -> None:
        self._api_categories: dict[str, str] = {}
        for cat, apis in SUSPICIOUS_APIS.items():
            for api in apis:
                self._api_categories[api.lower()] = cat

    def analyze(self, data: bytes, file_name: str = "unknown") -> StaticReport:
        """Perform full static analysis on a binary sample."""
        report = StaticReport(
            file_name=file_name,
            file_size=len(data),
            md5=hashlib.md5(data).hexdigest(),
            sha1=hashlib.sha1(data).hexdigest(),
            sha256=hashlib.sha256(data).hexdigest(),
            entropy=self._entropy(data),
        )

        # Detect file type
        report.file_type = self._detect_type(data)
        report.is_pe = data[:2] == b"MZ" if len(data) >= 2 else False
        report.is_packed = report.entropy > 7.0

        if report.is_packed:
            report.risk_indicators.append("High entropy suggests packing/encryption")

        # PE-specific analysis
        if report.is_pe:
            self._parse_pe(data, report)

        # String extraction
        self._extract_strings(data, report)

        # Check for embedded PE
        if data.count(b"MZ") > 1:
            report.embedded_pe = True
            report.risk_indicators.append("Contains embedded PE file")

        logger.info(
            "Static analysis complete",
            file=file_name,
            size=report.file_size,
            entropy=f"{report.entropy:.2f}",
            pe=report.is_pe,
        )

        return report

    def extract_features(self, data: bytes) -> dict[str, float]:
        """Extract numerical feature vector for ML classification."""
        features: dict[str, float] = {}

        # File-level features
        features["file_size"] = float(len(data))
        features["entropy"] = self._entropy(data)

        # Byte histogram (256 features)
        histogram = [0] * 256
        for byte in data[:65536]:  # First 64KB
            histogram[byte] += 1
        total = sum(histogram)
        if total > 0:
            for i in range(256):
                features[f"byte_{i:03d}"] = histogram[i] / total

        # Header features
        features["has_mz"] = 1.0 if data[:2] == b"MZ" else 0.0

        if data[:2] == b"MZ" and len(data) > 64:
            try:
                pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
                if pe_offset < len(data) - 4 and data[pe_offset:pe_offset + 4] == b"PE\x00\x00":
                    features["has_pe"] = 1.0

                    # Machine type
                    if pe_offset + 6 <= len(data):
                        machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
                        features["machine_x86"] = 1.0 if machine == 0x14C else 0.0
                        features["machine_x64"] = 1.0 if machine == 0x8664 else 0.0

                    # Number of sections
                    if pe_offset + 8 <= len(data):
                        n_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
                        features["num_sections"] = float(n_sections)

                    # Optional header size
                    if pe_offset + 22 <= len(data):
                        opt_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
                        features["optional_header_size"] = float(opt_size)
                else:
                    features["has_pe"] = 0.0
            except (struct.error, IndexError):
                features["has_pe"] = 0.0

        # String-based features
        printable = sum(1 for b in data[:65536] if 32 <= b <= 126)
        features["printable_ratio"] = printable / min(len(data), 65536) if data else 0.0

        # Suspicious pattern counts
        content = data[:262144]  # First 256KB
        features["url_count"] = float(len(re.findall(rb"https?://", content)))
        features["ip_count"] = float(len(re.findall(rb"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", content)))
        features["registry_count"] = float(len(re.findall(rb"HKEY_", content, re.IGNORECASE)))
        features["mz_count"] = float(content.count(b"MZ"))

        # Section entropy features (from parsed PE)
        try:
            import pefile
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories()

            section_entropies = [s.get_entropy() for s in pe.sections]
            features["max_section_entropy"] = max(section_entropies) if section_entropies else 0.0
            features["min_section_entropy"] = min(section_entropies) if section_entropies else 0.0
            features["avg_section_entropy"] = (
                sum(section_entropies) / len(section_entropies)
                if section_entropies else 0.0
            )

            # Import features
            import_count = 0
            suspicious_import_count = 0
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        import_count += 1
                        if imp.name:
                            name = imp.name.decode("utf-8", errors="ignore").lower()
                            if name in self._api_categories:
                                suspicious_import_count += 1

            features["import_count"] = float(import_count)
            features["suspicious_import_count"] = float(suspicious_import_count)
            features["suspicious_import_ratio"] = (
                suspicious_import_count / import_count if import_count > 0 else 0.0
            )

            pe.close()
        except Exception:
            pass

        return features

    def extract_iocs(self, data: bytes) -> list[dict[str, str]]:
        """Extract Indicators of Compromise from binary data."""
        iocs: list[dict[str, str]] = []
        text = data[:1048576]  # First 1MB

        # URLs
        for match in re.finditer(rb"https?://[^\s\x00\"'<>]{5,200}", text):
            url = match.group().decode("utf-8", errors="ignore")
            iocs.append({"type": "url", "value": url})

        # IP addresses (excluding common private/localhost)
        for match in re.finditer(rb"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", text):
            ip = match.group().decode()
            if not ip.startswith(("0.", "127.", "255.")):
                parts = ip.split(".")
                if all(0 <= int(p) <= 255 for p in parts):
                    iocs.append({"type": "ip", "value": ip})

        # Domains
        for match in re.finditer(
            rb"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)"
            rb"{1,3}(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|tk)\b",
            text,
        ):
            domain = match.group().decode("utf-8", errors="ignore")
            iocs.append({"type": "domain", "value": domain})

        # Email addresses
        for match in re.finditer(
            rb"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text
        ):
            email = match.group().decode("utf-8", errors="ignore")
            iocs.append({"type": "email", "value": email})

        # Bitcoin addresses
        for match in re.finditer(rb"[13][a-km-zA-HJ-NP-Z1-9]{25,34}", text):
            iocs.append({"type": "bitcoin", "value": match.group().decode()})

        # Registry paths
        for match in re.finditer(
            rb"HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT)\\[^\s\x00]{5,200}",
            text,
        ):
            iocs.append({"type": "registry", "value": match.group().decode("utf-8", errors="ignore")})

        # Deduplicate
        seen: set[str] = set()
        unique: list[dict[str, str]] = []
        for ioc in iocs:
            key = f"{ioc['type']}:{ioc['value']}"
            if key not in seen:
                seen.add(key)
                unique.append(ioc)

        return unique

    def _parse_pe(self, data: bytes, report: StaticReport) -> None:
        """Parse PE headers and populate report."""
        try:
            import pefile

            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories()

            # Machine type
            machine_map = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0xAA64: "ARM64"}
            report.machine = machine_map.get(pe.FILE_HEADER.Machine, f"0x{pe.FILE_HEADER.Machine:X}")

            # Timestamps
            import datetime
            ts = pe.FILE_HEADER.TimeDateStamp
            try:
                dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
                report.compile_time = dt.isoformat()
                # Future compile time is suspicious
                if dt > datetime.datetime.now(datetime.timezone.utc):
                    report.risk_indicators.append("Future compile timestamp (possible tampering)")
            except (OSError, ValueError):
                report.compile_time = f"Invalid ({ts})"

            report.entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            report.image_base = pe.OPTIONAL_HEADER.ImageBase

            # Subsystem
            subsys_map = {1: "Native", 2: "GUI", 3: "Console", 7: "POSIX"}
            report.subsystem = subsys_map.get(pe.OPTIONAL_HEADER.Subsystem, "Unknown")

            # Sections
            for section in pe.sections:
                name = section.Name.decode("utf-8", errors="ignore").rstrip("\x00")
                entropy = section.get_entropy()
                report.sections.append(PESection(
                    name=name,
                    virtual_size=section.Misc_VirtualSize,
                    virtual_address=section.VirtualAddress,
                    raw_size=section.SizeOfRawData,
                    entropy=entropy,
                    characteristics=section.Characteristics,
                ))

                # High entropy section
                if entropy > 7.2:
                    report.risk_indicators.append(
                        f"Section '{name}' has high entropy ({entropy:.2f})"
                    )

                # Executable + writable section
                if section.Characteristics & 0xE0000000 == 0xE0000000:
                    report.risk_indicators.append(
                        f"Section '{name}' is readable+writable+executable"
                    )

            # Imports
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode("utf-8", errors="ignore")
                    report.imported_dlls.append(dll_name)

                    for imp in entry.imports:
                        if imp.name:
                            func_name = imp.name.decode("utf-8", errors="ignore")
                            is_suspicious = func_name.lower() in self._api_categories
                            category = self._api_categories.get(func_name.lower(), "")

                            report.imports.append(ImportEntry(
                                dll=dll_name,
                                function=func_name,
                                suspicious=is_suspicious,
                                category=category,
                            ))

                            if is_suspicious:
                                report.suspicious_imports.append(f"{dll_name}:{func_name}")
                                report.import_count += 1

                report.import_count = sum(
                    len(e.imports) for e in pe.DIRECTORY_ENTRY_IMPORT
                )

            # Exports
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                report.export_count = len(pe.DIRECTORY_ENTRY_EXPORT.symbols)

            pe.close()

        except ImportError:
            logger.warning("pefile not available, skipping PE analysis")
            self._parse_pe_manual(data, report)
        except Exception as e:
            logger.warning("PE parsing error", error=str(e))
            self._parse_pe_manual(data, report)

    def _parse_pe_manual(self, data: bytes, report: StaticReport) -> None:
        """Minimal PE parsing without pefile library."""
        if len(data) < 64:
            return

        try:
            pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
            if pe_offset >= len(data) - 4:
                return
            if data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
                return

            machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
            machine_map = {0x14C: "x86", 0x8664: "x64"}
            report.machine = machine_map.get(machine, f"0x{machine:X}")

            n_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]

            # Parse section headers
            opt_header_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
            section_offset = pe_offset + 24 + opt_header_size

            for i in range(min(n_sections, 20)):
                off = section_offset + i * 40
                if off + 40 > len(data):
                    break
                name = data[off:off + 8].decode("utf-8", errors="ignore").rstrip("\x00")
                vsize = struct.unpack_from("<I", data, off + 8)[0]
                vaddr = struct.unpack_from("<I", data, off + 12)[0]
                rsize = struct.unpack_from("<I", data, off + 16)[0]
                raddr = struct.unpack_from("<I", data, off + 20)[0]
                chars = struct.unpack_from("<I", data, off + 36)[0]

                # Calculate section entropy
                section_data = data[raddr:raddr + rsize] if raddr + rsize <= len(data) else b""
                section_entropy = self._entropy(section_data) if section_data else 0.0

                report.sections.append(PESection(
                    name=name,
                    virtual_size=vsize,
                    virtual_address=vaddr,
                    raw_size=rsize,
                    entropy=section_entropy,
                    characteristics=chars,
                ))

        except (struct.error, IndexError):
            pass

    def _extract_strings(self, data: bytes, report: StaticReport) -> None:
        """Extract suspicious strings from binary data."""
        # ASCII strings (min 6 chars)
        ascii_strings = re.findall(rb"[\x20-\x7E]{6,}", data[:524288])
        # Unicode strings
        unicode_strings = re.findall(
            rb"(?:[\x20-\x7E]\x00){6,}", data[:524288]
        )

        all_strings = [s.decode("utf-8", errors="ignore") for s in ascii_strings]
        all_strings += [
            s.decode("utf-16-le", errors="ignore") for s in unicode_strings
        ]

        # Suspicious patterns
        suspicious_patterns = [
            (r"https?://\S+", "url"),
            (r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "ip_address"),
            (r"HKEY_(LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT)", "registry"),
            (r"cmd\.exe|powershell\.exe|wscript\.exe|cscript\.exe", "shell"),
            (r"CreateRemoteThread|VirtualAllocEx|WriteProcessMemory", "injection"),
            (r"password|passwd|credential|token|secret|apikey", "credential"),
            (r"\\\\[^\s\\]+\\[^\s]+", "unc_path"),
            (r"bitcoin|wallet|ransom|decrypt|encrypt", "crypto"),
            (r"keylog|screenshot|webcam|microphone", "surveillance"),
            (r"sandbox|vmware|virtualbox|qemu|debug", "anti_analysis"),
        ]

        for s in all_strings:
            for pattern, category in suspicious_patterns:
                if re.search(pattern, s, re.IGNORECASE):
                    report.suspicious_strings.append(f"[{category}] {s[:200]}")
                    break

            # Collect specific IOC types
            for url_match in re.finditer(r"https?://\S+", s):
                report.urls.append(url_match.group())
            for ip_match in re.finditer(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", s):
                report.ip_addresses.append(ip_match.group())
            for reg_match in re.finditer(r"HKEY_\w+\\[^\s]+", s):
                report.registry_keys.append(reg_match.group())

    @staticmethod
    def _entropy(data: bytes) -> float:
        """Calculate Shannon entropy of binary data."""
        if not data:
            return 0.0
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        length = len(data)
        return -sum(
            (count / length) * math.log2(count / length)
            for count in freq
            if count > 0
        )

    @staticmethod
    def _detect_type(data: bytes) -> str:
        """Detect file type from magic bytes."""
        if len(data) < 4:
            return "unknown"
        signatures = {
            b"MZ": "PE Executable",
            b"\x7fELF": "ELF Executable",
            b"PK\x03\x04": "ZIP Archive",
            b"\xd0\xcf\x11\xe0": "OLE Document",
            b"Rar!": "RAR Archive",
            b"%PDF": "PDF Document",
            b"\x89PNG": "PNG Image",
            b"\xff\xd8\xff": "JPEG Image",
        }
        for sig, file_type in signatures.items():
            if data[:len(sig)] == sig:
                return file_type
        return "unknown"
