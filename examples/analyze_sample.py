"""Example: Full malware analysis pipeline.

Demonstrates:
    - Creating a test PE file
    - Running the complete VENOM analysis pipeline
    - Reviewing the analysis report and verdict
"""

import asyncio
import struct
from venom.engine import VenomEngine


def create_test_sample() -> bytes:
    """Create a simulated suspicious PE file for testing."""
    # DOS header
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)

    # PE signature + COFF header
    pe = bytearray(24)
    pe[0:4] = b"PE\x00\x00"
    struct.pack_into("<H", pe, 4, 0x14C)  # x86
    struct.pack_into("<H", pe, 6, 1)
    struct.pack_into("<H", pe, 20, 96)

    # Optional header
    opt = bytearray(96)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<I", opt, 28, 0x400000)

    # Section header
    section = bytearray(40)
    section[0:5] = b".text"
    struct.pack_into("<I", section, 8, 0x2000)
    struct.pack_into("<I", section, 12, 0x1000)
    struct.pack_into("<I", section, 16, 2048)
    struct.pack_into("<I", section, 20, 224)
    struct.pack_into("<I", section, 36, 0xE0000020)

    # Simulated malicious content
    content = bytearray(2048)
    # Embed suspicious strings
    strings = [
        b"http://malicious-c2.evil.xyz/beacon",
        b"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        b"cmd.exe /c powershell -enc ZQBjAGgAbw==",
        b"VirtualAllocEx",
        b"WriteProcessMemory",
        b"CreateRemoteThread",
        b"mimikatz.exe",
        b"203.0.113.50",
        b"attacker@evil.com",
    ]
    offset = 0
    for s in strings:
        content[offset:offset + len(s)] = s
        offset += len(s) + 2

    return bytes(dos) + bytes(pe) + bytes(opt) + bytes(section) + bytes(content)


async def main() -> None:
    engine = VenomEngine()

    # Create test sample
    sample = create_test_sample()

    print("=" * 70)
    print("  VENOM Malware Analysis Demo")
    print("=" * 70)
    print(f"\n  Analyzing {len(sample):,} byte sample...\n")

    # Run full pipeline
    report = await engine.analyze(
        file_bytes=sample,
        file_name="suspicious_payload.exe",
    )

    # Print report
    print(report.summary())

    # Print IOCs
    if report.iocs:
        print("\nExtracted IOCs:")
        for ioc in report.iocs:
            print(f"  [{ioc['type']}] {ioc['value']}")

    # Print behavioral analysis
    if report.behavioral.get("matches"):
        print(f"\nBehavioral Matches ({report.behavioral['match_count']}):")
        for match in report.behavioral["matches"]:
            print(f"  [{match['severity']}/10] {match['name']}")
            print(f"           MITRE: {', '.join(match['mitre'])}")

    # Print YARA rule
    if report.yara_rule:
        print("\n" + "=" * 70)
        print("  Generated YARA Rule:")
        print("=" * 70)
        print(report.yara_rule)


if __name__ == "__main__":
    asyncio.run(main())
