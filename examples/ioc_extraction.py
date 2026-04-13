"""Example: IOC extraction and threat intelligence enrichment.

Demonstrates:
    - Extracting IOCs from a binary sample
    - Enriching IOCs with threat intelligence
    - Performing hash lookups
"""

import asyncio
import hashlib
from venom.static.analyzer import StaticAnalyzer
from venom.intelligence.lookup import ThreatIntelClient


async def main() -> None:
    analyzer = StaticAnalyzer()
    intel = ThreatIntelClient()

    # Simulated binary with embedded IOCs
    sample = (
        b"MZ" + b"\x00" * 50 +
        b"http://c2-server.evil.xyz/beacon\x00"
        b"http://backup-c2.malware.top/check\x00"
        b"203.0.113.50\x00"
        b"198.51.100.25\x00"
        b"attacker@darkweb.onion\x00"
        b"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Backdoor\x00"
        b"13w7T9M6AKdXcxST3qZvD1S2h7Gc9ypQHw\x00"  # Bitcoin address
        b"\x00" * 200
    )

    print("=" * 70)
    print("  VENOM IOC Extraction & Intelligence Demo")
    print("=" * 70)

    # Extract IOCs
    iocs = analyzer.extract_iocs(sample)
    print(f"\n  Extracted {len(iocs)} IOCs:\n")

    for ioc in iocs:
        icon = {
            "url": "🌐", "ip": "📡", "domain": "🔗",
            "email": "📧", "registry": "📝", "bitcoin": "₿",
        }.get(ioc["type"], "📌")
        print(f"    {icon} [{ioc['type']:<10}] {ioc['value']}")

    # Enrich IOCs with threat intelligence
    print(f"\n  Enriching IOCs with threat intelligence...\n")
    enriched = await intel.enrich_iocs(iocs)

    for ioc in enriched:
        reputation = ioc.get("reputation", "unknown")
        color = "🔴" if reputation == "suspicious" else "🟡" if reputation == "private" else "⚪"
        print(f"    {color} [{ioc['type']:<10}] {ioc['value']:<40} reputation={reputation}")

    # Hash lookup
    sample_hash = hashlib.sha256(sample).hexdigest()
    print(f"\n  Hash Lookup: {sample_hash[:32]}...")
    result = await intel.lookup(sample_hash)
    print(f"    Malicious: {result['malicious']}")
    print(f"    Risk Score: {result['risk_score']}/10")
    print(f"    Sources: {', '.join(result['sources']) or 'None'}")

    # Look up known EICAR hash
    eicar_hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    print(f"\n  EICAR Test File Lookup: {eicar_hash[:32]}...")
    eicar_result = await intel.lookup(eicar_hash)
    print(f"    Malicious: {eicar_result['malicious']}")
    print(f"    Tags: {', '.join(eicar_result['tags'])}")


if __name__ == "__main__":
    asyncio.run(main())
