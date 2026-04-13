"""Tests for threat intelligence client."""

import pytest
from venom.intelligence.lookup import ThreatIntelClient, KNOWN_HASHES


@pytest.fixture
def client() -> ThreatIntelClient:
    return ThreatIntelClient()


class TestLocalLookup:
    @pytest.mark.asyncio
    async def test_known_eicar_hash(self, client: ThreatIntelClient) -> None:
        eicar_hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        result = await client.lookup(eicar_hash)
        assert result["malicious"] is True
        assert "eicar" in result["tags"]

    @pytest.mark.asyncio
    async def test_empty_file_hash(self, client: ThreatIntelClient) -> None:
        empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        result = await client.lookup(empty_hash)
        assert result["malicious"] is False

    @pytest.mark.asyncio
    async def test_unknown_hash(self, client: ThreatIntelClient) -> None:
        result = await client.lookup("a" * 64)
        assert result["malicious"] is False
        assert result["risk_score"] == 0.0


class TestRecordManagement:
    def test_add_record(self, client: ThreatIntelClient) -> None:
        client.add_record("deadbeef" * 8, {
            "malicious": True,
            "family": "TestMalware",
            "tags": ["test"],
            "risk": 8.0,
        })
        # Should find in local DB now
        local = client._lookup_local("deadbeef" * 8)
        assert local is not None
        assert local["malicious"] is True

    @pytest.mark.asyncio
    async def test_cache_hit(self, client: ThreatIntelClient) -> None:
        test_hash = "b" * 64
        # First lookup
        result1 = await client.lookup(test_hash)
        # Second should hit cache
        result2 = await client.lookup(test_hash)
        assert result1 == result2


class TestReputation:
    def test_suspicious_tld(self) -> None:
        assert ThreatIntelClient._check_domain_reputation("evil.xyz") == "suspicious"
        assert ThreatIntelClient._check_domain_reputation("evil.tk") == "suspicious"

    def test_normal_tld(self) -> None:
        assert ThreatIntelClient._check_domain_reputation("google.com") == "unknown"

    def test_private_ip(self) -> None:
        assert ThreatIntelClient._check_ip_reputation("192.168.1.1") == "private"
        assert ThreatIntelClient._check_ip_reputation("10.0.0.1") == "private"

    def test_public_ip(self) -> None:
        assert ThreatIntelClient._check_ip_reputation("8.8.8.8") == "unknown"


class TestIOCEnrichment:
    @pytest.mark.asyncio
    async def test_enrich_iocs(self, client: ThreatIntelClient) -> None:
        iocs = [
            {"type": "ip", "value": "192.168.1.1"},
            {"type": "domain", "value": "evil.xyz"},
            {"type": "url", "value": "https://example.com"},
        ]
        enriched = await client.enrich_iocs(iocs)
        assert len(enriched) == 3
        assert enriched[0]["reputation"] == "private"
        assert enriched[1]["reputation"] == "suspicious"


class TestKnownHashes:
    def test_database_not_empty(self) -> None:
        assert len(KNOWN_HASHES) >= 2
