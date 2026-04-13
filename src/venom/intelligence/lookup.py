"""Threat intelligence client — multi-source hash lookups and IOC enrichment.

Supported sources:
    - VirusTotal API (with API key)
    - MalwareBazaar (abuse.ch)
    - Local threat intel database
    - LLM-powered analysis context
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from venom.utils.logging import get_logger

logger = get_logger("intelligence")


@dataclass
class ThreatIntelRecord:
    """Threat intelligence record for a sample."""

    hash_sha256: str
    malicious: bool = False
    risk_score: float = 0.0  # 0-10
    malware_family: str = ""
    malware_type: str = ""
    first_seen: str = ""
    last_seen: str = ""
    detection_names: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    related_hashes: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


# Known malware hash database (for demo/testing)
KNOWN_HASHES: dict[str, dict[str, Any]] = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
        "malicious": False,
        "family": "",
        "tags": ["empty-file"],
        "risk": 0.0,
    },
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {
        "malicious": True,
        "family": "EICAR",
        "tags": ["test-file", "eicar"],
        "risk": 1.0,
    },
}


class ThreatIntelClient:
    """Multi-source threat intelligence lookup client.

    Queries local database, VirusTotal, and MalwareBazaar
    to enrich sample analysis with threat context.
    """

    def __init__(
        self,
        vt_api_key: str | None = None,
        local_db_path: str | None = None,
        cache_ttl: int = 3600,
    ) -> None:
        self.vt_api_key = vt_api_key
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self.cache_ttl = cache_ttl
        self._local_db: dict[str, dict[str, Any]] = dict(KNOWN_HASHES)

        if local_db_path:
            self._load_local_db(local_db_path)

    async def lookup(self, sha256: str) -> dict[str, Any]:
        """Look up a hash across all intelligence sources.

        Args:
            sha256: SHA-256 hash of the sample.

        Returns:
            Merged intelligence from all sources.
        """
        # Check cache
        if sha256 in self._cache:
            ts, data = self._cache[sha256]
            if time.time() - ts < self.cache_ttl:
                return data

        result: dict[str, Any] = {
            "sha256": sha256,
            "malicious": False,
            "risk_score": 0.0,
            "malware_family": "",
            "detection_count": 0,
            "total_engines": 0,
            "detection_names": [],
            "tags": [],
            "sources": [],
            "first_seen": "",
            "last_seen": "",
        }

        # Source 1: Local database
        local = self._lookup_local(sha256)
        if local:
            self._merge(result, local, "local")

        # Source 2: VirusTotal (if API key available)
        if self.vt_api_key:
            try:
                vt = await self._lookup_virustotal(sha256)
                if vt:
                    self._merge(result, vt, "virustotal")
            except Exception as e:
                logger.warning("VirusTotal lookup failed", error=str(e))

        # Source 3: MalwareBazaar
        try:
            mb = await self._lookup_malwarebazaar(sha256)
            if mb:
                self._merge(result, mb, "malwarebazaar")
        except Exception as e:
            logger.debug("MalwareBazaar lookup skipped", error=str(e))

        # Cache result
        self._cache[sha256] = (time.time(), result)

        logger.info(
            "Intel lookup complete",
            sha256=sha256[:16],
            malicious=result["malicious"],
            sources=len(result["sources"]),
        )

        return result

    def _lookup_local(self, sha256: str) -> dict[str, Any] | None:
        """Look up hash in local database."""
        record = self._local_db.get(sha256)
        if not record:
            return None

        return {
            "malicious": record.get("malicious", False),
            "risk_score": record.get("risk", 0.0),
            "malware_family": record.get("family", ""),
            "tags": record.get("tags", []),
        }

    async def _lookup_virustotal(self, sha256: str) -> dict[str, Any] | None:
        """Query VirusTotal API v3."""
        import httpx

        url = f"https://www.virustotal.com/api/v3/files/{sha256}"
        headers = {"x-apikey": self.vt_api_key}

        async with httpx.AsyncClient() as client:
            resp = await client.get(url, headers=headers, timeout=10.0)

        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            logger.warning("VT API error", status=resp.status_code)
            return None

        data = resp.json().get("data", {}).get("attributes", {})
        last_analysis = data.get("last_analysis_stats", {})
        malicious_count = last_analysis.get("malicious", 0)
        total = sum(last_analysis.values())

        detection_names = []
        for engine, result in data.get("last_analysis_results", {}).items():
            if result.get("category") == "malicious":
                detection_names.append(f"{engine}:{result.get('result', 'detected')}")

        return {
            "malicious": malicious_count > 5,
            "risk_score": min(malicious_count / max(total, 1) * 10, 10.0),
            "detection_count": malicious_count,
            "total_engines": total,
            "detection_names": detection_names[:20],
            "malware_family": data.get("popular_threat_classification", {}).get(
                "suggested_threat_label", ""
            ),
            "tags": data.get("tags", []),
            "first_seen": data.get("first_submission_date", ""),
        }

    async def _lookup_malwarebazaar(self, sha256: str) -> dict[str, Any] | None:
        """Query MalwareBazaar API."""
        import httpx

        url = "https://mb-api.abuse.ch/api/v1/"

        async with httpx.AsyncClient() as client:
            resp = await client.post(
                url,
                data={"query": "get_info", "hash": sha256},
                timeout=10.0,
            )

        if resp.status_code != 200:
            return None

        data = resp.json()
        if data.get("query_status") != "ok":
            return None

        info = data.get("data", [{}])[0] if data.get("data") else {}
        return {
            "malicious": True,
            "malware_family": info.get("signature", ""),
            "tags": info.get("tags", []),
            "first_seen": info.get("first_seen", ""),
        }

    @staticmethod
    def _merge(target: dict[str, Any], source: dict[str, Any], source_name: str) -> None:
        """Merge intelligence from a source into the target."""
        if source.get("malicious"):
            target["malicious"] = True
        if source.get("risk_score", 0) > target.get("risk_score", 0):
            target["risk_score"] = source["risk_score"]
        if source.get("malware_family") and not target.get("malware_family"):
            target["malware_family"] = source["malware_family"]
        if source.get("detection_count"):
            target["detection_count"] = max(
                target.get("detection_count", 0), source["detection_count"]
            )
        if source.get("total_engines"):
            target["total_engines"] = max(
                target.get("total_engines", 0), source["total_engines"]
            )
        target["detection_names"].extend(source.get("detection_names", []))
        target["tags"].extend(source.get("tags", []))
        target["sources"].append(source_name)
        if source.get("first_seen") and not target.get("first_seen"):
            target["first_seen"] = source["first_seen"]

    def _load_local_db(self, path: str) -> None:
        """Load local threat intelligence database from JSON."""
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._local_db.update(data)
            elif isinstance(data, list):
                for record in data:
                    if "sha256" in record:
                        self._local_db[record["sha256"]] = record
            logger.info("Local intel DB loaded", records=len(self._local_db))
        except Exception as e:
            logger.warning("Failed to load local DB", error=str(e))

    def add_record(self, sha256: str, record: dict[str, Any]) -> None:
        """Add a record to the local threat intel database."""
        self._local_db[sha256] = record

    def export_db(self, path: str) -> None:
        """Export local database to JSON file."""
        Path(path).write_text(
            json.dumps(self._local_db, indent=2), encoding="utf-8"
        )

    async def enrich_iocs(self, iocs: list[dict[str, str]]) -> list[dict[str, Any]]:
        """Enrich a list of IOCs with threat intelligence context."""
        enriched: list[dict[str, Any]] = []

        for ioc in iocs:
            enriched_ioc: dict[str, Any] = dict(ioc)
            ioc_type = ioc.get("type", "")
            value = ioc.get("value", "")

            if ioc_type == "ip":
                enriched_ioc["reputation"] = self._check_ip_reputation(value)
            elif ioc_type == "domain":
                enriched_ioc["reputation"] = self._check_domain_reputation(value)
            elif ioc_type == "url":
                enriched_ioc["reputation"] = "unknown"

            enriched.append(enriched_ioc)

        return enriched

    @staticmethod
    def _check_ip_reputation(ip: str) -> str:
        """Basic IP reputation check."""
        # Known malicious IP ranges (demo)
        suspicious_ranges = [
            "10.0.0.", "192.168.", "172.16.",  # Private (not malicious but interesting)
        ]
        if any(ip.startswith(r) for r in suspicious_ranges):
            return "private"
        return "unknown"

    @staticmethod
    def _check_domain_reputation(domain: str) -> str:
        """Basic domain reputation check."""
        suspicious_tlds = [".xyz", ".top", ".tk", ".cc", ".ru", ".cn"]
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            return "suspicious"
        return "unknown"
