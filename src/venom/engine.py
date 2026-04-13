"""Core VENOM engine — orchestrates malware analysis pipeline.

Analysis stages:
    1. Static Analysis — PE parsing, entropy, strings, imports, sections
    2. Neural Classification — ML-based malware family prediction
    3. Behavioral Analysis — API call sequences, system modifications
    4. Threat Intelligence — Hash lookups, IOC extraction, enrichment
    5. YARA Generation — Automated signature creation from samples
    6. Verdict — Aggregated risk score and classification
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from venom.static.analyzer import StaticAnalyzer, StaticReport
from venom.neural.classifier import MalwareClassifier
from venom.behavioral.analyzer import BehavioralAnalyzer
from venom.intelligence.lookup import ThreatIntelClient
from venom.yara.generator import YaraGenerator
from venom.utils.logging import get_logger

logger = get_logger("engine")


@dataclass
class MalwareVerdict:
    """Final analysis verdict for a sample."""

    sample_hash: str
    file_name: str
    is_malicious: bool
    confidence: float  # 0.0 – 1.0
    risk_score: float  # 0.0 – 10.0
    classification: str  # clean, suspicious, malicious
    malware_family: str = ""
    malware_type: str = ""  # trojan, ransomware, worm, backdoor, etc.
    mitre_techniques: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    """Complete malware analysis report."""

    verdict: MalwareVerdict | None = None
    static: StaticReport | None = None
    neural_predictions: list[dict[str, Any]] = field(default_factory=list)
    behavioral: dict[str, Any] = field(default_factory=dict)
    intelligence: dict[str, Any] = field(default_factory=dict)
    yara_rule: str = ""
    iocs: list[dict[str, str]] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def summary(self) -> str:
        """Human-readable analysis summary."""
        v = self.verdict
        if not v:
            return "No verdict available."

        risk_bar = "█" * int(v.risk_score) + "░" * (10 - int(v.risk_score))
        classification_color = {
            "malicious": "🔴", "suspicious": "🟡", "clean": "🟢"
        }.get(v.classification, "⚪")

        lines = [
            f"{'='*70}",
            f"  VENOM Malware Analysis Report",
            f"{'='*70}",
            f"  File:           {v.file_name}",
            f"  SHA-256:        {v.sample_hash}",
            f"  Classification: {classification_color} {v.classification.upper()}",
            f"  Risk Score:     [{risk_bar}] {v.risk_score:.1f}/10",
            f"  Confidence:     {v.confidence:.1%}",
        ]

        if v.malware_family:
            lines.append(f"  Family:         {v.malware_family}")
        if v.malware_type:
            lines.append(f"  Type:           {v.malware_type}")
        if v.mitre_techniques:
            lines.append(f"  MITRE:          {', '.join(v.mitre_techniques)}")
        if v.tags:
            lines.append(f"  Tags:           {', '.join(v.tags)}")

        if self.static:
            s = self.static
            lines.extend([
                f"\n  Static Analysis:",
                f"    Size:         {s.file_size:,} bytes",
                f"    Entropy:      {s.entropy:.2f}",
                f"    Imports:      {s.import_count} functions from {len(s.imported_dlls)} DLLs",
                f"    Sections:     {len(s.sections)}",
                f"    Strings:      {len(s.suspicious_strings)} suspicious",
            ])

        if self.neural_predictions:
            lines.append(f"\n  Neural Classification:")
            for pred in self.neural_predictions[:5]:
                lines.append(f"    {pred['label']:<20} {pred['confidence']:.1%}")

        if self.iocs:
            lines.append(f"\n  IOCs ({len(self.iocs)}):")
            for ioc in self.iocs[:10]:
                lines.append(f"    [{ioc['type']}] {ioc['value']}")

        lines.extend([
            f"\n  Duration:       {self.elapsed_seconds:.1f}s",
            f"{'='*70}",
        ])
        return "\n".join(lines)


class VenomEngine:
    """Main malware analysis platform.

    Capabilities:
        1. Static Analysis — PE header parsing, entropy, import analysis
        2. Neural Classification — ML-based malware family prediction
        3. Behavioral Analysis — API call sequence analysis
        4. Threat Intelligence — Multi-source hash lookups & IOC enrichment
        5. YARA Generation — Automated detection signature creation
    """

    def __init__(
        self,
        static_analyzer: StaticAnalyzer | None = None,
        classifier: MalwareClassifier | None = None,
        behavioral: BehavioralAnalyzer | None = None,
        intel_client: ThreatIntelClient | None = None,
        yara_generator: YaraGenerator | None = None,
    ) -> None:
        self.static = static_analyzer or StaticAnalyzer()
        self.classifier = classifier or MalwareClassifier()
        self.behavioral = behavioral or BehavioralAnalyzer()
        self.intel = intel_client or ThreatIntelClient()
        self.yara = yara_generator or YaraGenerator()

    async def analyze(
        self,
        file_path: str | None = None,
        file_bytes: bytes | None = None,
        file_name: str = "unknown",
        generate_yara: bool = True,
    ) -> AnalysisReport:
        """Run the full malware analysis pipeline.

        Args:
            file_path: Path to the sample file.
            file_bytes: Raw bytes of the sample.
            file_name: Original file name.
            generate_yara: Whether to generate YARA signature.

        Returns:
            Complete AnalysisReport with verdict.
        """
        start = time.time()
        report = AnalysisReport()

        # Load sample
        if file_path:
            data = Path(file_path).read_bytes()
            file_name = Path(file_path).name
        elif file_bytes:
            data = file_bytes
        else:
            raise ValueError("Either file_path or file_bytes must be provided")

        sample_hash = hashlib.sha256(data).hexdigest()
        logger.info("Analysis started", file=file_name, sha256=sample_hash[:16])

        # Stage 1: Static analysis
        logger.info("Stage 1: Static analysis")
        static_report = self.static.analyze(data, file_name=file_name)
        report.static = static_report

        # Stage 2: Neural classification
        logger.info("Stage 2: Neural classification")
        features = self.static.extract_features(data)
        predictions = self.classifier.predict(features)
        report.neural_predictions = predictions

        # Stage 3: Behavioral analysis
        logger.info("Stage 3: Behavioral analysis")
        behavioral_report = self.behavioral.analyze(
            data, static_report=static_report
        )
        report.behavioral = behavioral_report

        # Stage 4: Threat intelligence
        logger.info("Stage 4: Threat intelligence lookup")
        intel = await self.intel.lookup(sample_hash)
        report.intelligence = intel

        # Stage 5: IOC extraction
        iocs = self.static.extract_iocs(data)
        report.iocs = iocs

        # Stage 6: YARA generation
        if generate_yara:
            logger.info("Stage 5: YARA rule generation")
            yara_rule = self.yara.generate(
                data,
                static_report=static_report,
                file_name=file_name,
            )
            report.yara_rule = yara_rule

        # Produce final verdict
        report.verdict = self._verdict(
            sample_hash=sample_hash,
            file_name=file_name,
            static=static_report,
            predictions=predictions,
            behavioral=behavioral_report,
            intel=intel,
        )

        report.elapsed_seconds = time.time() - start
        logger.info(
            "Analysis complete",
            classification=report.verdict.classification,
            risk=f"{report.verdict.risk_score:.1f}",
            duration=f"{report.elapsed_seconds:.1f}s",
        )
        return report

    def _verdict(
        self,
        sample_hash: str,
        file_name: str,
        static: StaticReport,
        predictions: list[dict[str, Any]],
        behavioral: dict[str, Any],
        intel: dict[str, Any],
    ) -> MalwareVerdict:
        """Aggregate all analysis stages into a final verdict."""
        risk_signals: list[float] = []
        tags: list[str] = []
        mitre: list[str] = []

        # Static risk signals
        if static.entropy > 7.0:
            risk_signals.append(0.6)
            tags.append("high-entropy")
        if static.entropy > 7.5:
            risk_signals.append(0.3)
            tags.append("packed")

        if static.suspicious_strings:
            string_score = min(len(static.suspicious_strings) / 10, 1.0) * 0.7
            risk_signals.append(string_score)

        if static.suspicious_imports:
            import_score = min(len(static.suspicious_imports) / 5, 1.0) * 0.8
            risk_signals.append(import_score)
            tags.append("suspicious-imports")

        # Neural classification signals
        if predictions:
            top = predictions[0]
            if top["label"] != "benign":
                risk_signals.append(top["confidence"] * 0.9)
                tags.append(f"ml:{top['label']}")

        # Behavioral signals
        behav_score = behavioral.get("risk_score", 0)
        if behav_score > 0:
            risk_signals.append(behav_score / 10)
        behav_techniques = behavioral.get("mitre_techniques", [])
        mitre.extend(behav_techniques)
        tags.extend(behavioral.get("tags", []))

        # Threat intelligence signals
        intel_malicious = intel.get("malicious", False)
        intel_score = intel.get("risk_score", 0)
        if intel_malicious:
            risk_signals.append(0.95)
            tags.append("known-malware")
        elif intel_score > 0:
            risk_signals.append(intel_score / 10)

        intel_family = intel.get("malware_family", "")
        intel_tags = intel.get("tags", [])
        tags.extend(intel_tags)

        # Compute final risk score (0-10)
        if risk_signals:
            avg_signal = sum(risk_signals) / len(risk_signals)
            max_signal = max(risk_signals)
            risk_score = (0.4 * avg_signal + 0.6 * max_signal) * 10
        else:
            risk_score = 0.0

        risk_score = min(risk_score, 10.0)

        # Classification thresholds
        if risk_score >= 7.0:
            classification = "malicious"
            is_malicious = True
        elif risk_score >= 4.0:
            classification = "suspicious"
            is_malicious = False
        else:
            classification = "clean"
            is_malicious = False

        # Determine malware family/type
        family = intel_family
        malware_type = ""
        if predictions and predictions[0]["label"] != "benign":
            pred_label = predictions[0]["label"]
            if not family:
                family = pred_label
            malware_type = self._infer_type(pred_label, tags)

        # Confidence based on signal agreement
        if risk_signals:
            signal_std = (
                sum((s - avg_signal) ** 2 for s in risk_signals) / len(risk_signals)
            ) ** 0.5
            confidence = max(0.5, 1.0 - signal_std)
        else:
            confidence = 0.9  # High confidence for "clean"

        return MalwareVerdict(
            sample_hash=sample_hash,
            file_name=file_name,
            is_malicious=is_malicious,
            confidence=confidence,
            risk_score=risk_score,
            classification=classification,
            malware_family=family,
            malware_type=malware_type,
            mitre_techniques=list(set(mitre)),
            tags=list(set(tags)),
        )

    @staticmethod
    def _infer_type(label: str, tags: list[str]) -> str:
        """Infer malware type from classification label and tags."""
        label_lower = label.lower()
        all_text = " ".join([label_lower] + [t.lower() for t in tags])

        type_keywords = {
            "ransomware": ["ransom", "encrypt", "locker", "crypto"],
            "trojan": ["trojan", "rat", "backdoor", "remote"],
            "worm": ["worm", "propagat", "spread"],
            "rootkit": ["rootkit", "hook", "stealth"],
            "spyware": ["spy", "keylog", "steal", "infostealer"],
            "adware": ["adware", "ads", "browser"],
            "dropper": ["dropper", "download", "loader", "stage"],
            "miner": ["miner", "crypto", "mining", "coin"],
            "botnet": ["bot", "c2", "command"],
            "apt": ["apt", "nation", "targeted"],
        }

        for mtype, keywords in type_keywords.items():
            if any(kw in all_text for kw in keywords):
                return mtype

        return "generic"

    async def generate_yara_from_description(
        self, description: str, model: str = "claude-sonnet-4-20250514"
    ) -> str:
        """Generate a YARA rule from natural language description using LLM."""
        return await self.yara.generate_from_nl(description, model=model)
