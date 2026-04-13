<div align="center">

# 🐍 VENOM

### Neural Malware Analysis & Threat Intelligence Platform

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red.svg)](https://attack.mitre.org/)
[![YARA](https://img.shields.io/badge/YARA-Compatible-orange.svg)](https://virustotal.github.io/yara/)
[![CI](https://github.com/astafford8488/venom/actions/workflows/ci.yml/badge.svg)](https://github.com/astafford8488/venom/actions)

*A production-grade malware analysis platform that combines PE static analysis, ML-powered classification, behavioral pattern matching, multi-source threat intelligence, and automated YARA rule generation into a unified analysis pipeline — with full MITRE ATT&CK technique mapping.*

[Features](#features) · [Architecture](#architecture) · [Quick Start](#quick-start) · [Analysis Pipeline](#analysis-pipeline) · [API Reference](#api-reference)

</div>

---

## The Problem

Malware analysis requires deep expertise across multiple domains and takes hours per sample:

| Challenge | Reality |
|-----------|---------|
| **Volume** | 450,000+ new malware samples discovered daily |
| **Complexity** | PE parsing, behavioral analysis, and intelligence correlation are separate workflows |
| **Classification** | Manual family identification requires years of reverse engineering experience |
| **Detection gaps** | Writing YARA signatures is tedious and error-prone |
| **Intelligence** | Threat intel lives across VirusTotal, MalwareBazaar, and private feeds — none unified |

**VENOM solves this** by automating the entire malware analysis workflow — from PE header parsing through neural classification to automated YARA signature generation — in seconds instead of hours.

## How VENOM Compares

| Capability | Manual RE | Sandbox | VENOM |
|:-----------|:---------:|:-------:|:-----:|
| PE Static Analysis | Manual IDA/Ghidra | Basic | Full automated parsing |
| Family Classification | Expert knowledge | None | ML ensemble + heuristics |
| Behavioral Analysis | Dynamic sandbox | API monitoring | Static behavioral signatures |
| Threat Intelligence | Manual lookups | None | Multi-source auto-enrichment |
| YARA Generation | Manual authoring | None | Automated from samples |
| IOC Extraction | Manual | Partial | Full automated extraction |
| MITRE ATT&CK Mapping | Manual | Partial | Automatic from behaviors |
| Analysis Time | Hours | 5-10 min | Seconds |

## Features

### Static Analysis Engine
- **PE Header Parsing** — Sections, imports, exports, timestamps, entry points (via `pefile` with manual fallback)
- **Shannon Entropy** — Packing/encryption detection per section and whole file
- **Import Analysis** — 70+ suspicious API categorization (injection, network, crypto, anti-debug, keylogging, privilege)
- **String Extraction** — Suspicious patterns: URLs, IPs, registry paths, shell commands, crypto, surveillance
- **IOC Extraction** — URLs, IP addresses, domains, emails, Bitcoin addresses, registry keys
- **Feature Extraction** — 260+ numerical features for ML (byte histogram, PE structure, string counts)

### Neural Classification
- **Heuristic Baseline** — Rule-based scoring across 12 malware families (no training required)
- **Random Forest** — Scikit-learn ensemble classifier with feature importance analysis
- **Gradient Boosting** — High-accuracy alternative for larger datasets
- **12 Malware Families** — benign, trojan, ransomware, worm, backdoor, spyware, dropper, miner, rootkit, adware, botnet, APT

### Behavioral Analysis
- **15 Behavioral Signatures** — Process injection, registry persistence, credential theft, network C2, keylogging, screen capture, anti-debug, anti-VM
- **MITRE ATT&CK Mapping** — Each behavior mapped to specific techniques (T1055, T1547, T1003, etc.)
- **Capability Summary** — Auto-generated list of detected capabilities
- **Import-Based Detection** — Identifies malware capabilities from imported API functions

### Threat Intelligence
- **VirusTotal Integration** — API v3 hash lookups with detection ratio scoring
- **MalwareBazaar** — abuse.ch API for known malware family identification
- **Local Database** — JSON-based local threat intel store with fast lookups
- **IOC Enrichment** — Domain reputation, IP classification, automated risk scoring
- **Result Caching** — Configurable TTL to avoid redundant API calls

### YARA Rule Generation
- **Automated from Samples** — Extract unique strings and hex patterns for detection
- **PE-Aware Rules** — Include MZ header checks and import-based conditions
- **Family Rules** — Generate signatures from multiple samples of the same family
- **LLM-Powered** — Natural language → YARA rule via Claude
- **String Scoring** — Intelligent selection of high-value indicators

## Architecture

```
                          VENOM Analysis Pipeline
┌─────────────────────────────────────────────────────────────────────┐
│                                                                     │
│   ┌──────────┐    ┌───────────────────────────────────────────┐    │
│   │  Sample   │───▶│          Static Analyzer                 │    │
│   │ (PE/ELF/  │    │  PE Parse → Entropy → Strings → IOCs    │    │
│   │  Binary)  │    └──────────┬───────────┬───────────────────┘    │
│   └──────────┘               │           │                        │
│                              │           │                        │
│                    ┌─────────▼──┐   ┌────▼──────────────┐         │
│                    │  Feature    │   │   Behavioral      │         │
│                    │  Extraction │   │   Analyzer         │         │
│                    │  (260+)     │   │   (15 signatures) │         │
│                    └─────────┬──┘   └────┬──────────────┘         │
│                              │           │                        │
│                    ┌─────────▼──┐        │                        │
│                    │  Neural     │        │                        │
│                    │  Classifier │        │                        │
│                    │  (ML/Heur)  │        │                        │
│                    └─────────┬──┘        │                        │
│                              │           │                        │
│   ┌──────────────┐  ┌───────▼───────────▼──────────────┐         │
│   │  Threat      │──▶│         Verdict Engine           │         │
│   │  Intelligence│  │  (Aggregate → Score → Classify)   │         │
│   │  (VT/MB/DB)  │  └──────────┬───────────────────────┘         │
│   └──────────────┘             │                                  │
│                      ┌─────────▼─────────┐                       │
│                      │   YARA Generator   │                       │
│                      │  (Auto-Signature)  │                       │
│                      └───────────────────┘                       │
│                                                                    │
│                    ┌──────────────────────┐                       │
│                    │   Analysis Report    │                       │
│                    │  Verdict + IOCs +    │                       │
│                    │  YARA + MITRE Map    │                       │
│                    └──────────────────────┘                       │
│                                                                    │
└────────────────────────────────────────────────────────────────────┘
```

## Quick Start

### Installation

```bash
git clone https://github.com/astafford8488/venom.git
cd venom
pip install -e ".[dev]"
```

### Analyze a Sample

```python
import asyncio
from venom import VenomEngine

async def main():
    engine = VenomEngine()

    report = await engine.analyze(
        file_path="suspicious_file.exe"
    )

    v = report.verdict
    print(f"Classification: {v.classification}")  # malicious/suspicious/clean
    print(f"Risk Score:     {v.risk_score:.1f}/10")
    print(f"Family:         {v.malware_family}")
    print(f"Type:           {v.malware_type}")
    print(f"MITRE:          {', '.join(v.mitre_techniques)}")
    print(f"IOCs Found:     {len(report.iocs)}")
    print(report.summary())

asyncio.run(main())
```

### CLI Usage

```bash
# Full analysis
venom analyze suspicious.exe

# Static analysis only
venom static suspicious.exe

# Neural classification
venom classify suspicious.exe

# Threat intelligence lookup
venom intel <sha256-hash>

# Generate YARA rule from sample
venom yara generate suspicious.exe --output rule.yar

# Generate YARA from description
venom yara from-description "Detect Emotet banking trojan dropper"

# Start REST API
venom serve --port 8000
```

## Analysis Pipeline

### Stage 1: Static Analysis
```python
from venom.static.analyzer import StaticAnalyzer

analyzer = StaticAnalyzer()
report = analyzer.analyze(sample_bytes, file_name="payload.exe")

print(f"Entropy: {report.entropy:.2f}")
print(f"Packed:  {report.is_packed}")
print(f"Sections: {len(report.sections)}")
print(f"Suspicious imports: {report.suspicious_imports}")
```

### Stage 2: Neural Classification
```python
from venom.neural.classifier import MalwareClassifier

classifier = MalwareClassifier()
features = analyzer.extract_features(sample_bytes)
predictions = classifier.predict(features)

for pred in predictions[:5]:
    print(f"  {pred['label']}: {pred['confidence']:.1%}")
```

### Stage 3: Behavioral Analysis
```python
from venom.behavioral.analyzer import BehavioralAnalyzer

behavioral = BehavioralAnalyzer()
result = behavioral.analyze(sample_bytes, static_report=report)

for match in result["matches"]:
    print(f"  [{match['severity']}/10] {match['name']}")
    print(f"  MITRE: {match['mitre']}")
```

### Stage 4: Threat Intelligence
```python
from venom.intelligence.lookup import ThreatIntelClient

intel = ThreatIntelClient(vt_api_key="YOUR_KEY")
result = await intel.lookup(sha256_hash)

print(f"Malicious: {result['malicious']}")
print(f"Family:    {result['malware_family']}")
```

### Stage 5: YARA Generation
```python
from venom.yara.generator import YaraGenerator

gen = YaraGenerator()
rule = gen.generate(sample_bytes, static_report=report)
print(rule)
```

## API Reference

### REST Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/v1/analyze` | Full analysis pipeline (file upload) |
| `POST` | `/v1/static` | Static analysis only |
| `POST` | `/v1/classify` | Neural classification only |
| `POST` | `/v1/yara/generate` | Generate YARA from description |
| `GET` | `/v1/intel/{sha256}` | Threat intelligence lookup |
| `GET` | `/health` | Health check |

```bash
# Analyze a file
curl -X POST http://localhost:8000/v1/analyze \
  -F "file=@suspicious.exe"

# Threat intel lookup
curl http://localhost:8000/v1/intel/<sha256>
```

## Project Structure

```
venom/
├── src/venom/
│   ├── __init__.py              # Package exports
│   ├── engine.py                # VenomEngine orchestrator
│   ├── cli.py                   # Click CLI interface
│   ├── static/
│   │   └── analyzer.py          # PE parser, entropy, strings, IOCs
│   ├── neural/
│   │   └── classifier.py        # ML malware family classifier
│   ├── behavioral/
│   │   └── analyzer.py          # Behavioral signature matching
│   ├── intelligence/
│   │   └── lookup.py            # Multi-source threat intel client
│   ├── yara/
│   │   └── generator.py         # Automated YARA rule generator
│   ├── api/
│   │   └── server.py            # FastAPI REST server
│   └── utils/
│       └── logging.py           # Structured logging
├── tests/                       # 90+ unit tests
│   ├── test_static.py
│   ├── test_classifier.py
│   ├── test_behavioral.py
│   ├── test_intelligence.py
│   └── test_yara.py
├── examples/                    # Usage examples
│   ├── analyze_sample.py
│   ├── train_classifier.py
│   └── ioc_extraction.py
├── configs/
│   └── default.yaml
└── pyproject.toml
```

## Roadmap

- [x] PE static analysis with import categorization
- [x] Shannon entropy and packing detection
- [x] ML malware family classification (12 families)
- [x] 15 behavioral signatures with MITRE mapping
- [x] Multi-source threat intelligence (VT, MalwareBazaar, local)
- [x] Automated YARA rule generation
- [x] IOC extraction and enrichment
- [x] REST API and CLI
- [ ] ELF/Mach-O binary support
- [ ] Dynamic sandbox integration (Cuckoo/CAPE)
- [ ] Transformer-based classification model
- [ ] Malware unpacking engine
- [ ] Interactive web dashboard
- [ ] STIX/TAXII threat intel feed integration
- [ ] Multi-sample campaign correlation

## License

MIT License — see [LICENSE](LICENSE) for details.
</div>
