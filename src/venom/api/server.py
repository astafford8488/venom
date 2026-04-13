"""FastAPI server — REST API for VENOM malware analysis platform.

Endpoints:
    POST /v1/analyze         — Full malware analysis pipeline
    POST /v1/static          — Static analysis only
    POST /v1/classify        — Neural classification only
    POST /v1/yara/generate   — Generate YARA rule from description
    GET  /v1/intel/{hash}    — Threat intelligence lookup
    GET  /health             — Health check
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel

from venom.engine import VenomEngine

app = FastAPI(
    title="VENOM",
    description="Neural Malware Analysis & Threat Intelligence Platform",
    version="0.1.0",
)

engine = VenomEngine()


class AnalyzeResponse(BaseModel):
    classification: str
    risk_score: float
    confidence: float
    malware_family: str
    malware_type: str
    sha256: str
    file_name: str
    mitre_techniques: list[str]
    tags: list[str]
    ioc_count: int
    elapsed_seconds: float

class StaticResponse(BaseModel):
    file_size: int
    entropy: float
    is_pe: bool
    is_packed: bool
    file_type: str
    sha256: str
    suspicious_strings: int
    suspicious_imports: int
    risk_indicators: list[str]

class ClassifyResponse(BaseModel):
    predictions: list[dict[str, Any]]

class YaraGenerateRequest(BaseModel):
    description: str
    model: str = "claude-sonnet-4-20250514"


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "healthy", "service": "venom"}


@app.post("/v1/analyze", response_model=AnalyzeResponse)
async def analyze(file: UploadFile = File(...)) -> AnalyzeResponse:
    """Run the full VENOM malware analysis pipeline."""
    data = await file.read()
    report = await engine.analyze(
        file_bytes=data,
        file_name=file.filename or "upload",
    )

    v = report.verdict
    if not v:
        raise HTTPException(status_code=500, detail="Analysis failed")

    return AnalyzeResponse(
        classification=v.classification,
        risk_score=v.risk_score,
        confidence=v.confidence,
        malware_family=v.malware_family,
        malware_type=v.malware_type,
        sha256=v.sample_hash,
        file_name=v.file_name,
        mitre_techniques=v.mitre_techniques,
        tags=v.tags,
        ioc_count=len(report.iocs),
        elapsed_seconds=report.elapsed_seconds,
    )


@app.post("/v1/static", response_model=StaticResponse)
async def static_analysis(file: UploadFile = File(...)) -> StaticResponse:
    """Run static analysis only."""
    data = await file.read()
    report = engine.static.analyze(data, file_name=file.filename or "upload")

    return StaticResponse(
        file_size=report.file_size,
        entropy=report.entropy,
        is_pe=report.is_pe,
        is_packed=report.is_packed,
        file_type=report.file_type,
        sha256=report.sha256,
        suspicious_strings=len(report.suspicious_strings),
        suspicious_imports=len(report.suspicious_imports),
        risk_indicators=report.risk_indicators,
    )


@app.post("/v1/classify", response_model=ClassifyResponse)
async def classify(file: UploadFile = File(...)) -> ClassifyResponse:
    """Run neural classification only."""
    data = await file.read()
    features = engine.static.extract_features(data)
    predictions = engine.classifier.predict(features)
    return ClassifyResponse(predictions=predictions)


@app.post("/v1/yara/generate")
async def yara_generate(req: YaraGenerateRequest) -> dict[str, str]:
    """Generate a YARA rule from natural language description."""
    try:
        rule = await engine.generate_yara_from_description(
            req.description, model=req.model
        )
        return {"rule": rule}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/v1/intel/{sha256}")
async def intel_lookup(sha256: str) -> dict[str, Any]:
    """Look up threat intelligence for a hash."""
    if len(sha256) != 64:
        raise HTTPException(status_code=400, detail="Invalid SHA-256 hash")
    return await engine.intel.lookup(sha256)
