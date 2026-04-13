"""Neural malware classifier — ML-based malware family prediction.

Models:
    - Random Forest baseline (scikit-learn, no GPU required)
    - Gradient Boosted Trees (scikit-learn)
    - Optional: Deep neural network (PyTorch, if available)

Features consumed:
    - File-level: size, entropy, byte histogram
    - PE structure: sections, imports, header fields
    - String-derived: URL/IP/registry counts
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from venom.utils.logging import get_logger

logger = get_logger("neural")


# Known malware families for classification
MALWARE_FAMILIES = [
    "benign",
    "trojan",
    "ransomware",
    "worm",
    "backdoor",
    "spyware",
    "dropper",
    "miner",
    "rootkit",
    "adware",
    "botnet",
    "apt",
]


@dataclass
class ClassificationResult:
    """Result from neural classification."""

    label: str
    confidence: float
    family_scores: dict[str, float] = field(default_factory=dict)
    model_used: str = ""


class MalwareClassifier:
    """ML-based malware family classifier.

    Uses an ensemble of statistical features and trained models
    to predict malware family membership.
    """

    def __init__(
        self,
        model_path: str | None = None,
        threshold: float = 0.5,
    ) -> None:
        self.threshold = threshold
        self._model: Any = None
        self._model_type = "heuristic"  # heuristic, sklearn, pytorch
        self._feature_keys: list[str] = []

        if model_path:
            self._load_model(model_path)

    def predict(self, features: dict[str, float]) -> list[dict[str, Any]]:
        """Predict malware family from feature vector.

        Returns ranked list of predictions with confidence scores.
        """
        if self._model is not None:
            return self._model_predict(features)

        # Heuristic classification when no trained model available
        return self._heuristic_predict(features)

    def _heuristic_predict(self, features: dict[str, float]) -> list[dict[str, Any]]:
        """Rule-based classification using feature heuristics."""
        scores: dict[str, float] = {family: 0.0 for family in MALWARE_FAMILIES}

        entropy = features.get("entropy", 0.0)
        file_size = features.get("file_size", 0.0)
        has_pe = features.get("has_pe", 0.0)
        url_count = features.get("url_count", 0.0)
        ip_count = features.get("ip_count", 0.0)
        registry_count = features.get("registry_count", 0.0)
        suspicious_imports = features.get("suspicious_import_count", 0.0)
        suspicious_ratio = features.get("suspicious_import_ratio", 0.0)
        printable_ratio = features.get("printable_ratio", 0.0)
        mz_count = features.get("mz_count", 0.0)
        max_section_entropy = features.get("max_section_entropy", 0.0)

        # Benign indicators
        if entropy < 5.0 and suspicious_imports < 2:
            scores["benign"] += 0.6
        if printable_ratio > 0.7:
            scores["benign"] += 0.2

        # High entropy → packed/encrypted (various malware)
        if entropy > 7.0:
            scores["trojan"] += 0.3
            scores["ransomware"] += 0.2
            scores["dropper"] += 0.2

        # Network indicators
        if url_count > 0 or ip_count > 0:
            scores["trojan"] += 0.2
            scores["backdoor"] += 0.3
            scores["botnet"] += 0.2
            scores["spyware"] += 0.1

        # Registry manipulation
        if registry_count > 2:
            scores["trojan"] += 0.2
            scores["rootkit"] += 0.2
            scores["spyware"] += 0.1

        # Suspicious import ratio
        if suspicious_ratio > 0.3:
            scores["trojan"] += 0.3
            scores["backdoor"] += 0.2
        elif suspicious_ratio > 0.15:
            scores["trojan"] += 0.1
            scores["spyware"] += 0.1

        # Process injection APIs
        if suspicious_imports > 5:
            scores["trojan"] += 0.2
            scores["rootkit"] += 0.3
            scores["apt"] += 0.2

        # Embedded PE (dropper)
        if mz_count > 1:
            scores["dropper"] += 0.5
            scores["trojan"] += 0.1

        # Very high section entropy
        if max_section_entropy > 7.5:
            scores["ransomware"] += 0.2
            scores["dropper"] += 0.2

        # Large file with high entropy → ransomware/miner
        if file_size > 5_000_000 and entropy > 6.5:
            scores["miner"] += 0.2
            scores["ransomware"] += 0.1

        # Small file with network + registry → backdoor
        if file_size < 100_000 and url_count > 0 and registry_count > 0:
            scores["backdoor"] += 0.3

        # Normalize scores
        total = sum(scores.values())
        if total > 0:
            scores = {k: v / total for k, v in scores.items()}

        # Sort by confidence
        ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)

        return [
            {"label": label, "confidence": conf, "model": "heuristic"}
            for label, conf in ranked
            if conf > 0.01
        ]

    def _model_predict(self, features: dict[str, float]) -> list[dict[str, Any]]:
        """Predict using trained sklearn model."""
        try:
            import numpy as np

            # Build feature vector in expected order
            feature_vector = np.array(
                [[features.get(k, 0.0) for k in self._feature_keys]]
            )

            if hasattr(self._model, "predict_proba"):
                proba = self._model.predict_proba(feature_vector)[0]
                classes = self._model.classes_

                ranked = sorted(
                    zip(classes, proba), key=lambda x: x[1], reverse=True
                )
                return [
                    {"label": str(label), "confidence": float(conf), "model": self._model_type}
                    for label, conf in ranked
                    if conf > 0.01
                ]
            else:
                prediction = self._model.predict(feature_vector)[0]
                return [{"label": str(prediction), "confidence": 0.8, "model": self._model_type}]

        except Exception as e:
            logger.warning("Model prediction failed, falling back to heuristic", error=str(e))
            return self._heuristic_predict(features)

    def train(
        self,
        samples: list[dict[str, float]],
        labels: list[str],
        model_type: str = "random_forest",
    ) -> dict[str, float]:
        """Train the classifier on labeled feature vectors.

        Args:
            samples: List of feature dictionaries.
            labels: List of malware family labels.
            model_type: "random_forest" or "gradient_boosting".

        Returns:
            Training metrics (accuracy, precision, etc.).
        """
        try:
            import numpy as np
            from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
            from sklearn.model_selection import train_test_split
            from sklearn.metrics import accuracy_score, classification_report

            # Align feature keys
            self._feature_keys = sorted(set().union(*(s.keys() for s in samples)))
            X = np.array([
                [s.get(k, 0.0) for k in self._feature_keys] for s in samples
            ])
            y = np.array(labels)

            # Split
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )

            # Train
            if model_type == "gradient_boosting":
                model = GradientBoostingClassifier(
                    n_estimators=200, max_depth=6, random_state=42
                )
                self._model_type = "gradient_boosting"
            else:
                model = RandomForestClassifier(
                    n_estimators=200, max_depth=10, random_state=42, n_jobs=-1
                )
                self._model_type = "random_forest"

            model.fit(X_train, y_train)
            self._model = model

            # Evaluate
            y_pred = model.predict(X_test)
            accuracy = accuracy_score(y_test, y_pred)

            logger.info(
                "Model trained",
                type=model_type,
                samples=len(samples),
                accuracy=f"{accuracy:.3f}",
            )

            return {
                "accuracy": float(accuracy),
                "train_samples": len(X_train),
                "test_samples": len(X_test),
                "feature_count": len(self._feature_keys),
                "model_type": model_type,
            }

        except ImportError:
            logger.error("scikit-learn required for training")
            return {"error": "scikit-learn not available"}

    def save_model(self, path: str) -> None:
        """Save trained model to disk."""
        import pickle

        model_data = {
            "model": self._model,
            "feature_keys": self._feature_keys,
            "model_type": self._model_type,
        }
        Path(path).write_bytes(pickle.dumps(model_data))
        logger.info("Model saved", path=path)

    def _load_model(self, path: str) -> None:
        """Load a trained model from disk."""
        import pickle

        try:
            model_data = pickle.loads(Path(path).read_bytes())
            self._model = model_data["model"]
            self._feature_keys = model_data["feature_keys"]
            self._model_type = model_data["model_type"]
            logger.info("Model loaded", path=path, type=self._model_type)
        except Exception as e:
            logger.warning("Failed to load model", error=str(e))

    @property
    def is_trained(self) -> bool:
        """Check if a trained model is available."""
        return self._model is not None

    def feature_importance(self) -> list[tuple[str, float]]:
        """Get feature importances from trained model."""
        if self._model is None or not hasattr(self._model, "feature_importances_"):
            return []

        importances = self._model.feature_importances_
        paired = list(zip(self._feature_keys, importances))
        paired.sort(key=lambda x: x[1], reverse=True)
        return paired[:30]
