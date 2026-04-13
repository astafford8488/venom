"""Tests for neural malware classifier."""

import pytest
from venom.neural.classifier import MalwareClassifier, MALWARE_FAMILIES


@pytest.fixture
def classifier() -> MalwareClassifier:
    return MalwareClassifier()


class TestHeuristicClassification:
    def test_benign_features(self, classifier: MalwareClassifier) -> None:
        features = {
            "entropy": 4.0,
            "file_size": 50000.0,
            "suspicious_import_count": 0.0,
            "suspicious_import_ratio": 0.0,
            "url_count": 0.0,
            "ip_count": 0.0,
            "registry_count": 0.0,
            "printable_ratio": 0.8,
            "mz_count": 1.0,
        }
        predictions = classifier.predict(features)
        assert len(predictions) > 0
        assert predictions[0]["label"] == "benign"

    def test_trojan_features(self, classifier: MalwareClassifier) -> None:
        features = {
            "entropy": 7.5,
            "file_size": 100000.0,
            "suspicious_import_count": 10.0,
            "suspicious_import_ratio": 0.4,
            "url_count": 3.0,
            "ip_count": 2.0,
            "registry_count": 5.0,
            "printable_ratio": 0.3,
            "mz_count": 1.0,
        }
        predictions = classifier.predict(features)
        assert len(predictions) > 0
        # Trojan or backdoor should rank high
        top_labels = [p["label"] for p in predictions[:3]]
        assert "trojan" in top_labels or "backdoor" in top_labels

    def test_dropper_features(self, classifier: MalwareClassifier) -> None:
        features = {
            "entropy": 7.2,
            "mz_count": 3.0,  # Multiple embedded PEs
            "suspicious_import_count": 5.0,
            "url_count": 1.0,
        }
        predictions = classifier.predict(features)
        top_labels = [p["label"] for p in predictions[:3]]
        assert "dropper" in top_labels

    def test_empty_features(self, classifier: MalwareClassifier) -> None:
        predictions = classifier.predict({})
        assert len(predictions) > 0

    def test_prediction_format(self, classifier: MalwareClassifier) -> None:
        predictions = classifier.predict({"entropy": 5.0})
        for pred in predictions:
            assert "label" in pred
            assert "confidence" in pred
            assert 0 <= pred["confidence"] <= 1.0

    def test_all_families_recognized(self) -> None:
        assert "benign" in MALWARE_FAMILIES
        assert "trojan" in MALWARE_FAMILIES
        assert "ransomware" in MALWARE_FAMILIES
        assert len(MALWARE_FAMILIES) >= 10


class TestModelState:
    def test_not_trained_by_default(self, classifier: MalwareClassifier) -> None:
        assert classifier.is_trained is False

    def test_feature_importance_empty_without_model(self, classifier: MalwareClassifier) -> None:
        assert classifier.feature_importance() == []


class TestTraining:
    def test_train_random_forest(self) -> None:
        classifier = MalwareClassifier()
        samples = [
            {"entropy": 3.0, "url_count": 0.0, "suspicious_import_count": 0.0},
            {"entropy": 3.5, "url_count": 0.0, "suspicious_import_count": 1.0},
            {"entropy": 7.5, "url_count": 5.0, "suspicious_import_count": 10.0},
            {"entropy": 7.8, "url_count": 3.0, "suspicious_import_count": 8.0},
            {"entropy": 4.0, "url_count": 0.0, "suspicious_import_count": 0.0},
            {"entropy": 7.2, "url_count": 2.0, "suspicious_import_count": 6.0},
        ] * 5  # Repeat for minimum sample size

        labels = ["benign", "benign", "trojan", "trojan", "benign", "trojan"] * 5

        metrics = classifier.train(samples, labels, model_type="random_forest")
        assert "accuracy" in metrics
        assert classifier.is_trained is True

        # Predictions should now use the trained model
        predictions = classifier.predict(
            {"entropy": 7.5, "url_count": 4.0, "suspicious_import_count": 9.0}
        )
        assert predictions[0]["model"] == "random_forest"
