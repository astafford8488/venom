"""Example: Train the malware classifier on labeled samples.

Demonstrates:
    - Generating training features from samples
    - Training a Random Forest classifier
    - Evaluating model performance
    - Making predictions on new samples
"""

from venom.neural.classifier import MalwareClassifier


def main() -> None:
    classifier = MalwareClassifier()

    # Simulated training data (feature vectors + labels)
    # In production, these would come from StaticAnalyzer.extract_features()
    samples = [
        # Benign samples
        {"entropy": 3.2, "file_size": 45000, "url_count": 0, "ip_count": 0,
         "registry_count": 0, "suspicious_import_count": 0, "suspicious_import_ratio": 0.0,
         "printable_ratio": 0.75, "mz_count": 1, "max_section_entropy": 5.5},
        {"entropy": 4.1, "file_size": 120000, "url_count": 0, "ip_count": 0,
         "registry_count": 1, "suspicious_import_count": 1, "suspicious_import_ratio": 0.02,
         "printable_ratio": 0.65, "mz_count": 1, "max_section_entropy": 5.8},
        {"entropy": 3.8, "file_size": 80000, "url_count": 0, "ip_count": 0,
         "registry_count": 0, "suspicious_import_count": 0, "suspicious_import_ratio": 0.0,
         "printable_ratio": 0.8, "mz_count": 1, "max_section_entropy": 4.2},

        # Trojan samples
        {"entropy": 7.2, "file_size": 95000, "url_count": 3, "ip_count": 2,
         "registry_count": 4, "suspicious_import_count": 8, "suspicious_import_ratio": 0.35,
         "printable_ratio": 0.25, "mz_count": 1, "max_section_entropy": 7.5},
        {"entropy": 6.8, "file_size": 150000, "url_count": 2, "ip_count": 3,
         "registry_count": 5, "suspicious_import_count": 12, "suspicious_import_ratio": 0.4,
         "printable_ratio": 0.3, "mz_count": 2, "max_section_entropy": 7.2},
        {"entropy": 7.5, "file_size": 200000, "url_count": 5, "ip_count": 1,
         "registry_count": 3, "suspicious_import_count": 10, "suspicious_import_ratio": 0.3,
         "printable_ratio": 0.2, "mz_count": 1, "max_section_entropy": 7.8},

        # Ransomware samples
        {"entropy": 7.8, "file_size": 300000, "url_count": 1, "ip_count": 1,
         "registry_count": 2, "suspicious_import_count": 6, "suspicious_import_ratio": 0.25,
         "printable_ratio": 0.15, "mz_count": 1, "max_section_entropy": 7.9},
        {"entropy": 7.6, "file_size": 250000, "url_count": 0, "ip_count": 1,
         "registry_count": 3, "suspicious_import_count": 5, "suspicious_import_ratio": 0.2,
         "printable_ratio": 0.18, "mz_count": 1, "max_section_entropy": 7.7},
    ]

    labels = [
        "benign", "benign", "benign",
        "trojan", "trojan", "trojan",
        "ransomware", "ransomware",
    ]

    # Repeat to meet minimum sample size
    samples = samples * 5
    labels = labels * 5

    print("=" * 70)
    print("  VENOM Classifier Training Demo")
    print("=" * 70)

    # Train
    metrics = classifier.train(samples, labels, model_type="random_forest")
    print(f"\n  Training Results:")
    print(f"    Accuracy:  {metrics['accuracy']:.1%}")
    print(f"    Samples:   {metrics['train_samples']} train / {metrics['test_samples']} test")
    print(f"    Features:  {metrics['feature_count']}")
    print(f"    Model:     {metrics['model_type']}")

    # Feature importance
    importance = classifier.feature_importance()
    if importance:
        print(f"\n  Top Features:")
        for name, score in importance[:10]:
            bar = "█" * int(score * 50)
            print(f"    {name:<30} {bar} {score:.3f}")

    # Predict on new sample
    print(f"\n  Predictions on new sample:")
    predictions = classifier.predict({
        "entropy": 7.3, "file_size": 180000, "url_count": 4, "ip_count": 2,
        "registry_count": 3, "suspicious_import_count": 9, "suspicious_import_ratio": 0.35,
        "printable_ratio": 0.22, "mz_count": 1, "max_section_entropy": 7.4,
    })
    for pred in predictions[:5]:
        print(f"    {pred['label']:<15} {pred['confidence']:.1%}  ({pred['model']})")


if __name__ == "__main__":
    main()
