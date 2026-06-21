from __future__ import annotations

import unittest

from phishing_detector import EmailFeatureExtractor, load_dataset, train_and_evaluate


class PhishingDetectorTests(unittest.TestCase):
    def test_feature_extractor_returns_numeric_features(self) -> None:
        extractor = EmailFeatureExtractor()
        features = extractor.transform([
            "Urgent: verify your account at https://example.com now!",
        ])
        self.assertEqual(features.shape, (1, 8))
        self.assertGreater(features[0][0], 0)
        self.assertGreater(features[0][1], 0)

    def test_training_pipeline_runs_on_dataset(self) -> None:
        emails, labels = load_dataset("dataset.csv")
        _, evaluation, _ = train_and_evaluate(emails, labels)
        self.assertGreaterEqual(evaluation.accuracy, 0.75)


if __name__ == "__main__":
    unittest.main()
