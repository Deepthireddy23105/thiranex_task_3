from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline


PHISHING_KEYWORDS = (
    "urgent",
    "verify",
    "password",
    "login",
    "account",
    "bank",
    "click",
    "update",
    "confirm",
    "security",
    "suspend",
    "limited",
    "action required",
    "reset",
    "invoice",
    "gift card",
    "reward",
    "prize",
)


@dataclass(frozen=True)
class EvaluationResult:
    accuracy: float
    confusion_matrix: np.ndarray
    labels: tuple[str, str]


class EmailFeatureExtractor(BaseEstimator, TransformerMixin):
    def fit(self, X: Iterable[str], y: object = None) -> "EmailFeatureExtractor":
        return self

    def transform(self, X: Iterable[str]) -> np.ndarray:
        rows = []
        for email in X:
            text = email or ""
            lower = text.lower()
            letter_count = sum(character.isalpha() for character in text)
            uppercase_count = sum(character.isupper() for character in text)
            uppercase_ratio = uppercase_count / letter_count if letter_count else 0.0

            url_count = len(re.findall(r"https?://|www\.", lower))
            keyword_hits = sum(keyword in lower for keyword in PHISHING_KEYWORDS)
            suspicious_ip_url = int(bool(re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", lower)))
            exclamation_count = text.count("!")
            dollar_count = text.count("$")
            attachment_mentions = int("attachment" in lower or ".zip" in lower or ".exe" in lower)
            rows.append(
                [
                    url_count,
                    keyword_hits,
                    suspicious_ip_url,
                    exclamation_count,
                    dollar_count,
                    uppercase_ratio,
                    attachment_mentions,
                    len(text),
                ]
            )

        return np.asarray(rows, dtype=float)


def load_dataset(csv_path: str | Path) -> tuple[list[str], list[str]]:
    path = Path(csv_path)
    emails: list[str] = []
    labels: list[str] = []

    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            labels.append(row["label"].strip())
            emails.append(row["email"].strip())

    return emails, labels


def build_pipeline() -> Pipeline:
    features = FeatureUnion(
        [
            ("text", TfidfVectorizer(stop_words="english", ngram_range=(1, 2), max_features=2500)),
            ("signals", EmailFeatureExtractor()),
        ]
    )

    classifier = LogisticRegression(max_iter=2000, class_weight="balanced", random_state=42)
    return Pipeline(
        [
            ("features", features),
            ("classifier", classifier),
        ]
    )


def train_and_evaluate(emails: list[str], labels: list[str]) -> tuple[Pipeline, EvaluationResult, tuple[list[str], list[str], list[str], list[str]]]:
    x_train, x_test, y_train, y_test = train_test_split(
        emails,
        labels,
        test_size=0.3,
        random_state=42,
        stratify=labels,
    )

    pipeline = build_pipeline()
    pipeline.fit(x_train, y_train)

    predictions = pipeline.predict(x_test)
    matrix = confusion_matrix(y_test, predictions, labels=["Phishing", "Safe"])
    result = EvaluationResult(
        accuracy=accuracy_score(y_test, predictions),
        confusion_matrix=matrix,
        labels=("Phishing", "Safe"),
    )
    return pipeline, result, (x_train, x_test, y_train, y_test)


def predict_email(model: Pipeline, email_text: str) -> str:
    return model.predict([email_text])[0]


def format_evaluation(result: EvaluationResult) -> str:
    return (
        f"Accuracy: {result.accuracy:.2%}\n"
        f"Confusion matrix (rows: actual Phishing/Safe, cols: predicted Phishing/Safe):\n"
        f"{result.confusion_matrix}"
    )
