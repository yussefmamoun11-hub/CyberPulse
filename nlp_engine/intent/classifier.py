"""Baseline cybersecurity intent classification."""

import csv
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline


class CyberIntentClassifier:
    """TF-IDF and Logistic Regression intent classifier."""

    def __init__(self) -> None:
        self.pipeline = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        lowercase=True,
                        ngram_range=(1, 2),
                        strip_accents="unicode",
                        sublinear_tf=True,
                    ),
                ),
                (
                    "classifier",
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=42,
                    ),
                ),
            ]
        )
        self.is_trained = False

    def fit(self, texts: list[str], labels: list[str]) -> "CyberIntentClassifier":
        if len(texts) != len(labels):
            raise ValueError("texts and labels must have equal lengths")

        if len(texts) < 2:
            raise ValueError("At least two training examples are required")

        if len(set(labels)) < 2:
            raise ValueError("At least two intent categories are required")

        if any(not text.strip() for text in texts):
            raise ValueError("Training texts cannot be empty")

        self.pipeline.fit(texts, labels)
        self.is_trained = True
        return self

    def fit_csv(self, dataset_path: str | Path) -> "CyberIntentClassifier":
        dataset_path = Path(dataset_path)

        if not dataset_path.is_file():
            raise FileNotFoundError(dataset_path)

        texts = []
        labels = []

        with dataset_path.open("r", encoding="utf-8-sig", newline="") as file:
            reader = csv.DictReader(file)

            if not reader.fieldnames or not {"text", "intent"}.issubset(
                reader.fieldnames
            ):
                raise ValueError("Intent CSV must contain text and intent columns")

            for row in reader:
                text = (row.get("text") or "").strip()
                intent = (row.get("intent") or "").strip()

                if not text or not intent:
                    raise ValueError("Intent dataset contains empty fields")

                texts.append(text)
                labels.append(intent)

        return self.fit(texts, labels)

    def predict(self, text: str) -> dict:
        self._ensure_trained()

        if not text or not text.strip():
            raise ValueError("Input text cannot be empty")

        probabilities = self.pipeline.predict_proba([text])[0]
        classifier = self.pipeline.named_steps["classifier"]
        best_index = probabilities.argmax()

        return {
            "intent": str(classifier.classes_[best_index]),
            "confidence": float(probabilities[best_index]),
        }

    def predict_batch(self, texts: list[str]) -> list[dict]:
        return [self.predict(text) for text in texts]

    def save(self, path: str | Path) -> None:
        self._ensure_trained()
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.pipeline, path)

    @classmethod
    def load(cls, path: str | Path) -> "CyberIntentClassifier":
        path = Path(path)

        if not path.is_file():
            raise FileNotFoundError(path)

        instance = cls()
        instance.pipeline = joblib.load(path)
        instance.is_trained = True
        return instance

    def _ensure_trained(self) -> None:
        if not self.is_trained:
            raise RuntimeError("Train or load the classifier before prediction")
