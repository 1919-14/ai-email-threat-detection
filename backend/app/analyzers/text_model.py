"""Text classification model interface and the bundled baseline wrapper.

Phase 4.1 ships the TF-IDF + calibrated LogisticRegression baseline artifact
(``ml/artifacts`` source, bundled at ``app/analyzers/artifacts/text_baseline.joblib``).
Laya will implement the same :class:`TextModel` interface in Phase 4.2.

Failure contract: a missing, unreadable or broken artifact raises
:class:`TextModelUnavailable`; an inference failure raises
:class:`TextModelInferenceError`. Callers must map both to a ``failed``
verdict so the report is INCOMPLETE - never to a clean/safe result.
"""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

DEFAULT_ARTIFACT_PATH = Path(__file__).resolve().parent / "artifacts" / "text_baseline.joblib"
DEFAULT_MODEL_VERSION = "tfidf-logreg-v1"
MAX_INPUT_CHARS = 8_000


class TextModelError(RuntimeError):
    """Base class for text model failures that must not be treated as safe."""


class TextModelUnavailable(TextModelError):
    """Model artifact or runtime dependency is missing/unusable."""


class TextModelInferenceError(TextModelError):
    """The loaded model raised while scoring an input."""


@dataclass(frozen=True)
class TextPrediction:
    p_malicious: float
    label: Literal["benign", "malicious"]
    model_version: str


class TextModel(ABC):
    """Common interface for text classifiers used by :class:`TextAnalyzer`."""

    model_version: str

    @abstractmethod
    def predict(self, text: str) -> TextPrediction:
        """Return the calibrated probability that ``text`` is spam/phishing."""


def _clamp_probability(value: float) -> float:
    if not math.isfinite(value):
        raise TextModelInferenceError("Text model returned a non-finite probability")
    return min(1.0, max(0.0, float(value)))


class BaselineTextModel(TextModel):
    """Calibrated sparse-text baseline loaded from a joblib artifact."""

    def __init__(
        self,
        artifact_path: Path | str | None = None,
        *,
        threshold: float | None = None,
    ) -> None:
        path = Path(artifact_path) if artifact_path is not None else DEFAULT_ARTIFACT_PATH
        if not path.is_file():
            raise TextModelUnavailable("Text model artifact is not available")
        try:
            import joblib
        except Exception as exc:  # pragma: no cover - dependency is pinned
            raise TextModelUnavailable("Text model runtime is not installed") from exc
        try:
            payload = joblib.load(path)
        except Exception as exc:
            raise TextModelUnavailable("Text model artifact could not be loaded") from exc
        if not isinstance(payload, dict):
            raise TextModelUnavailable("Text model artifact is invalid")
        pipeline: Any = payload.get("pipeline")
        if pipeline is None or not hasattr(pipeline, "predict_proba"):
            raise TextModelUnavailable("Text model artifact is invalid")
        try:
            loaded_threshold = float(payload.get("threshold", 0.5))
        except (TypeError, ValueError) as exc:
            raise TextModelUnavailable("Text model artifact has an invalid threshold") from exc
        if threshold is not None:
            loaded_threshold = float(threshold)
        if not math.isfinite(loaded_threshold) or not 0.0 <= loaded_threshold <= 1.0:
            raise TextModelUnavailable("Text model threshold is outside 0..1")
        self._pipeline: Any = pipeline
        self._threshold = loaded_threshold
        self.artifact_path = path
        self.model_version = str(payload.get("model_version") or DEFAULT_MODEL_VERSION)
        try:
            max_chars = int(payload.get("max_input_chars", MAX_INPUT_CHARS))
        except (TypeError, ValueError):
            max_chars = MAX_INPUT_CHARS
        self._max_chars = max_chars if max_chars > 0 else MAX_INPUT_CHARS

    @property
    def threshold(self) -> float:
        return self._threshold

    def predict(self, text: str) -> TextPrediction:
        if not isinstance(text, str):
            raise TextModelInferenceError("Text model input must be a string")
        sample = text.strip()[: self._max_chars]
        if not sample:
            return TextPrediction(p_malicious=0.0, label="benign", model_version=self.model_version)
        try:
            probabilities = self._pipeline.predict_proba([sample])
            row = probabilities[0]
            classes = list(getattr(self._pipeline, "classes_", [0, 1]))
            if 1 in classes:
                column = classes.index(1)
            elif len(row) > 1:
                column = 1
            else:
                raise TextModelInferenceError("Text model returned no malicious class column")
            probability = _clamp_probability(float(row[column]))
        except TextModelError:
            raise
        except Exception as exc:
            raise TextModelInferenceError("Text model inference failed") from exc
        label: Literal["benign", "malicious"] = (
            "malicious" if probability >= self._threshold else "benign"
        )
        return TextPrediction(
            p_malicious=probability,
            label=label,
            model_version=self.model_version,
        )


def load_text_model(
    artifact_path: Path | str | None = None,
    *,
    threshold: float | None = None,
) -> BaselineTextModel:
    """Load the bundled baseline; raises :class:`TextModelUnavailable` if missing."""
    return BaselineTextModel(artifact_path, threshold=threshold)
