"""Text classification model interface, baseline wrapper and Laya adapter.

The bundled TF-IDF + calibrated LogisticRegression artifact
(``app/analyzers/artifacts/text_baseline.joblib``, built by ``ml/train``) is the
default offline model. Laya (``nandhakishorm/laya`` PyPI package ``laya`` 0.6.0)
implements the same :class:`TextModel` interface behind an optional dependency:
the backend Docker image/CI stay small and offline-capable, while a deployment
with ``TEXT_MODEL_BACKEND=laya`` and the Laya runtime installed can serve the
encoder or a fine-tuned checkpoint.

Failure contract: a missing, unreadable or broken artifact/checkpoint/runtime
raises :class:`TextModelUnavailable`; an inference failure raises
:class:`TextModelInferenceError`. Callers must map both to a ``failed`` verdict
so the report is INCOMPLETE - never to a clean/safe result.
"""

from __future__ import annotations

import json
import math
import re
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

DEFAULT_ARTIFACT_PATH = Path(__file__).resolve().parent / "artifacts" / "text_baseline.joblib"
DEFAULT_MODEL_VERSION = "tfidf-logreg-v1"
MAX_INPUT_CHARS = 8_000

DEFAULT_LAYA_MODEL_ID = "convaiinnovations/laya"
DEFAULT_LAYA_CHUNK_CHARS = 1_000
DEFAULT_LAYA_THRESHOLD = 0.5
DEFAULT_MAX_CHUNKS = 24
MIN_LAYA_SPLIT_CHARS = 120
MAX_MODEL_VERSION_CHARS = 60

# Typed questions sent to Laya. ``ml/train/finetune_laya.py`` trains on the
# same schema (state = plain text, no ``subject``/``body`` field references) so
# a fine-tuned checkpoint sees exactly what the runtime sends.
LAYA_QUESTIONS: dict[str, dict[str, Any]] = {
    "is_spam": {
        "type": "noul",
        "instructions": "Is this email unsolicited spam or bulk marketing?",
        "criteria": {
            "false": "not spam: a legitimate or phishing email",
            "true": "unsolicited spam or bulk marketing",
        },
    },
    "is_phishing": {
        "type": "noul",
        "instructions": (
            "Is this email a phishing or scam attempt to steal money, credentials, "
            "or personal data?"
        ),
        "criteria": {
            "false": "a legitimate or ordinary spam email",
            "true": "phishing, scam, or fraud",
        },
    },
    "category": {
        "type": "choice",
        "instructions": "Which category best describes this email?",
        "criteria": {
            "ham": "a legitimate or ordinary email",
            "spam": "unsolicited spam or bulk marketing",
            "phishing": "a phishing or scam attempt to steal money, credentials, or personal data",
        },
    },
    "urgency": {
        "type": "score",
        "instructions": "How urgent is the request in this email?",
        "criteria": [
            "no time pressure",
            "needs attention soon",
            "blocking issue or hard deadline",
        ],
    },
    "credential_request": {
        "type": "noul",
        "instructions": (
            "Does this email ask the recipient to provide, confirm, reset or verify "
            "credentials, passwords, payment card details or other sensitive personal information?"
        ),
        "criteria": {
            "false": "no credential or sensitive-data request",
            "true": "asks for credentials or sensitive personal data",
        },
    },
}


class TextModelError(RuntimeError):
    """Base class for text model failures that must not be treated as safe."""


class TextModelUnavailable(TextModelError):
    """Model artifact or runtime dependency is missing/unusable."""


class TextModelInferenceError(TextModelError):
    """The loaded model raised while scoring an input."""


@dataclass(frozen=True)
class TextSignals:
    """Optional typed-question answers (Laya); all probabilities are 0..1."""

    is_spam: float | None = None
    is_phishing: float | None = None
    category: str | None = None
    category_probabilities: dict[str, float] = field(default_factory=dict)
    urgency: float | None = None
    credential_request: float | None = None


@dataclass(frozen=True)
class TextPrediction:
    p_malicious: float
    label: Literal["benign", "malicious"]
    model_version: str
    signals: TextSignals | None = None
    chunks: int = 1


class TextModel(ABC):
    """Common interface for text classifiers used by :class:`TextAnalyzer`."""

    model_version: str
    context_chars: int
    threshold: float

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
        self.threshold = loaded_threshold
        self.artifact_path = path
        self.model_version = str(payload.get("model_version") or DEFAULT_MODEL_VERSION)
        try:
            max_chars = int(payload.get("max_input_chars", MAX_INPUT_CHARS))
        except (TypeError, ValueError):
            max_chars = MAX_INPUT_CHARS
        self._max_chars = max_chars if max_chars > 0 else MAX_INPUT_CHARS
        self.context_chars = self._max_chars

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
        label: Literal["benign", "malicious"] = "benign"
        if probability >= self.threshold:
            label = "malicious"
        return TextPrediction(
            p_malicious=probability,
            label=label,
            model_version=self.model_version,
        )


# --- text chunking ---------------------------------------------------------------


def _split_long_piece(piece: str, max_chars: int) -> list[str]:
    """Split one oversized paragraph into pieces of at most ``max_chars``."""
    result: list[str] = []
    current = ""
    for word in piece.split():
        if len(word) > max_chars:
            if current:
                result.append(current)
                current = ""
            for start in range(0, len(word), max_chars):
                result.append(word[start : start + max_chars])
            continue
        candidate = f"{current} {word}" if current else word
        if len(candidate) <= max_chars:
            current = candidate
        else:
            if current:
                result.append(current)
            current = word
    if current:
        result.append(current)
    return result


def chunk_text(
    text: str,
    max_chars: int,
    *,
    max_chunks: int = DEFAULT_MAX_CHUNKS,
) -> list[str]:
    """Split ``text`` into chunks of at most ``max_chars`` characters.

    Paragraph boundaries are preferred, then line/word boundaries, with a hard
    cut only for an unbroken token longer than the limit. At most ``max_chunks``
    chunks are returned; callers use max aggregation across the returned chunks.
    """
    if not isinstance(text, str):
        raise TextModelInferenceError("Text model input must be a string")
    if max_chars <= 0:
        raise ValueError("max_chars must be positive")
    if max_chunks <= 0:
        return []
    normalised = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not normalised:
        return []
    paragraphs = [part.strip() for part in re.split(r"\n\s*\n", normalised) if part.strip()]
    pieces: list[str] = []
    for paragraph in paragraphs:
        if len(paragraph) <= max_chars:
            pieces.append(paragraph)
            continue
        lines = [line for line in paragraph.split("\n") if line.strip()]
        if len(lines) > 1:
            for line in lines:
                if len(line) <= max_chars:
                    pieces.append(line)
                else:
                    pieces.extend(_split_long_piece(line, max_chars))
        else:
            pieces.extend(_split_long_piece(paragraph, max_chars))
    chunks: list[str] = []
    current = ""
    for piece in pieces:
        candidate = f"{current}\n\n{piece}" if current else piece
        if len(candidate) <= max_chars:
            current = candidate
        else:
            if current:
                chunks.append(current)
            current = piece
            if len(chunks) >= max_chunks:
                break
    if current and len(chunks) < max_chunks:
        chunks.append(current)
    return chunks[:max_chunks]


def _max_optional(values: list[float | None], name: str) -> float | None:
    present = [value for value in values if value is not None]
    if not present:
        return None
    for value in present:
        if not math.isfinite(value):
            raise TextModelInferenceError(f"Text model returned a non-finite {name}")
    return max(present)


def _merge_signals(predictions: list[TextPrediction]) -> TextSignals | None:
    signals_list = [prediction.signals for prediction in predictions]
    if all(signals is None for signals in signals_list):
        return None
    if any(signals is None for signals in signals_list):
        raise TextModelInferenceError("Text model returned inconsistent typed signals")
    signals = [item for item in signals_list if item is not None]
    category_probabilities: dict[str, float] = {}
    for item in signals:
        for name, probability in item.category_probabilities.items():
            if not math.isfinite(probability):
                raise TextModelInferenceError(
                    "Text model returned a non-finite category probability"
                )
            category_probabilities[name] = max(
                category_probabilities.get(name, 0.0), float(probability)
            )
    category: str | None = None
    if category_probabilities:
        category = sorted(category_probabilities.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
    else:
        category = next((item.category for item in signals if item.category), None)
    return TextSignals(
        is_spam=_max_optional([item.is_spam for item in signals], "is_spam probability"),
        is_phishing=_max_optional(
            [item.is_phishing for item in signals], "is_phishing probability"
        ),
        category=category,
        category_probabilities=category_probabilities,
        urgency=_max_optional([item.urgency for item in signals], "urgency"),
        credential_request=_max_optional(
            [item.credential_request for item in signals], "credential_request"
        ),
    )


def _aggregate_predictions(
    predictions: list[TextPrediction],
    *,
    model_version: str,
    threshold: float,
) -> TextPrediction:
    """Max-aggregate chunk predictions into one prediction."""
    if not predictions:
        raise TextModelInferenceError("No predictions to aggregate")
    for prediction in predictions:
        if not math.isfinite(float(prediction.p_malicious)):
            raise TextModelInferenceError("Text model returned a non-finite probability")
    probability = _clamp_probability(
        max(float(prediction.p_malicious) for prediction in predictions)
    )
    label: Literal["benign", "malicious"] = "benign"
    if probability >= threshold:
        label = "malicious"
    return TextPrediction(
        p_malicious=probability,
        label=label,
        model_version=predictions[0].model_version or model_version,
        signals=_merge_signals(predictions),
        chunks=sum(max(1, prediction.chunks) for prediction in predictions),
    )


def predict_text(
    model: TextModel,
    text: str,
    *,
    max_chunks: int = DEFAULT_MAX_CHUNKS,
) -> TextPrediction:
    """Chunk ``text`` to the model context limit and aggregate by max.

    Every chunk is scored independently; the reported malicious probability and
    each typed signal is the maximum across chunks (category probabilities are
    max-aggregated per category, then argmax). A failure in any chunk raises, so
    the caller can mark the report INCOMPLETE.
    """
    if not isinstance(text, str):
        raise TextModelInferenceError("Text model input must be a string")
    chunks = chunk_text(text, model.context_chars, max_chunks=max_chunks)
    if not chunks:
        return TextPrediction(p_malicious=0.0, label="benign", model_version=model.model_version)
    predictions = [model.predict(chunk) for chunk in chunks]
    threshold = float(getattr(model, "threshold", 0.5))
    return _aggregate_predictions(
        predictions,
        model_version=model.model_version,
        threshold=threshold,
    )


# --- Laya adapter ----------------------------------------------------------------


def _resolve_laya_questions(
    model_path: str,
    explicit: Mapping[str, Any] | None,
) -> dict[str, dict[str, Any]]:
    """Canonical schema merged with an explicit override or local questions.json."""
    schema: dict[str, dict[str, Any]] = {
        qid: json.loads(json.dumps(question)) for qid, question in LAYA_QUESTIONS.items()
    }
    override: Any = None
    if explicit is not None:
        override = explicit
    else:
        local_dir = Path(model_path)
        if local_dir.is_dir():
            questions_file = local_dir / "questions.json"
            if questions_file.is_file():
                try:
                    override = json.loads(questions_file.read_text(encoding="utf-8"))
                except Exception:
                    override = None
    if isinstance(override, Mapping):
        for qid, question in override.items():
            if qid in schema and isinstance(question, Mapping):
                schema[qid] = json.loads(json.dumps(dict(question)))
    return schema


def _require_answer(
    answers: Mapping[str, Any],
    qid: str,
    expected_type: str,
) -> Mapping[str, Any]:
    answer = answers.get(qid)
    if not isinstance(answer, Mapping):
        raise TextModelInferenceError(f"Laya answer for {qid} is missing")
    if answer.get("abstention") == "abstained":
        raise TextModelInferenceError(f"Laya abstained on {qid}")
    answer_type = answer.get("type")
    if answer_type is not None and answer_type != expected_type:
        raise TextModelInferenceError(f"Laya answer for {qid} has the wrong type")
    return answer


def _answer_noul(answers: Mapping[str, Any], qid: str) -> float:
    answer = _require_answer(answers, qid, "noul")
    value = answer.get("noul")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TextModelInferenceError(f"Laya answer for {qid} has no probability")
    probability = float(value)
    if not math.isfinite(probability) or not 0.0 <= probability <= 1.0:
        raise TextModelInferenceError(f"Laya answer for {qid} is outside 0..1")
    return probability


def _answer_choice(answers: Mapping[str, Any], qid: str) -> tuple[str, dict[str, float]]:
    answer = _require_answer(answers, qid, "choice")
    choice = answer.get("choice")
    if not isinstance(choice, str) or not choice:
        raise TextModelInferenceError(f"Laya answer for {qid} has no choice")
    raw_probabilities = answer.get("probabilities")
    if not isinstance(raw_probabilities, Mapping) or not raw_probabilities:
        raise TextModelInferenceError(f"Laya answer for {qid} has no probabilities")
    probabilities: dict[str, float] = {}
    for key, value in raw_probabilities.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TextModelInferenceError(f"Laya answer for {qid} has an invalid probability")
        probability = float(value)
        if not math.isfinite(probability) or not 0.0 <= probability <= 1.0:
            raise TextModelInferenceError(f"Laya answer for {qid} is outside 0..1")
        probabilities[str(key)] = probability
    if choice not in probabilities or sum(probabilities.values()) <= 0.0:
        raise TextModelInferenceError(f"Laya answer for {qid} is inconsistent")
    return choice, probabilities


def _answer_score(
    answers: Mapping[str, Any],
    qid: str,
    *,
    levels: int,
) -> float:
    answer = _require_answer(answers, qid, "score")
    raw_score = answer.get("score")
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
        raise TextModelInferenceError(f"Laya answer for {qid} has no score")
    score = float(raw_score)
    if not math.isfinite(score) or score < 0.0:
        raise TextModelInferenceError(f"Laya answer for {qid} is invalid")
    legend = answer.get("legend")
    upper = float(max(1, levels - 1))
    if isinstance(legend, (Mapping, list, tuple)) and legend:
        upper = float(max(1, len(legend) - 1))
    if score > upper + 1e-6:
        raise TextModelInferenceError(f"Laya answer for {qid} is above the score range")
    return min(1.0, max(0.0, score / upper))


class LayaTextModel(TextModel):
    """Adapter over ``laya.Agent.predict(state, questions)``.

    The real runtime is imported lazily and only when no ``agent`` is injected;
    missing ``laya``/torch or an unloadable checkpoint raises
    :class:`TextModelUnavailable`. Tests inject a fake agent with the same
    ``predict(state, questions) -> {"answers": {...}}`` contract.
    """

    def __init__(
        self,
        model_path: str | None = None,
        *,
        agent: Any | None = None,
        chunk_chars: int = DEFAULT_LAYA_CHUNK_CHARS,
        threshold: float = DEFAULT_LAYA_THRESHOLD,
        model_version: str | None = None,
        questions: Mapping[str, Any] | None = None,
    ) -> None:
        if not isinstance(chunk_chars, int) or chunk_chars <= 0:
            raise TextModelUnavailable("Laya chunk size must be a positive integer")
        if not math.isfinite(threshold) or not 0.0 <= threshold <= 1.0:
            raise TextModelUnavailable("Laya threshold is outside 0..1")
        self._model_path = (model_path or DEFAULT_LAYA_MODEL_ID).strip() or DEFAULT_LAYA_MODEL_ID
        self.context_chars = chunk_chars
        self.threshold = float(threshold)
        self._questions = _resolve_laya_questions(self._model_path, questions)
        if agent is not None:
            self._agent: Any = agent
            self.model_version = (model_version or "laya-fake")[:MAX_MODEL_VERSION_CHARS]
            return
        try:
            import laya
        except Exception as exc:
            raise TextModelUnavailable("Laya runtime is not installed") from exc
        try:
            loaded = laya.Agent(self._model_path)
        except Exception as exc:
            raise TextModelUnavailable("Laya model could not be loaded") from exc
        self._agent = loaded
        package_version = getattr(laya, "__version__", None)
        default_version = (
            f"laya-{package_version}"
            if isinstance(package_version, str) and package_version
            else "laya"
        )
        self.model_version = (model_version or default_version)[:MAX_MODEL_VERSION_CHARS]

    @property
    def questions(self) -> dict[str, dict[str, Any]]:
        return self._questions

    @staticmethod
    def _usage_truncated(raw_result: Mapping[str, Any]) -> bool:
        usage = raw_result.get("usage")
        if not isinstance(usage, Mapping):
            return False
        value = usage.get("truncated")
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return math.isfinite(float(value)) and float(value) > 0.0
        return False

    def _predict_once(self, sample: str) -> tuple[TextPrediction, bool]:
        try:
            raw_result = self._agent.predict(sample, self._questions)
        except Exception as exc:
            raise TextModelInferenceError("Laya inference failed") from exc
        if not isinstance(raw_result, Mapping):
            raise TextModelInferenceError("Laya returned an invalid result")
        answers = raw_result.get("answers")
        if not isinstance(answers, Mapping):
            raise TextModelInferenceError("Laya returned no answers")
        is_spam = _answer_noul(answers, "is_spam")
        is_phishing = _answer_noul(answers, "is_phishing")
        category, category_probabilities = _answer_choice(answers, "category")
        urgency_levels = len(self._questions.get("urgency", {}).get("criteria", []) or [0, 1, 2])
        urgency = _answer_score(answers, "urgency", levels=urgency_levels)
        credential_request = _answer_noul(answers, "credential_request")
        probability = max(is_spam, is_phishing)
        label: Literal["benign", "malicious"] = "benign"
        if probability >= self.threshold:
            label = "malicious"
        prediction = TextPrediction(
            p_malicious=probability,
            label=label,
            model_version=self.model_version,
            signals=TextSignals(
                is_spam=is_spam,
                is_phishing=is_phishing,
                category=category,
                category_probabilities=category_probabilities,
                urgency=urgency,
                credential_request=credential_request,
            ),
            chunks=1,
        )
        return prediction, self._usage_truncated(raw_result)

    def predict(self, text: str) -> TextPrediction:
        if not isinstance(text, str):
            raise TextModelInferenceError("Text model input must be a string")
        sample = text.strip()
        if not sample:
            return TextPrediction(p_malicious=0.0, label="benign", model_version=self.model_version)
        if len(sample) > self.context_chars:
            chunks = chunk_text(sample, self.context_chars)
            parts = [self.predict(chunk) for chunk in chunks]
            return _aggregate_predictions(
                parts,
                model_version=self.model_version,
                threshold=self.threshold,
            )
        prediction, truncated = self._predict_once(sample)
        if not truncated:
            return prediction
        # Laya reports when the encoder had to drop part of the state. Rather
        # than silently scoring a truncated chunk, split it and score the parts
        # (max aggregation); a state that still truncates at the floor is an
        # honest inference failure -> INCOMPLETE report.
        if len(sample) <= MIN_LAYA_SPLIT_CHARS:
            raise TextModelInferenceError("Laya truncated a short state")
        pieces = _split_long_piece(sample, max(1, len(sample) // 2))
        if len(pieces) < 2:
            middle = len(sample) // 2
            pieces = [sample[:middle], sample[middle:]]
        parts = [self.predict(piece) for piece in pieces if piece.strip()]
        return _aggregate_predictions(
            parts,
            model_version=self.model_version,
            threshold=self.threshold,
        )


# --- configured model factory ----------------------------------------------------


_MODEL_CACHE: dict[tuple[str, str, float, int, str], TextModel] = {}


def reset_text_model_cache() -> None:
    """Drop cached models (used by tests after changing settings)."""
    _MODEL_CACHE.clear()


def load_configured_text_model(settings: Any | None = None) -> TextModel:
    """Load the text model selected by ``TEXT_MODEL_BACKEND`` settings.

    ``baseline`` (default) loads the bundled joblib artifact; ``laya`` loads a
    Laya process/checkpoint through the optional ``laya`` dependency.
    """
    if settings is None:
        from app.core.config import get_settings

        settings = get_settings()
    backend = str(getattr(settings, "text_model_backend", "baseline") or "baseline")
    backend = backend.strip().lower() or "baseline"
    path = str(getattr(settings, "text_model_path", "") or "").strip()
    if backend in {"baseline", "tfidf", "tfidf-logreg"}:
        key = ("baseline", path, 0.0, 0, "")
        cached = _MODEL_CACHE.get(key)
        if cached is None:
            cached = BaselineTextModel(path or None)
            _MODEL_CACHE[key] = cached
        return cached
    if backend == "laya":
        try:
            threshold = float(getattr(settings, "text_model_threshold", DEFAULT_LAYA_THRESHOLD))
            chunk_chars = int(getattr(settings, "laya_chunk_chars", DEFAULT_LAYA_CHUNK_CHARS))
        except (TypeError, ValueError) as exc:
            raise TextModelUnavailable("Laya settings are invalid") from exc
        version = str(getattr(settings, "text_model_version", "") or "").strip()
        key = ("laya", path, threshold, chunk_chars, version)
        cached = _MODEL_CACHE.get(key)
        if cached is None:
            cached = LayaTextModel(
                path or None,
                chunk_chars=chunk_chars,
                threshold=threshold,
                model_version=version or None,
            )
            _MODEL_CACHE[key] = cached
        return cached
    raise TextModelUnavailable(f"Unknown text model backend: {backend!r}")


def load_text_model(
    artifact_path: Path | str | None = None,
    *,
    threshold: float | None = None,
) -> BaselineTextModel:
    """Load the bundled baseline; raises :class:`TextModelUnavailable` if missing."""
    return BaselineTextModel(artifact_path, threshold=threshold)
