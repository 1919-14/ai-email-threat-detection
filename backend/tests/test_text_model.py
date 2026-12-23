from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

import joblib
import pytest
from app.analyzers.text_model import (
    DEFAULT_ARTIFACT_PATH,
    BaselineTextModel,
    TextModelInferenceError,
    TextModelUnavailable,
    load_text_model,
)


def test_bundled_artifact_exists_and_is_tracked_source() -> None:
    assert DEFAULT_ARTIFACT_PATH.is_file()
    assert DEFAULT_ARTIFACT_PATH.stat().st_size > 50_000


def test_bundled_model_loads_and_scores_known_examples() -> None:
    model = load_text_model()
    assert model.model_version == "tfidf-logreg-v1"
    assert 0.0 < model.threshold < 1.0

    phishing = model.predict(
        "Urgent: your account will be suspended within 24 hours. "
        "Verify your account immediately and confirm your password at https://paypa1.example/login"
    )
    assert phishing.label == "malicious"
    assert phishing.p_malicious >= model.threshold
    assert phishing.model_version == model.model_version

    meeting = model.predict(
        "Project sync notes Friday\n\nHi team, here are the notes from our meeting. Thanks, Priya"
    )
    assert meeting.label == "benign"
    assert meeting.p_malicious < model.threshold
    assert 0.0 <= meeting.p_malicious <= 1.0


def test_predict_empty_text_returns_zero_without_model_call() -> None:
    prediction = load_text_model().predict("   \n\t ")
    assert prediction.p_malicious == 0.0
    assert prediction.label == "benign"


def test_predict_rejects_non_string_input() -> None:
    with pytest.raises(TextModelInferenceError):
        load_text_model().predict(None)  # type: ignore[arg-type]


def test_missing_artifact_raises_unavailable(tmp_path: Path) -> None:
    with pytest.raises(TextModelUnavailable):
        BaselineTextModel(tmp_path / "missing.joblib")


def test_corrupt_artifact_raises_unavailable(tmp_path: Path) -> None:
    path = tmp_path / "broken.joblib"
    path.write_bytes(b"not a joblib artifact")
    with pytest.raises(TextModelUnavailable):
        BaselineTextModel(path)


def test_invalid_artifact_payloads_raise_unavailable(tmp_path: Path) -> None:
    path = tmp_path / "invalid.joblib"
    joblib.dump({"threshold": 0.5}, path)
    with pytest.raises(TextModelUnavailable):
        BaselineTextModel(path)
    joblib.dump({"pipeline": object(), "threshold": 0.5}, path)
    with pytest.raises(TextModelUnavailable):
        BaselineTextModel(path)
    joblib.dump({"pipeline": _StubPipeline(0.3), "threshold": 2.0}, path)
    with pytest.raises(TextModelUnavailable):
        BaselineTextModel(path)


class _StubPipeline:
    classes_: ClassVar[list[int]] = [0, 1]

    def __init__(self, probability: float, *, explode: bool = False) -> None:
        self.probability = probability
        self.explode = explode

    def predict_proba(self, texts: list[str]) -> Any:
        if self.explode:
            raise RuntimeError("boom")
        return [[1.0 - self.probability, self.probability] for _ in texts]


def _write_artifact(tmp_path: Path, pipeline: Any, **overrides: Any) -> Path:
    path = tmp_path / "model.joblib"
    payload: dict[str, Any] = {
        "pipeline": pipeline,
        "threshold": 0.5,
        "model_version": "stub-v1",
        "max_input_chars": 50,
    }
    payload.update(overrides)
    joblib.dump(payload, path)
    return path


def test_label_follows_threshold_and_probability_is_clamped(tmp_path: Path) -> None:
    path = _write_artifact(tmp_path, _StubPipeline(0.5), threshold=0.5)
    model = BaselineTextModel(path)
    assert model.predict("hello").label == "malicious"
    above = BaselineTextModel(_write_artifact(tmp_path, _StubPipeline(1.5)))
    assert above.predict("hello").p_malicious == 1.0
    below = BaselineTextModel(_write_artifact(tmp_path, _StubPipeline(-0.2)))
    assert below.predict("hello").p_malicious == 0.0
    assert below.predict("hello").label == "benign"


def test_inference_failure_raises_typed_error_not_clean_result(tmp_path: Path) -> None:
    path = _write_artifact(tmp_path, _StubPipeline(0.2, explode=True))
    with pytest.raises(TextModelInferenceError):
        BaselineTextModel(path).predict("hello")


def test_non_finite_probability_raises_inference_error(tmp_path: Path) -> None:
    path = _write_artifact(tmp_path, _StubPipeline(float("nan")))
    with pytest.raises(TextModelInferenceError):
        BaselineTextModel(path).predict("hello")


def test_threshold_override_is_validated(tmp_path: Path) -> None:
    path = _write_artifact(tmp_path, _StubPipeline(0.4))
    model = BaselineTextModel(path, threshold=0.3)
    assert model.threshold == 0.3
    assert model.predict("hello").label == "malicious"
    with pytest.raises(TextModelUnavailable):
        BaselineTextModel(path, threshold=1.5)
