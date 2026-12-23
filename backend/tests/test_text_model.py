from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, ClassVar

import joblib
import pytest
from app.analyzers.text_model import (
    DEFAULT_ARTIFACT_PATH,
    LAYA_QUESTIONS,
    BaselineTextModel,
    LayaTextModel,
    TextModel,
    TextModelInferenceError,
    TextModelUnavailable,
    TextPrediction,
    TextSignals,
    chunk_text,
    load_configured_text_model,
    load_text_model,
    predict_text,
    reset_text_model_cache,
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


# --- chunking and aggregation ----------------------------------------------------


def test_chunk_text_splits_long_text_within_limit() -> None:
    text = (
        "First paragraph about the meeting.\n\n"
        "Second paragraph is quite a bit longer and has several words in it.\n\n"
        "Third paragraph ends the note."
    )
    chunks = chunk_text(text, 45)
    assert len(chunks) >= 2
    assert all(0 < len(chunk) <= 45 for chunk in chunks)
    joined = " ".join(chunks)
    assert "First paragraph about the meeting." in joined
    assert "Third paragraph ends the note." in joined
    assert chunk_text("   \n\t ", 20) == []
    assert chunk_text("hello", 20, max_chunks=0) == []
    assert len(chunk_text(text, 45, max_chunks=1)) == 1
    long_word = "x" * 25
    assert [len(part) for part in chunk_text(long_word, 10)] == [10, 10, 5]


class _ChunkModel(TextModel):
    model_version = "chunk-v1"
    context_chars = 10
    threshold = 0.5

    def __init__(self) -> None:
        self.seen: list[str] = []

    def predict(self, text: str) -> TextPrediction:
        self.seen.append(text)
        if "evil" in text:
            return TextPrediction(
                p_malicious=0.9,
                label="malicious",
                model_version=self.model_version,
                signals=TextSignals(
                    is_spam=0.9,
                    is_phishing=0.85,
                    category="phishing",
                    category_probabilities={"ham": 0.05, "phishing": 0.95},
                    urgency=0.8,
                    credential_request=0.7,
                ),
            )
        return TextPrediction(
            p_malicious=0.1,
            label="benign",
            model_version=self.model_version,
            signals=TextSignals(
                is_spam=0.1,
                is_phishing=0.05,
                category="ham",
                category_probabilities={"ham": 0.9, "phishing": 0.05},
                urgency=0.2,
                credential_request=0.1,
            ),
        )


def test_predict_text_chunks_and_aggregates_by_max() -> None:
    model = _ChunkModel()
    prediction = predict_text(model, "safe text\n\nevil thing")
    assert len(model.seen) == 2
    assert all(len(chunk) <= 10 for chunk in model.seen)
    assert prediction.p_malicious == pytest.approx(0.9)
    assert prediction.label == "malicious"
    assert prediction.model_version == "chunk-v1"
    assert prediction.chunks == 2
    assert prediction.signals is not None
    assert prediction.signals.is_spam == pytest.approx(0.9)
    assert prediction.signals.is_phishing == pytest.approx(0.85)
    assert prediction.signals.category == "phishing"
    assert prediction.signals.category_probabilities == pytest.approx(
        {"ham": 0.9, "phishing": 0.95}
    )
    assert prediction.signals.urgency == pytest.approx(0.8)
    assert prediction.signals.credential_request == pytest.approx(0.7)

    empty = predict_text(model, "   ")
    assert empty.p_malicious == 0.0
    assert empty.label == "benign"
    assert empty.model_version == "chunk-v1"
    assert len(model.seen) == 2


# --- Laya adapter (fake agent with the real Laya contract) -----------------------


def _laya_payload(
    *,
    spam: float = 0.2,
    phishing: float = 0.3,
    choice: str = "phishing",
    probabilities: dict[str, float] | None = None,
    urgency: float = 1.5,
    credential: float = 0.6,
) -> dict[str, Any]:
    probs = probabilities or {"ham": 0.1, "spam": 0.2, "phishing": 0.7}
    return {
        "model": "laya-rl-agent",
        "answers": {
            "is_spam": {
                "type": "noul",
                "noul": spam,
                "confidence": 0.8,
                "answer_confidence": 0.8,
            },
            "is_phishing": {
                "type": "noul",
                "noul": phishing,
                "confidence": 0.7,
                "answer_confidence": 0.7,
            },
            "category": {
                "type": "choice",
                "choice": choice,
                "probabilities": probs,
                "confidence": 0.6,
                "answer_confidence": 0.7,
            },
            "urgency": {
                "type": "score",
                "score": urgency,
                "legend": {"0": "none", "1": "soon", "2": "hard deadline"},
                "probabilities": {"0": 0.1, "1": 0.4, "2": 0.5},
                "confidence": 0.5,
                "answer_confidence": 0.6,
            },
            "credential_request": {
                "type": "noul",
                "noul": credential,
                "confidence": 0.65,
                "answer_confidence": 0.65,
            },
        },
        "usage": {"windows": 1, "truncated": 0},
    }


class _FakeAgent:
    def __init__(self, responder: Any) -> None:
        self.responder = responder
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def predict(self, state: str, questions: dict[str, Any]) -> Any:
        self.calls.append((state, questions))
        return self.responder(state, questions)


def test_laya_adapter_parses_typed_answers_with_fake_agent() -> None:
    agent = _FakeAgent(lambda state, questions: _laya_payload())
    model = LayaTextModel(agent=agent, model_version="laya-fake")
    assert set(model.questions) == set(LAYA_QUESTIONS)
    assert model.questions["urgency"]["criteria"] == LAYA_QUESTIONS["urgency"]["criteria"]

    prediction = model.predict("some email text")
    assert prediction.p_malicious == pytest.approx(0.3)
    assert prediction.label == "benign"
    assert prediction.model_version == "laya-fake"
    assert prediction.chunks == 1
    assert prediction.signals is not None
    assert prediction.signals.is_spam == pytest.approx(0.2)
    assert prediction.signals.is_phishing == pytest.approx(0.3)
    assert prediction.signals.category == "phishing"
    assert prediction.signals.category_probabilities == pytest.approx(
        {"ham": 0.1, "spam": 0.2, "phishing": 0.7}
    )
    assert prediction.signals.urgency == pytest.approx(0.75)
    assert prediction.signals.credential_request == pytest.approx(0.6)
    assert len(agent.calls) == 1
    state, questions = agent.calls[0]
    assert state == "some email text"
    assert questions["is_phishing"]["type"] == "noul"

    strict = LayaTextModel(agent=agent, model_version="laya-fake", threshold=0.25)
    assert strict.predict("some email text").label == "malicious"
    calls_before = len(agent.calls)
    empty = model.predict("   \n")
    assert empty.p_malicious == 0.0
    assert empty.label == "benign"
    assert len(agent.calls) == calls_before


def test_laya_adapter_splits_when_laya_reports_truncated_state() -> None:
    def responder(state: str, questions: dict[str, Any]) -> dict[str, Any]:
        if len(state) > 200:
            payload = _laya_payload(spam=0.1, phishing=0.1)
            payload["usage"] = {"windows": 1, "truncated": 1}
            return payload
        if "evil" in state:
            return _laya_payload(spam=0.2, phishing=0.9, credential=0.8)
        return _laya_payload(
            spam=0.1,
            phishing=0.1,
            credential=0.1,
            choice="ham",
            probabilities={"ham": 0.9, "spam": 0.05, "phishing": 0.05},
        )

    agent = _FakeAgent(responder)
    model = LayaTextModel(agent=agent, chunk_chars=500, model_version="laya-fake")
    text = "harmless words " * 15 + "evil ending"
    prediction = model.predict(text)
    assert len(agent.calls) >= 3  # first call truncated, then one call per split part
    assert all(len(state) <= 120 for state, _ in agent.calls[1:])
    assert prediction.p_malicious == pytest.approx(0.9)
    assert prediction.label == "malicious"
    assert prediction.chunks == len(agent.calls) - 1
    assert prediction.signals is not None
    assert prediction.signals.is_phishing == pytest.approx(0.9)
    assert prediction.signals.credential_request == pytest.approx(0.8)


def test_laya_adapter_truncated_short_state_is_inference_error() -> None:
    def responder(state: str, questions: dict[str, Any]) -> dict[str, Any]:
        payload = _laya_payload()
        payload["usage"] = {"windows": 1, "truncated": 1}
        return payload

    model = LayaTextModel(agent=_FakeAgent(responder), model_version="laya-fake")
    with pytest.raises(TextModelInferenceError):
        model.predict("too short to split")


def test_laya_adapter_rejects_malformed_answers() -> None:
    def mutated(mutator: Any) -> dict[str, Any]:
        payload = copy.deepcopy(_laya_payload())
        mutator(payload["answers"])
        return payload

    bad_payloads: list[Any] = [
        "not-a-dict",
        {"answers": None},
        {"answers": {}},
        mutated(lambda a: a.pop("credential_request")),
        mutated(lambda a: a["is_phishing"].update({"abstention": "abstained"})),
        mutated(lambda a: a["is_spam"].update({"type": "choice"})),
        mutated(lambda a: a["is_spam"].update({"noul": True})),
        mutated(lambda a: a["is_spam"].update({"noul": "0.5"})),
        mutated(lambda a: a["is_spam"].update({"noul": float("nan")})),
        mutated(lambda a: a["is_spam"].update({"noul": 1.5})),
        mutated(lambda a: a["category"].update({"probabilities": {}})),
        mutated(lambda a: a["category"].update({"choice": "other"})),
        mutated(lambda a: a["category"]["probabilities"].update({"spam": -0.1})),
        mutated(lambda a: a["category"]["probabilities"].update({"spam": float("inf")})),
        mutated(lambda a: a["urgency"].update({"score": -1.0})),
        mutated(lambda a: a["urgency"].update({"score": 3.0})),
        mutated(lambda a: a["urgency"].update({"score": False})),
    ]
    for payload in bad_payloads:
        agent = _FakeAgent(lambda state, questions, p=payload: p)
        model = LayaTextModel(agent=agent, model_version="laya-fake")
        with pytest.raises(TextModelInferenceError):
            model.predict("hello")

    def exploding(state: str, questions: dict[str, Any]) -> Any:
        raise RuntimeError("native crash")

    with pytest.raises(TextModelInferenceError):
        LayaTextModel(agent=_FakeAgent(exploding), model_version="laya-fake").predict("hello")


def test_laya_adapter_unavailable_when_runtime_missing_or_load_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "laya", None)
    with pytest.raises(TextModelUnavailable):
        LayaTextModel("convaiinnovations/laya")

    def failing_agent(path: str) -> Any:
        raise RuntimeError("checkpoint download failed")

    fake_laya = SimpleNamespace(__version__="0.6.0", Agent=failing_agent)
    monkeypatch.setitem(sys.modules, "laya", fake_laya)
    with pytest.raises(TextModelUnavailable):
        LayaTextModel("convaiinnovations/laya")


def test_laya_adapter_reads_questions_json_override_from_local_checkpoint(
    tmp_path: Path,
) -> None:
    override = copy.deepcopy(LAYA_QUESTIONS["is_phishing"])
    override["instructions"] = "Fine-tuned phishing instruction?"
    (tmp_path / "questions.json").write_text(
        json.dumps({"is_phishing": override}), encoding="utf-8"
    )
    agent = _FakeAgent(lambda state, questions: _laya_payload())
    model = LayaTextModel(str(tmp_path), agent=agent, model_version="laya-fake")
    assert model.questions["is_phishing"]["instructions"] == "Fine-tuned phishing instruction?"
    assert model.questions["is_spam"] == LAYA_QUESTIONS["is_spam"]
    model.predict("hello")
    sent_questions = agent.calls[0][1]
    assert sent_questions["is_phishing"]["instructions"] == "Fine-tuned phishing instruction?"


def test_laya_adapter_validates_options() -> None:
    agent = _FakeAgent(lambda state, questions: _laya_payload())
    with pytest.raises(TextModelUnavailable):
        LayaTextModel(agent=agent, chunk_chars=0)
    with pytest.raises(TextModelUnavailable):
        LayaTextModel(agent=agent, threshold=1.5)
    with pytest.raises(TextModelUnavailable):
        LayaTextModel(agent=agent, threshold=float("nan"))


# --- configured model factory ----------------------------------------------------


def test_configured_model_factory_baseline_unknown_and_invalid() -> None:
    reset_text_model_cache()
    try:
        settings = SimpleNamespace(text_model_backend="baseline", text_model_path="")
        model = load_configured_text_model(settings)
        assert isinstance(model, BaselineTextModel)
        assert model.model_version == "tfidf-logreg-v1"
        assert load_configured_text_model(settings) is model

        missing = SimpleNamespace(
            text_model_backend="baseline", text_model_path="C:/definitely/missing.joblib"
        )
        with pytest.raises(TextModelUnavailable):
            load_configured_text_model(missing)

        unknown = SimpleNamespace(text_model_backend="mystery", text_model_path="")
        with pytest.raises(TextModelUnavailable):
            load_configured_text_model(unknown)
    finally:
        reset_text_model_cache()


def test_configured_model_factory_laya(monkeypatch: pytest.MonkeyPatch) -> None:
    reset_text_model_cache()
    loaded_paths: list[str] = []

    def agent_factory(path: str) -> _FakeAgent:
        loaded_paths.append(path)
        return _FakeAgent(lambda state, questions: _laya_payload())

    fake_laya = SimpleNamespace(__version__="0.6.0", Agent=agent_factory)
    monkeypatch.setitem(sys.modules, "laya", fake_laya)
    try:
        settings = SimpleNamespace(
            text_model_backend="laya",
            text_model_path="convaiinnovations/laya",
            text_model_threshold=0.4,
            laya_chunk_chars=800,
            text_model_version="",
        )
        model = load_configured_text_model(settings)
        assert isinstance(model, LayaTextModel)
        assert loaded_paths == ["convaiinnovations/laya"]
        assert model.model_version == "laya-0.6.0"
        assert model.threshold == 0.4
        assert model.context_chars == 800
        assert model.predict("hello").p_malicious == pytest.approx(0.3)
        assert load_configured_text_model(settings) is model
        assert loaded_paths == ["convaiinnovations/laya"]

        custom = SimpleNamespace(
            text_model_backend="laya",
            text_model_path="local-laya-ft",
            text_model_threshold=0.5,
            laya_chunk_chars=1000,
            text_model_version="laya-ft-v1",
        )
        custom_model = load_configured_text_model(custom)
        assert custom_model.model_version == "laya-ft-v1"
        assert loaded_paths[-1] == "local-laya-ft"

        bad_threshold = SimpleNamespace(
            text_model_backend="laya",
            text_model_path="x",
            text_model_threshold="not-a-number",
            laya_chunk_chars=1000,
            text_model_version="",
        )
        with pytest.raises(TextModelUnavailable):
            load_configured_text_model(bad_threshold)
    finally:
        reset_text_model_cache()
