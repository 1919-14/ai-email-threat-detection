from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from app.analyzers.text_model import LAYA_QUESTIONS
from ml.eval.evaluate_laya import (
    checkpoint_info,
    evaluate_variant,
    load_runtime_text_model_module,
    parse_variant,
    render_markdown,
    summarize_variant,
    training_report_summary,
    write_reports,
)
from ml.train.finetune_laya import (
    LAYA_TRAIN_QUESTIONS,
    convert_row,
    gold_for_category,
    sha256_file,
    write_laya_splits,
)


def _processed_row(
    category: str = "ham",
    *,
    row_id: str = "row-1",
    text: str = "Subject\n\nBody text",
) -> dict[str, Any]:
    return {
        "id": row_id,
        "source": "test",
        "category": category,
        "label": 0 if category == "ham" else 1,
        "text": text,
        "dedupe_hash": "abc",
    }


def test_laya_train_questions_match_runtime_schema() -> None:
    assert LAYA_TRAIN_QUESTIONS == LAYA_QUESTIONS
    assert set(LAYA_TRAIN_QUESTIONS) == {
        "is_spam",
        "is_phishing",
        "category",
        "urgency",
        "credential_request",
    }


def test_gold_for_category_is_one_hot_and_rejects_unknown() -> None:
    gold = gold_for_category("phishing")
    assert gold["is_spam"]["probabilities"] == {"false": 1.0, "true": 0.0}
    assert gold["is_phishing"]["probabilities"] == {"false": 0.0, "true": 1.0}
    assert gold["category"]["probabilities"] == {"ham": 0.0, "spam": 0.0, "phishing": 1.0}
    for probabilities in gold.values():
        assert sum(probabilities["probabilities"].values()) == pytest.approx(1.0)
    spam = gold_for_category("spam")
    assert spam["is_spam"]["probabilities"] == {"false": 0.0, "true": 1.0}
    assert spam["is_phishing"]["probabilities"] == {"false": 1.0, "true": 0.0}
    ham = gold_for_category("ham")
    assert ham["is_spam"]["probabilities"] == {"false": 1.0, "true": 0.0}
    assert ham["category"]["probabilities"] == {"ham": 1.0, "spam": 0.0, "phishing": 0.0}
    with pytest.raises(ValueError):
        gold_for_category("promo")


def test_convert_row_maps_processed_row_to_laya_format() -> None:
    row = _processed_row("phishing", text="  Urgent: verify your account  ")
    converted = convert_row(row)
    assert converted["state"] == "Urgent: verify your account"
    assert converted["questions"] == LAYA_TRAIN_QUESTIONS
    assert converted["questions"] is not LAYA_TRAIN_QUESTIONS
    assert converted["gold"]["category"]["probabilities"]["phishing"] == 1.0
    converted["questions"]["is_spam"]["instructions"] = "mutated"
    assert LAYA_TRAIN_QUESTIONS["is_spam"]["instructions"] != "mutated"

    bad_rows: list[dict[str, Any]] = [
        {**_processed_row(), "category": "promo"},
        {**_processed_row("ham"), "label": 1},
        {**_processed_row("spam"), "label": 0},
        {**_processed_row(), "label": 2},
        {key: value for key, value in _processed_row().items() if key != "label"},
        _processed_row(text="   "),
    ]
    for bad in bad_rows:
        with pytest.raises(ValueError):
            convert_row(bad)


def test_write_laya_splits_writes_jsonl_and_manifest(tmp_path: Path) -> None:
    data_dir = tmp_path / "processed"
    data_dir.mkdir()
    rows_by_split = {
        "train": [
            _processed_row("ham", row_id="train-1"),
            _processed_row("spam", row_id="train-2"),
        ],
        "val": [_processed_row("phishing", row_id="val-1")],
        "test": [_processed_row("ham", row_id="test-1")],
    }
    for split, rows in rows_by_split.items():
        path = data_dir / f"{split}.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    out_dir = tmp_path / "laya"
    manifest = write_laya_splits(data_dir, out_dir)
    assert manifest["trained_questions"] == ["is_spam", "is_phishing", "category"]
    for split, rows in rows_by_split.items():
        target = out_dir / f"{split}.jsonl"
        converted = [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()]
        assert len(converted) == len(rows)
        assert all(item["gold"] and item["questions"] for item in converted)
        assert manifest["splits"][split]["rows"] == len(rows)
        assert manifest["splits"][split]["sha256"] == sha256_file(target)
        assert manifest["splits"][split]["source_sha256"] == sha256_file(
            data_dir / f"{split}.jsonl"
        )
    assert json.loads((out_dir / "manifest.json").read_text(encoding="utf-8")) == manifest


def test_summarize_variant_selects_threshold_on_validation() -> None:
    val_rows = [{"label": 0}, {"label": 0}, {"label": 1}, {"label": 1}]
    test_rows = [{"label": 0}, {"label": 0}, {"label": 1}, {"label": 1}]
    summary = summarize_variant(
        label="fake",
        checkpoint="fake-path",
        model_version="fake-v1",
        val_rows=val_rows,
        test_rows=test_rows,
        val_probabilities=[0.1, 0.2, 0.8, 0.9],
        test_probabilities=[0.1, 0.7, 0.85, 0.4],
    )
    assert summary["threshold"] == pytest.approx(0.8)
    assert summary["splits"]["val"]["f1"] == pytest.approx(1.0)
    assert summary["splits"]["test"]["confusion_matrix"] == {"tn": 2, "fp": 0, "fn": 1, "tp": 1}
    assert summary["splits"]["test"]["f1"] == pytest.approx(0.666667)
    assert summary["splits"]["test"]["at_0_5"]["support"] == 4
    assert summary["target_check_on_test"]["f1_met"] is False
    assert summary["target_check_on_test"]["fpr_met"] is True

    with pytest.raises(ValueError):
        summarize_variant(
            label="fake",
            checkpoint="fake-path",
            model_version="fake-v1",
            val_rows=val_rows,
            test_rows=test_rows,
            val_probabilities=[0.1],
            test_probabilities=[0.1, 0.2, 0.3, 0.4],
        )
    with pytest.raises(ValueError):
        summarize_variant(
            label="fake",
            checkpoint="fake-path",
            model_version="fake-v1",
            val_rows=val_rows,
            test_rows=test_rows,
            val_probabilities=[0.1, 0.2, 0.8, float("nan")],
            test_probabilities=[0.1, 0.2, 0.8, 0.9],
        )
    with pytest.raises(ValueError):
        summarize_variant(
            label="fake",
            checkpoint="fake-path",
            model_version="fake-v1",
            val_rows=[],
            test_rows=test_rows,
            val_probabilities=[],
            test_probabilities=[0.1, 0.2, 0.8, 0.9],
        )


def test_checkpoint_info_and_training_report_summary(tmp_path: Path) -> None:
    assert checkpoint_info(str(tmp_path / "missing")) == {"local_dir": False}
    (tmp_path / "rl_agent_config.json").write_text(
        json.dumps({"fine_tuned": True, "max_len": 512, "head_max_len": 192}), encoding="utf-8"
    )
    (tmp_path / "questions.json").write_text(
        json.dumps({"is_spam": {}, "category": {}}), encoding="utf-8"
    )
    (tmp_path / "model.safetensors").write_bytes(b"weights")
    info = checkpoint_info(str(tmp_path))
    assert info["local_dir"] is True
    assert info["fine_tuned"] is True
    assert info["max_len"] == 512
    assert info["questions"] == ["is_spam", "category"]
    assert info["model_safetensors_bytes"] == 7
    assert info["model_safetensors_sha256"] == sha256_file(tmp_path / "model.safetensors")
    assert training_report_summary(str(tmp_path)) is None
    (tmp_path / "train_report.json").write_text(
        json.dumps(
            {
                "eval_source": "val.jsonl",
                "eval_mode": "held_out",
                "eval_items": 12,
                "before": {"accuracy": 0.8},
                "after": {"accuracy": 0.9},
                "comparison": {"delta_accuracy": 0.1},
                "training": {"epochs": 2},
                "unused_extra": [1, 2, 3],
            }
        ),
        encoding="utf-8",
    )
    summary = training_report_summary(str(tmp_path))
    assert summary is not None
    assert summary["after"] == {"accuracy": 0.9}
    assert "unused_extra" not in summary


def test_parse_variant_and_runtime_module_import() -> None:
    assert parse_variant("stock=convaiinnovations/laya") == ("stock", "convaiinnovations/laya")
    assert parse_variant("ft=a=b/c") == ("ft", "a=b/c")
    for bad in ("stock", "=path", "stock="):
        with pytest.raises(ValueError):
            parse_variant(bad)
    module = load_runtime_text_model_module()
    assert hasattr(module, "LayaTextModel")
    assert hasattr(module, "predict_text")
    assert hasattr(module, "TextModelUnavailable")


def test_evaluate_variant_with_fake_runtime_and_report_rendering(tmp_path: Path) -> None:
    class FakeModel:
        def __init__(
            self,
            checkpoint: str,
            *,
            chunk_chars: int,
            threshold: float,
            model_version: str | None,
        ) -> None:
            self.checkpoint = checkpoint
            self.chunk_chars = chunk_chars
            self.threshold = threshold
            self.model_version = model_version or "fake-default"

    def fake_predict_text(model: FakeModel, text: str) -> SimpleNamespace:
        probability = 0.9 if "evil" in text else 0.1
        return SimpleNamespace(p_malicious=probability, model_version=model.model_version)

    fake_runtime = SimpleNamespace(LayaTextModel=FakeModel, predict_text=fake_predict_text)
    checkpoint_dir = tmp_path / "checkpoint"
    checkpoint_dir.mkdir()
    (checkpoint_dir / "model.safetensors").write_bytes(b"weights")
    val_rows = [
        {"id": "v0", "label": 0, "text": "safe"},
        {"id": "v1", "label": 1, "text": "evil"},
    ]
    test_rows = [
        {"id": "t0", "label": 0, "text": "safe"},
        {"id": "t1", "label": 1, "text": "evil"},
    ]
    predictions_dir = tmp_path / "predictions"
    variant = evaluate_variant(
        label="finetuned",
        checkpoint=str(checkpoint_dir),
        version="laya-email-ft-v1",
        val_rows=val_rows,
        test_rows=test_rows,
        chunk_chars=700,
        max_fpr=0.01,
        predictions_dir=predictions_dir,
        module=fake_runtime,
    )
    assert variant["model_version"] == "laya-email-ft-v1"
    assert variant["splits"]["test"]["f1"] == 1.0
    assert variant["checkpoint_info"]["local_dir"] is True
    val_lines = [
        json.loads(line)
        for line in (predictions_dir / "finetuned_val.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    assert [item["p_malicious"] for item in val_lines] == [0.1, 0.9]

    variant["training_report"] = {
        "eval_source": "val.jsonl",
        "eval_items": 2,
        "eval_mode": "held_out",
        "note": "held out",
        "before": {"accuracy": 0.5, "loss": 1.0, "ece": 0.2},
        "after": {"accuracy": 1.0, "loss": 0.2, "ece": 0.05},
        "comparison": {"delta_accuracy": 0.5},
        "training": {"epochs": 2},
    }
    report = {
        "schema_version": 1,
        "evaluated_at": "2026-12-23T00:00:00+00:00",
        "runtime": {
            "laya": "0.6.0",
            "torch": "2.16.0",
            "transformers": "5.27.1",
            "cuda_available": True,
            "device_name": "Tesla T4",
        },
        "chunk_chars": 1000,
        "threshold_selection": {
            "split": "val",
            "max_fpr": 0.01,
            "grid": "0.05..0.95 step 0.01",
        },
        "target": {"f1": 0.95, "max_fpr": 0.03},
        "variants": {"finetuned": variant},
        "baseline": {
            "model_version": "tfidf-logreg-v1",
            "threshold": 0.36,
            "splits": {"test": variant["splits"]["test"]},
            "target_check_on_test": {
                "f1_met": True,
                "fpr_met": True,
            },
        },
        "notes": ["note one"],
    }
    markdown = render_markdown(report)
    assert "# Laya text model metrics" in markdown
    assert "TF-IDF baseline (`tfidf-logreg-v1`)" in markdown
    assert "Laya finetuned (`laya-email-ft-v1`)" in markdown
    assert "Fine-tune calibration evidence" in markdown
    assert "Accuracy" in markdown
    assert "Tesla T4" in markdown
    assert "F1 MET" in markdown

    reports_dir = tmp_path / "reports"
    write_reports(report, reports_dir)
    assert json.loads((reports_dir / "laya_metrics.json").read_text(encoding="utf-8")) == report
    assert (reports_dir / "laya_metrics.md").read_text(encoding="utf-8") == markdown
