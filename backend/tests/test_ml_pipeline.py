from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

import pytest
from ml.data.build_dataset import (
    PreparedRow,
    build_dataset,
    cap_per_class,
    compute_dedupe_hash,
    normalise_text,
    prepare_rows,
    stratified_split,
)
from ml.data.sources import load_synthetic, sha256_file
from ml.eval.evaluate import DatasetLeakError, assert_no_train_overlap, evaluate_split
from ml.eval.metrics import binary_metrics
from ml.train.train_baseline import select_threshold

SYNTHETIC_PATH = (
    Path(__file__).resolve().parents[2] / "ml" / "data" / "synthetic" / "synthetic.jsonl"
)


def _raw_row(index: int, label: int, source: str = "test") -> dict[str, Any]:
    kind = (
        "urgent verify your account password immediately"
        if label == 1
        else "meeting notes for the team sync"
    )
    return {
        "id": f"{source}-{index:05d}",
        "source": source,
        "category": "spam" if label else "ham",
        "label": label,
        "text": f"{kind} unique token {index} sample message text",
    }


def test_normalise_text_collapses_whitespace_and_drops_blank_lines() -> None:
    raw = "  Hello   team \n\n\tSecond\x00line  \n"
    assert normalise_text(raw) == "Hello team\nSecond line"


def test_dedupe_hash_ignores_case_and_whitespace() -> None:
    assert compute_dedupe_hash("Hello   Team\n\nThanks") == compute_dedupe_hash("hello team thanks")
    assert compute_dedupe_hash("Hello team") != compute_dedupe_hash("Hello other")


def test_prepare_rows_drops_short_rows_and_exact_duplicates() -> None:
    rows = [
        _raw_row(1, 0),
        _raw_row(2, 0),
        {"id": "short", "source": "test", "label": 0, "text": "hi"},
    ]
    rows[1]["text"] = rows[0]["text"]
    prepared, stats = prepare_rows(rows)
    assert len(prepared) == 1
    assert stats["raw_rows"] == 3
    assert stats["too_short"] == 1
    assert stats["exact_duplicates"] == 1
    assert stats["label_conflicts"] == 0
    assert stats["kept"] == 1


def test_prepare_rows_drops_conflicting_labels_in_both_directions() -> None:
    first = _raw_row(1, 0)
    second = dict(first, id="test-00002", label=1)
    third = dict(first, id="test-00003", label=1)
    prepared, stats = prepare_rows([first, second, third])
    assert prepared == []
    assert stats["label_conflicts"] == 2
    assert stats["kept"] == 0


def test_prepare_rows_is_independent_of_input_order() -> None:
    rows = [_raw_row(index, index % 2) for index in range(10)]
    forward, _ = prepare_rows(rows)
    backward, _ = prepare_rows(list(reversed(rows)))
    assert [row.id for row in forward] == [row.id for row in backward]


def test_cap_per_class_is_deterministic_and_balanced() -> None:
    rows = [
        PreparedRow(
            id=f"r-{label}-{index:03d}",
            source="test",
            category="",
            label=label,
            text=f"sample {label} {index}",
            dedupe_hash=compute_dedupe_hash(f"sample {label} {index}"),
        )
        for label in (0, 1)
        for index in range(30 if label == 0 else 10)
    ]
    first = cap_per_class(rows, max_per_class=20, seed=42)
    second = cap_per_class(list(reversed(rows)), max_per_class=20, seed=42)
    assert [row.id for row in first] == [row.id for row in second]
    assert sum(1 for row in first if row.label == 0) == 20
    assert sum(1 for row in first if row.label == 1) == 10
    assert len(cap_per_class(rows, max_per_class=0, seed=42)) == 40


def test_stratified_split_is_deterministic_disjoint_and_stratified() -> None:
    rows = [
        PreparedRow(
            id=f"r-{label}-{index:03d}",
            source="test",
            category="",
            label=label,
            text=f"sample {label} {index}",
            dedupe_hash=compute_dedupe_hash(f"sample {label} {index}"),
        )
        for label in (0, 1)
        for index in range(200 if label == 0 else 100)
    ]
    first = stratified_split(rows, seed=42)
    second = stratified_split(list(reversed(rows)), seed=42)
    for split in ("train", "val", "test"):
        assert [row.id for row in first[split]] == [row.id for row in second[split]]
    split_ids = {split: {row.id for row in chunk} for split, chunk in first.items()}
    assert not (split_ids["train"] & split_ids["val"])
    assert not (split_ids["train"] & split_ids["test"])
    assert not (split_ids["val"] & split_ids["test"])
    assert sum(len(chunk) for chunk in first.values()) == len(rows)
    for split, expected_ratio in (("train", 0.70), ("val", 0.15), ("test", 0.15)):
        chunk = first[split]
        assert len(chunk) == pytest.approx(len(rows) * expected_ratio, abs=2)
        positives = sum(1 for row in chunk if row.label == 1)
        assert positives / len(chunk) == pytest.approx(1 / 3, abs=0.05)


def test_build_dataset_writes_splits_and_manifest(tmp_path: Path) -> None:
    source_rows = {
        "spamassassin": [_raw_row(index, 0, "spamassassin") for index in range(120)],
        "nazario": [_raw_row(index, 1, "nazario") for index in range(120)],
    }
    out_dir = tmp_path / "processed"
    reports_dir = tmp_path / "reports"
    manifest = build_dataset(
        source_rows=source_rows,
        out_dir=out_dir,
        reports_dir=reports_dir,
        synthetic_path=SYNTHETIC_PATH,
        max_per_class=80,
        seed=7,
    )
    assert manifest["synthetic_fallback"] is False
    assert manifest["totals"]["all"] == 160
    assert (
        manifest["totals"]["train"] + manifest["totals"]["val"] + manifest["totals"]["test"] == 160
    )
    assert manifest["source_counts"] == {
        "nazario": {"raw_rows": 120, "kept_rows": 80},
        "spamassassin": {"raw_rows": 120, "kept_rows": 80},
    }
    licences = {entry["source"] for entry in manifest["license_manifest"]}
    assert {"spamassassin", "nazario", "enron", "synthetic"} <= licences

    hashes: dict[str, set[str]] = {}
    for split in ("train", "val", "test"):
        path = out_dir / f"{split}.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
        assert len(rows) == manifest["totals"][split]
        assert manifest["split_files"][split]["sha256"] == sha256_file(path)
        assert manifest["split_files"][split]["sha256"] == sha256_file(path)
        hashes[split] = {row["dedupe_hash"] for row in rows}
        assert set(manifest["class_counts"][split]) == {"0", "1"}
        assert rows and all(
            {"id", "source", "label", "text", "dedupe_hash"} <= set(row) for row in rows
        )
    assert not (hashes["train"] & hashes["val"])
    assert not (hashes["train"] & hashes["test"])
    assert not (hashes["val"] & hashes["test"])

    assert json.loads((out_dir / "manifest.json").read_text(encoding="utf-8")) == manifest
    assert (
        json.loads((reports_dir / "dataset_manifest.json").read_text(encoding="utf-8")) == manifest
    )
    markdown = (reports_dir / "dataset_manifest.md").read_text(encoding="utf-8")
    assert "Dataset manifest" in markdown
    assert "CC-BY-4.0" in markdown
    assert "Synthetic fallback used: `False`" in markdown


def test_build_dataset_falls_back_to_synthetic_samples(tmp_path: Path) -> None:
    synthetic = load_synthetic(SYNTHETIC_PATH)
    assert len(synthetic) >= 100
    assert {row["label"] for row in synthetic} == {0, 1}
    out_dir = tmp_path / "processed"
    reports_dir = tmp_path / "reports"
    manifest = build_dataset(
        source_rows={"spamassassin": [], "nazario": [], "enron": []},
        out_dir=out_dir,
        reports_dir=reports_dir,
        synthetic_path=SYNTHETIC_PATH,
    )
    assert manifest["synthetic_fallback"] is True
    assert manifest["source_counts"]["synthetic"]["kept_rows"] > 0
    assert manifest["totals"]["train"] > 0
    assert manifest["totals"]["test"] > 0
    assert "Synthetic fallback used: `True`" in (reports_dir / "dataset_manifest.md").read_text(
        encoding="utf-8"
    )


def test_build_dataset_synthetic_only_flag(tmp_path: Path) -> None:
    manifest = build_dataset(
        out_dir=tmp_path / "processed",
        reports_dir=tmp_path / "reports",
        synthetic_path=SYNTHETIC_PATH,
        synthetic_only=True,
    )
    assert manifest["synthetic_fallback"] is True
    assert set(manifest["source_counts"]) == {"synthetic"}
    assert manifest["totals"]["all"] == manifest["source_counts"]["synthetic"]["kept_rows"]


def test_binary_metrics_reports_confusion_matrix_and_rates() -> None:
    metrics = binary_metrics([0, 0, 0, 1, 1, 1], [0.1, 0.2, 0.8, 0.9, 0.7, 0.2], threshold=0.5)
    assert metrics["confusion_matrix"] == {"tn": 2, "fp": 1, "fn": 1, "tp": 2}
    assert metrics["f1"] == pytest.approx(2 / 3, abs=1e-6)
    assert metrics["false_positive_rate"] == pytest.approx(1 / 3, abs=1e-6)
    with pytest.raises(ValueError):
        binary_metrics([], [], 0.5)


def test_select_threshold_respects_fpr_ceiling_and_prefers_high_threshold_on_ties() -> None:
    y_true = [0, 0, 0, 0, 1, 1, 1, 1]
    y_prob = [0.05, 0.10, 0.15, 0.20, 0.99, 0.98, 0.97, 0.96]
    threshold, f1, fpr = select_threshold(y_true, y_prob, max_fpr=0.0)
    assert f1 == pytest.approx(1.0)
    assert fpr == 0.0
    assert threshold >= 0.85


def test_assert_no_train_overlap_rejects_shared_rows() -> None:
    row = _raw_row(1, 0)
    with pytest.raises(DatasetLeakError):
        assert_no_train_overlap([row], [dict(row)], eval_name="test")
    assert_no_train_overlap([row], [_raw_row(2, 0)], eval_name="test")


def test_evaluate_split_uses_artifact_threshold_and_rejects_leakage() -> None:
    class FakePipeline:
        def predict_proba(self, texts: list[str]) -> list[list[float]]:
            return [[0.2, 0.8] if "urgent" in text else [0.9, 0.1] for text in texts]

        classes_: ClassVar[list[int]] = [0, 1]

    artifact = {"pipeline": FakePipeline(), "threshold": 0.5}
    eval_rows = [_raw_row(1, 1), _raw_row(2, 0)]
    train_rows = [_raw_row(3, 0)]
    metrics = evaluate_split(artifact, eval_rows, train_rows, eval_name="test")
    assert metrics["f1"] == 1.0
    assert metrics["support"] == 2
    assert "at_0_5" in metrics
    with pytest.raises(DatasetLeakError):
        evaluate_split(artifact, eval_rows, [eval_rows[0]], eval_name="test")


# --- end-to-end mixed-set evaluation ---------------------------------------------


def test_mixed_eval_fixtures_are_deterministic_and_cover_all_categories() -> None:
    from ml.fixtures.mixed.fixtures import load_mixed_fixtures

    first = load_mixed_fixtures()
    second = load_mixed_fixtures()
    assert len(first) >= 50
    assert len(first) == len({fixture.id for fixture in first})
    assert [fixture.raw for fixture in first] == [fixture.raw for fixture in second]
    assert {fixture.label for fixture in first} == {0, 1}
    assert {fixture.category for fixture in first} == {
        "benign",
        "html_xss",
        "malicious_attachment",
        "phishing",
        "spam",
    }
    assert all(b"From:" in fixture.raw and b"Subject:" in fixture.raw for fixture in first)
    ids = {fixture.id for fixture in first}
    assert {"bse_password_pdf_notice", "clean_order_receipt", "xss_html_email"} <= ids


def test_mixed_eval_runs_real_offline_pipeline_and_writes_reports(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from ml.eval.evaluate_e2e import evaluate_mixed_set, render_markdown, write_reports
    from ml.fixtures.mixed.fixtures import load_mixed_fixtures

    for key, value in {
        "GROQ_API_KEY": "",
        "VIRUSTOTAL_API_KEY": "",
        "LINK_FAST_CHECKS_LIVE": "false",
        "LIVE_LINK_RENDERING": "false",
        "TEXT_MODEL_BACKEND": "baseline",
        "SANDBOX_ENABLED": "false",
    }.items():
        monkeypatch.setenv(key, value)

    selected_ids = {
        "bse_password_pdf_notice",
        "clean_order_receipt",
        "phish_credential_password",
        "malware_eicar_attachment",
    }
    fixtures = [item for item in load_mixed_fixtures() if item.id in selected_ids]
    assert len(fixtures) == len(selected_ids)
    report = evaluate_mixed_set(fixtures)
    assert report["fixture_count"] == len(fixtures)
    assert report["dataset"]["benign"] == 2
    assert report["dataset"]["threat"] == 2
    assert report["incomplete_count"] == 0
    assert report["parse_failure_count"] == 0
    assert report["flagged_metrics"]["confusion_matrix"] == {"tn": 2, "fp": 0, "fn": 0, "tp": 2}
    assert report["severity_expectation"]["met"] == len(fixtures)
    assert report["binary_failures"] == []
    assert report["severity_shortfalls"] == []
    assert report["latency"]["a15_within_30s_all"] is True
    by_id = {row["id"]: row for row in report["fixtures"]}
    assert by_id["bse_password_pdf_notice"]["risk_level"] == "low"
    assert by_id["clean_order_receipt"]["risk_level"] == "low"
    assert by_id["phish_credential_password"]["risk_level"] in {"high", "critical"}
    assert by_id["malware_eicar_attachment"]["risk_level"] == "critical"
    assert {
        "text",
        "link",
        "image",
        "document",
    } == set(by_id["malware_eicar_attachment"]["module_statuses"])

    markdown = render_markdown(report)
    assert "# End-to-end mixed-set evaluation" in markdown
    assert "Fixtures: 4 (2 benign / 2 threat)" in markdown
    write_reports(report, tmp_path)
    assert (tmp_path / "e2e_eval.json").is_file()
    assert (tmp_path / "e2e_eval.md").is_file()
    assert (
        json.loads((tmp_path / "e2e_eval.json").read_text(encoding="utf-8"))["fixture_count"] == 4
    )
