"""Build the deduplicated, stratified 70/15/15 text dataset and its manifest.

Usage (from the repository root):

    python -m ml.data.build_dataset                 # public corpora + synthetic fallback
    python -m ml.data.build_dataset --synthetic-only

Raw corpora and processed splits live under gitignored directories
(``ml/data/raw`` and ``ml/data/processed``). Only the manifest under
``ml/reports/`` and the synthetic JSONL fallback are committed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import random
import re
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ml.data.sources import (
    SOURCE_LICENSES,
    load_enron,
    load_nazario,
    load_spamassassin,
    load_synthetic,
    sha256_file,
)

logger = logging.getLogger(__name__)

DEFAULT_RAW_DIR = Path(__file__).resolve().parent / "raw"
DEFAULT_OUT_DIR = Path(__file__).resolve().parent / "processed"
DEFAULT_SYNTHETIC_PATH = Path(__file__).resolve().parent / "synthetic" / "synthetic.jsonl"
DEFAULT_REPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"
DEFAULT_SEED = 42
DEFAULT_MAX_PER_CLASS = 6000
DEFAULT_ENRON_HAM = 3000
SPLIT_RATIOS = {"train": 0.70, "val": 0.15, "test": 0.15}
MIN_TEXT_CHARS = 20
FALLBACK_MIN_ROWS = 200
_SPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class PreparedRow:
    id: str
    source: str
    category: str
    label: int
    text: str
    dedupe_hash: str


def normalise_text(text: str) -> str:
    """Trim each line, collapse whitespace runs, drop blank leading/trailing lines."""
    lines = [_SPACE_RE.sub(" ", line).strip() for line in text.replace("\x00", " ").splitlines()]
    return "\n".join(line for line in lines if line).strip()


def compute_dedupe_hash(text: str) -> str:
    canonical = _SPACE_RE.sub(" ", text).strip().lower()
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def prepare_rows(raw_rows: list[dict[str, Any]]) -> tuple[list[PreparedRow], dict[str, Any]]:
    """Normalise, filter, and deduplicate raw rows; conflicting labels are dropped."""
    stats: dict[str, Any] = {
        "raw_rows": len(raw_rows),
        "too_short": 0,
        "exact_duplicates": 0,
        "label_conflicts": 0,
        "kept": 0,
    }
    seen: dict[str, PreparedRow] = {}
    conflicted: set[str] = set()
    for item in sorted(raw_rows, key=lambda row: str(row["id"])):
        text = normalise_text(str(item.get("text", "")))
        if len(text) < MIN_TEXT_CHARS:
            stats["too_short"] += 1
            continue
        digest = compute_dedupe_hash(text)
        label = int(item["label"])
        if digest in conflicted:
            stats["label_conflicts"] += 1
            continue
        existing = seen.get(digest)
        if existing is not None:
            if existing.label != label:
                del seen[digest]
                conflicted.add(digest)
                stats["label_conflicts"] += 1
            else:
                stats["exact_duplicates"] += 1
            continue
        seen[digest] = PreparedRow(
            id=str(item["id"]),
            source=str(item["source"]),
            category=str(item.get("category", "")),
            label=label,
            text=text,
            dedupe_hash=digest,
        )
    kept = sorted(seen.values(), key=lambda row: row.id)
    stats["kept"] = len(kept)
    return kept, stats


def cap_per_class(
    rows: list[PreparedRow], *, max_per_class: int, seed: int
) -> list[PreparedRow]:
    """Deterministically subsample the majority class to ``max_per_class``."""
    if max_per_class <= 0:
        return list(rows)
    by_label: dict[int, list[PreparedRow]] = {}
    for row in rows:
        by_label.setdefault(row.label, []).append(row)
    capped: list[PreparedRow] = []
    for label, group in sorted(by_label.items()):
        ordered = sorted(group, key=lambda row: row.id)
        if len(ordered) > max_per_class:
            rng = random.Random(seed + label)
            ordered = sorted(rng.sample(ordered, max_per_class), key=lambda row: row.id)
        capped.extend(ordered)
    return sorted(capped, key=lambda row: row.id)


def stratified_split(
    rows: list[PreparedRow],
    *,
    seed: int = DEFAULT_SEED,
    ratios: dict[str, float] | None = None,
) -> dict[str, list[PreparedRow]]:
    """Per-label deterministic split giving each split the same class ratio."""
    ratios = ratios or SPLIT_RATIOS
    by_label: dict[int, list[PreparedRow]] = {}
    for row in rows:
        by_label.setdefault(row.label, []).append(row)
    splits: dict[str, list[PreparedRow]] = {"train": [], "val": [], "test": []}
    for label, group in sorted(by_label.items()):
        ordered = sorted(group, key=lambda row: row.id)
        rng = random.Random(seed * 1000 + label)
        rng.shuffle(ordered)
        n = len(ordered)
        n_train = int(n * ratios["train"])
        n_val = int(n * ratios["val"])
        if n >= 3:
            n_train = max(1, n_train)
            n_val = max(1, n_val)
            if n_train + n_val >= n:
                n_train = max(1, n - n_val - 1)
        split_offsets = {
            "train": ordered[:n_train],
            "val": ordered[n_train : n_train + n_val],
            "test": ordered[n_train + n_val :],
        }
        for name, chunk in split_offsets.items():
            splits[name].extend(chunk)
    for index, name in enumerate(("train", "val", "test")):
        rng = random.Random(seed * 10 + index)
        rng.shuffle(splits[name])
    return splits


def _write_jsonl(path: Path, rows: list[PreparedRow]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(
                json.dumps(
                    {
                        "id": row.id,
                        "source": row.source,
                        "category": row.category,
                        "label": row.label,
                        "text": row.text,
                        "dedupe_hash": row.dedupe_hash,
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )


def _counts(rows: list[PreparedRow]) -> dict[str, int]:
    counter = Counter(row.label for row in rows)
    return {str(label): counter.get(label, 0) for label in (0, 1)}


def _manifest_markdown(manifest: dict[str, Any]) -> str:
    lines = [
        "# Dataset manifest",
        "",
        f"Generated: {manifest['generated_at']}",
        f"Split seed: `{manifest['seed']}`",
        f"Splits: 70% train / 15% val / 15% test (stratified per label)",
        f"Synthetic fallback used: `{manifest['synthetic_fallback']}`",
        "",
        "## Sources and licences",
        "",
        "| Source | Dataset | Licence | Redistribution |",
        "|---|---|---|---|",
    ]
    for entry in manifest["license_manifest"]:
        lines.append(
            f"| {entry['source']} | [{entry['name']}]({entry['url']}) | {entry['license']} | {entry['redistribution']} |"
        )
    lines += [
        "",
        "## Rows",
        "",
        "| Source | Raw rows | Kept rows |",
        "|---|---:|---:|",
    ]
    for name, counts in sorted(manifest["source_counts"].items()):
        lines.append(f"| {name} | {counts['raw_rows']} | {counts['kept_rows']} |")
    lines += [
        "",
        "| Split | Ham (0) | Malicious (1) | Total | SHA-256 |",
        "|---|---:|---:|---:|---|",
    ]
    for split in ("train", "val", "test"):
        counts = manifest["class_counts"][split]
        info = manifest["split_files"][split]
        lines.append(
            f"| {split} | {counts['0']} | {counts['1']} | {manifest['totals'][split]} | `{info['sha256']}` |"
        )
    lines += [
        "",
        "## Preprocessing",
        "",
        "- Text = subject + plain-text body (HTML stripped when no text/plain part exists), capped at 12,000 body chars.",
        "- Whitespace collapsed; rows shorter than 20 characters dropped.",
        "- Deduplicated by SHA-256 of lowercased, whitespace-normalised text; rows with conflicting labels dropped.",
        f"- Majority class capped at {manifest['max_per_class']} rows; Enron ham streamed up to {manifest['enron_ham_limit']} rows.",
        "",
    ]
    if manifest["source_errors"]:
        lines += ["## Source errors during build", ""]
        for error in manifest["source_errors"]:
            lines.append(f"- `{error['source']}`: {error['error']}")
        lines.append("")
    return "\n".join(lines)


def build_dataset(
    *,
    raw_dir: Path = DEFAULT_RAW_DIR,
    out_dir: Path = DEFAULT_OUT_DIR,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    synthetic_path: Path = DEFAULT_SYNTHETIC_PATH,
    seed: int = DEFAULT_SEED,
    max_per_class: int = DEFAULT_MAX_PER_CLASS,
    enron_ham: int = DEFAULT_ENRON_HAM,
    synthetic_only: bool = False,
    use_network: bool = True,
    source_rows: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Load sources, dedupe, split, write JSONL splits and return the manifest.

    ``source_rows`` lets tests inject raw rows and skip network access.
    """
    errors: list[dict[str, str]] = []
    raw_by_source: dict[str, list[dict[str, Any]]] = {}

    if source_rows is not None:
        raw_by_source = {name: list(rows) for name, rows in source_rows.items()}
    elif not synthetic_only and use_network:
        loaders: dict[str, Any] = {
            "spamassassin": lambda: load_spamassassin(raw_dir),
            "nazario": lambda: load_nazario(raw_dir),
            "enron": lambda: load_enron(raw_dir, limit=enron_ham),
        }
        for name, loader in loaders.items():
            try:
                raw_by_source[name] = loader()
                logger.info("source_loaded source=%s rows=%d", name, len(raw_by_source[name]))
            except Exception as exc:
                errors.append({"source": name, "error": f"{type(exc).__name__}: {exc}"[:300]})
                logger.warning("source_failed source=%s error=%s", name, type(exc).__name__)
                raw_by_source[name] = []

    combined_raw = [row for rows in raw_by_source.values() for row in rows]
    synthetic_used = False
    if synthetic_only or len(combined_raw) < FALLBACK_MIN_ROWS:
        if not synthetic_only:
            logger.warning(
                "synthetic_fallback_used real_rows=%d threshold=%d",
                len(combined_raw),
                FALLBACK_MIN_ROWS,
            )
        synthetic_rows = load_synthetic(synthetic_path)
        raw_by_source["synthetic"] = synthetic_rows
        combined_raw.extend(synthetic_rows)
        synthetic_used = True

    prepared, dedupe_stats = prepare_rows(combined_raw)
    capped = cap_per_class(prepared, max_per_class=max_per_class, seed=seed)
    splits = stratified_split(capped, seed=seed)

    out_dir.mkdir(parents=True, exist_ok=True)
    split_files: dict[str, dict[str, Any]] = {}
    for name in ("train", "val", "test"):
        path = out_dir / f"{name}.jsonl"
        _write_jsonl(path, splits[name])
        split_files[name] = {
            "path": path.name,
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
        }

    source_counts: dict[str, dict[str, int]] = {}
    all_source_names = sorted(
        set(raw_by_source) | {row.source for row in prepared} | {"spamassassin", "nazario", "enron"}
    )
    for name in all_source_names:
        raw_count = len(raw_by_source.get(name, []))
        kept_count = sum(1 for row in capped if row.source == name)
        if raw_count or kept_count:
            source_counts[name] = {"raw_rows": raw_count, "kept_rows": kept_count}

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "seed": seed,
        "split_ratios": SPLIT_RATIOS,
        "normalisation": {
            "body_max_chars": 12_000,
            "min_text_chars": MIN_TEXT_CHARS,
            "dedupe": "sha256 of lowercased whitespace-normalised text",
        },
        "dedupe": dedupe_stats,
        "synthetic_fallback": synthetic_used,
        "source_errors": errors,
        "max_per_class": max_per_class,
        "enron_ham_limit": enron_ham,
        "source_counts": source_counts,
        "license_manifest": list(SOURCE_LICENSES),
        "class_counts": {name: _counts(splits[name]) for name in ("train", "val", "test")},
        "totals": {
            "train": len(splits["train"]),
            "val": len(splits["val"]),
            "test": len(splits["test"]),
            "all": len(capped),
        },
        "split_files": split_files,
    }

    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    reports_dir.mkdir(parents=True, exist_ok=True)
    report_manifest_path = reports_dir / "dataset_manifest.json"
    report_manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (reports_dir / "dataset_manifest.md").write_text(_manifest_markdown(manifest), encoding="utf-8")
    return manifest


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS_DIR)
    parser.add_argument("--synthetic-path", type=Path, default=DEFAULT_SYNTHETIC_PATH)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--max-per-class", type=int, default=DEFAULT_MAX_PER_CLASS)
    parser.add_argument("--enron-ham", type=int, default=DEFAULT_ENRON_HAM)
    parser.add_argument("--synthetic-only", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = parse_args(argv)
    manifest = build_dataset(
        raw_dir=args.raw_dir,
        out_dir=args.out_dir,
        reports_dir=args.reports_dir,
        synthetic_path=args.synthetic_path,
        seed=args.seed,
        max_per_class=args.max_per_class,
        enron_ham=args.enron_ham,
        synthetic_only=args.synthetic_only,
    )
    print(json.dumps({"totals": manifest["totals"], "synthetic_fallback": manifest["synthetic_fallback"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
