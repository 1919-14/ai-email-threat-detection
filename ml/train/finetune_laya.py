"""Convert the P4.1 email splits to Laya typed questions and fine-tune Laya.

The runtime adapter (``backend/app/analyzers/text_model.py``) asks Laya five
typed questions for every chunk: ``is_spam`` (noul), ``is_phishing`` (noul),
``category`` (choice ham/spam/phishing), ``urgency`` (score 3 levels) and
``credential_request`` (noul). The P4.1 dataset only carries category/binary
labels, so fine-tuning supervises the first three questions and keeps the
same question schema verbatim; ``questions.json`` written by Laya is then
merged with the runtime schema. ``urgency`` and ``credential_request`` remain
zero-shot answers from the pretrained model and are reported as evidence, not
as supervised metrics.

Run from the repository root:

    python -m ml.data.build_dataset          # if processed splits are missing
    python -m ml.train.finetune_laya --convert-only
    python -m ml.train.finetune_laya --output-dir ml/artifacts/laya-email-ft

The real dependency (``laya==0.6.0`` + torch/transformers) is imported lazily
inside ``run_finetune`` so the conversion utilities and tests work in CI
without the heavy runtime. On Kaggle, run inside a GPU kernel and keep the
checkpoint under ``/kaggle/working`` (see ml/README.md).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "processed"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "ml" / "artifacts" / "laya-email-finetuned"
DEFAULT_MODEL_DIR = "convaiinnovations/laya"
DEFAULT_MODEL_VERSION = "laya-email-ft-v1"

# Keep this identical to backend/app/analyzers/text_model.py::LAYA_QUESTIONS;
# test_laya_ml.py asserts equality so runtime and training cannot drift apart.
LAYA_TRAIN_QUESTIONS: dict[str, dict[str, Any]] = {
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

TRAINED_QUESTIONS = ("is_spam", "is_phishing", "category")
CATEGORIES = ("ham", "spam", "phishing")
SPLITS = ("train", "val", "test")


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def gold_for_category(category: str) -> dict[str, dict[str, dict[str, float]]]:
    """One-hot Laya gold distributions for the three supervised questions."""
    if category not in CATEGORIES:
        raise ValueError(f"unsupported category: {category!r}")
    return {
        "is_spam": {
            "probabilities": {
                "false": 0.0 if category == "spam" else 1.0,
                "true": 1.0 if category == "spam" else 0.0,
            }
        },
        "is_phishing": {
            "probabilities": {
                "false": 0.0 if category == "phishing" else 1.0,
                "true": 1.0 if category == "phishing" else 0.0,
            }
        },
        "category": {
            "probabilities": {name: 1.0 if name == category else 0.0 for name in CATEGORIES}
        },
    }


def convert_row(row: dict[str, Any]) -> dict[str, Any]:
    """Map one processed split row to a Laya ``{state, questions, gold}`` row."""
    category = str(row.get("category") or "").strip().lower()
    if category not in CATEGORIES:
        raise ValueError(f"row has unsupported category: {category!r}")
    try:
        label = int(row["label"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("row is missing a binary label") from exc
    if label not in (0, 1):
        raise ValueError(f"row label must be 0 or 1, got {label!r}")
    if (label == 1) != (category in {"spam", "phishing"}):
        raise ValueError(f"row category {category!r} conflicts with label {label}")
    text = str(row.get("text") or "").strip()
    if not text:
        raise ValueError("row has empty text")
    return {
        "state": text,
        "questions": copy.deepcopy(LAYA_TRAIN_QUESTIONS),
        "gold": gold_for_category(category),
    }


def convert_split(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [convert_row(row) for row in rows]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_laya_splits(data_dir: Path, out_dir: Path) -> dict[str, Any]:
    """Convert ``{train,val,test}.jsonl`` into Laya JSONL and write a manifest."""
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "source_dir": data_dir.as_posix(),
        "trained_questions": list(TRAINED_QUESTIONS),
        "schema_questions": list(LAYA_TRAIN_QUESTIONS),
        "splits": {},
    }
    for split in SPLITS:
        source_path = data_dir / f"{split}.jsonl"
        source_rows = load_jsonl(source_path)
        converted = convert_split(source_rows)
        target_path = out_dir / f"{split}.jsonl"
        with target_path.open("w", encoding="utf-8", newline="\n") as handle:
            for item in converted:
                handle.write(json.dumps(item, ensure_ascii=False) + "\n")
        manifest["splits"][split] = {
            "rows": len(converted),
            "source_sha256": sha256_file(source_path),
            "sha256": sha256_file(target_path),
            "bytes": target_path.stat().st_size,
        }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return manifest


def train_config_kwargs(args: argparse.Namespace) -> dict[str, Any]:
    """Build ``laya.train.TrainConfig`` keyword arguments from CLI options."""
    max_len = int(args.max_len) if args.max_len else None
    head_max_len = int(args.head_max_len) if args.head_max_len else None
    return {
        "epochs": int(args.epochs),
        "micro_batch": int(args.micro_batch),
        "grad_accum": int(args.grad_accum),
        "loss": str(args.loss),
        "calib_max": int(args.calib_max),
        "calib_frac": float(args.calib_frac),
        "target_error": float(args.target_error),
        "seed": int(args.seed),
        "freeze_encoder": bool(args.freeze_encoder),
        "shuffle_options": tuple(args.shuffle_options or ()),
        "max_len": max_len,
        "head_max_len": head_max_len,
        "eval_data": None if args.no_eval else str(Path(args.laya_dir) / "val.jsonl"),
    }


def environment_info() -> dict[str, Any]:
    """Versions needed to reproduce a fine-tune run (never raise if absent)."""
    info: dict[str, Any] = {"python": sys.version.split()[0]}
    try:
        import laya

        info["laya"] = str(getattr(laya, "__version__", "unknown"))
    except Exception:
        info["laya"] = None
    try:
        import torch

        info["torch"] = str(torch.__version__)
        info["cuda_available"] = bool(torch.cuda.is_available())
        if torch.cuda.is_available():
            info["device_name"] = str(torch.cuda.get_device_name(0))
    except Exception:
        info["torch"] = None
    try:
        import transformers

        info["transformers"] = str(transformers.__version__)
    except Exception:
        info["transformers"] = None
    return info


def run_finetune(args: argparse.Namespace) -> dict[str, Any]:
    """Convert splits (unless skipped) and call ``laya.train.finetune``."""
    laya_dir = Path(args.laya_dir)
    output_dir = Path(args.output_dir)
    if not args.skip_convert:
        manifest = write_laya_splits(Path(args.data_dir), laya_dir)
    else:
        manifest_path = laya_dir / "manifest.json"
        manifest = (
            json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest_path.is_file()
            else {}
        )

    from laya.train import TrainConfig, finetune

    kwargs = train_config_kwargs(args)
    config = TrainConfig(**kwargs)
    config.validate()
    summary = finetune(
        str(laya_dir / "train.jsonl"),
        str(args.model_dir),
        str(output_dir),
        config=config,
        device=args.device,
    )
    payload = {
        "schema_version": 1,
        "trained_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "model_version": args.model_version,
        "model_dir": str(args.model_dir),
        "output_dir": str(output_dir),
        "environment": environment_info(),
        "config": kwargs,
        "data": manifest,
        "summary": summary,
    }
    text = json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n"
    temp_report = output_dir / "laya_training.json.tmp"
    temp_report.write_text(text, encoding="utf-8")
    temp_report.replace(output_dir / "laya_training.json")
    if args.report_json:
        report_path = Path(args.report_json)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(text, encoding="utf-8")
    return payload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--laya-dir", type=Path, default=None)
    parser.add_argument("--model-dir", default=DEFAULT_MODEL_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--model-version", default=DEFAULT_MODEL_VERSION)
    parser.add_argument("--device", default="auto")
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--micro-batch", type=int, default=8)
    parser.add_argument("--grad-accum", type=int, default=8)
    parser.add_argument("--loss", choices=("soft-ce", "rlcd"), default="soft-ce")
    parser.add_argument("--max-len", type=int, default=0, help="0 = checkpoint default (512)")
    parser.add_argument(
        "--head-max-len", type=int, default=0, help="0 = checkpoint default (192)"
    )
    parser.add_argument("--calib-max", type=int, default=400)
    parser.add_argument("--calib-frac", type=float, default=0.1)
    parser.add_argument("--target-error", type=float, default=0.10)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--freeze-encoder", action="store_true")
    parser.add_argument(
        "--shuffle-options",
        nargs="*",
        choices=("noul", "choice", "score"),
        default=[],
    )
    parser.add_argument("--no-eval", action="store_true")
    parser.add_argument("--skip-convert", action="store_true")
    parser.add_argument("--convert-only", action="store_true")
    parser.add_argument("--report-json", type=Path, default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.laya_dir is None:
        args.laya_dir = Path(args.data_dir) / "laya"
    if args.convert_only:
        manifest = write_laya_splits(Path(args.data_dir), Path(args.laya_dir))
        print(json.dumps(manifest, indent=2))
        return 0
    payload = run_finetune(args)
    summary = payload["summary"]
    print(
        json.dumps(
            {
                "output_dir": payload["output_dir"],
                "train_items": summary.get("train_items"),
                "calibration_items": summary.get("calibration_items"),
                "eval_items": summary.get("eval_items"),
                "skipped": summary.get("skipped"),
                "epoch_loss": summary.get("epoch_loss"),
                "temperature": summary.get("temperature"),
            },
            indent=2,
            default=str,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
