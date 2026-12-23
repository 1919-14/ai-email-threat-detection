"""Run the offline CPU benchmark (A15) and optionally write ml/reports/performance.json."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
sys.path.insert(0, str(BACKEND_DIR))

# Force the deterministic offline path regardless of local .env secrets.
os.environ["GROQ_API_KEY"] = ""
os.environ["VIRUSTOTAL_API_KEY"] = ""
os.environ["LINK_FAST_CHECKS_LIVE"] = "false"
os.environ["LIVE_LINK_RENDERING"] = "false"
os.environ["TEXT_MODEL_BACKEND"] = "baseline"
os.environ["SANDBOX_ENABLED"] = "false"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="write ml/reports/performance.json")
    args = parser.parse_args()

    from app.core.config import get_settings
    from app.reports.benchmark import benchmark_samples

    get_settings.cache_clear()
    results = benchmark_samples(REPO_ROOT / "samples")
    for item in results:
        print(
            f"{item['sample']}: total={item['total_ms']:.1f}ms "
            f"parse={item['parse_ms']:.1f}ms modules={item['modules_ms']} "
            f"score={item['risk_level']} incomplete={item['is_incomplete']} "
            f"A15={'PASS' if item['within_a15_30s'] else 'FAIL'}"
        )
    if args.write:
        target = REPO_ROOT / "ml" / "reports" / "performance.json"
        target.write_text(json.dumps({"limit_ms": 30_000, "results": results}, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {target}")
    return 0 if all(item["within_a15_30s"] for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
