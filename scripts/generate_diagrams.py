"""Generate current-architecture diagrams, HTML sources and slide assets.

Usage (from repo root):
    backend/.venv/Scripts/python.exe scripts/generate_diagrams.py

HTML sources are written to docs/diagrams/src/. PNG/JPEG renders are written to
docs/diagrams/ (and the mirror copies at repo root / docs/diagrams/slides/ for
the PowerPoint decks). Requires Node + Playwright from frontend/node_modules.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from diagram_specs import (
    activity_1,
    activity_2,
    architecture_overview,
    class_1,
    class_2,
    dfd_context,
    dfd_level1,
    dfd_level1_actions,
    dfd_level2,
    dfd_level2_1,
    dfd_level2_2,
    dfd_level2_3,
    er_canonical,
    er_conceptual,
    flowchart_1,
    flowchart_full,
    sequence_1,
    sequence_2,
    use_case,
    use_case_detail,
)

SRC_DIR = ROOT / "docs" / "diagrams" / "src"
DIAG_DIR = ROOT / "docs" / "diagrams"
SLIDE_DIR = DIAG_DIR / "slides"

ROOT_DUPLICATES = {
    "01_flowchart.png": "flow chart.png",
    "02_dfd_level2.png": "dfd_level2_combined_email_threat_platform.png",
    "03_use_case.png": "email_threat_platform_use_case_diagram.png",
    "04_use_case_detail.png": "analyze_email_detailed_use_cases.png",
    "05_er_conceptual.png": "AI Email Threat Detection ER Diagram.png",
    "07_dfd_level0.jpeg": "WhatsApp Image 2026-10-07 at 11.21.54 AM.jpeg",
    "08_dfd_level1.jpeg": "WhatsApp Image 2026-10-07 at 11.22.06 AM.jpeg",
}

# key -> (builder, docs targets, slide targets)
SPECS = {
    "architecture": (architecture_overview, ["15_architecture.png"], []),
    "flowchart_full": (flowchart_full, ["01_flowchart.png"], []),
    "flowchart_1": (flowchart_1, [], ["slide08_flowchart_1.png"]),
    "dfd0": (dfd_context, ["07_dfd_level0.jpeg"], ["slide10_dfd0.png"]),
    "dfd1": (dfd_level1, ["08_dfd_level1.jpeg"], ["slide11_dfd1.png"]),
    "dfd1_actions": (dfd_level1_actions, [], ["slide12_dfd1_actions.png"]),
    "dfd2": (dfd_level2, ["02_dfd_level2.png"], []),
    "dfd2_1": (dfd_level2_1, [], ["slide13_dfd2_1.png"]),
    "dfd2_2": (dfd_level2_2, [], ["slide14_dfd2_2.png"]),
    "dfd2_3": (dfd_level2_3, [], ["slide09_flowchart_2.png", "slide15_dfd2_3.png"]),
    "usecase": (use_case, ["03_use_case.png"], ["slide16_usecase.png"]),
    "usecase_detail": (
        use_case_detail,
        ["04_use_case_detail.png"],
        ["slide17_usecase_detail.png"],
    ),
    "class1": (class_1, ["09_class_1.png"], ["slide18_class1.png"]),
    "class2": (class_2, ["10_class_2.png"], ["slide19_class2.png"]),
    "seq1": (sequence_1, ["11_sequence_1.png"], ["slide20_seq1.png"]),
    "seq2": (sequence_2, ["12_sequence_2.png"], ["slide21_seq2.png"]),
    "er_conceptual": (er_conceptual, ["05_er_conceptual.png"], []),
    "er_canonical": (er_canonical, ["06_er_canonical.png"], ["slide22_er.png"]),
    "activity1": (activity_1, ["13_activity_1.png"], ["slide23_activity1.png"]),
    "activity2": (activity_2, ["14_activity_2.png"], ["slide24_activity2.png"]),
}


def main() -> int:
    SRC_DIR.mkdir(parents=True, exist_ok=True)
    SLIDE_DIR.mkdir(parents=True, exist_ok=True)
    manifest: list[dict] = []
    for key, (builder, docs_targets, slide_targets) in SPECS.items():
        diagram = builder()
        html_path = SRC_DIR / f"{key}.html"
        html_path.write_text(diagram.render_html(), encoding="utf-8")
        targets = [DIAG_DIR / t for t in docs_targets] + [
            SLIDE_DIR / t for t in slide_targets
        ]
        for target in targets:
            manifest.append(
                {
                    "html": html_path.relative_to(ROOT).as_posix(),
                    "output": target.relative_to(ROOT).as_posix(),
                    "width": diagram.width,
                    "height": diagram.height,
                }
            )
    manifest_path = SRC_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    node = "node"
    result = subprocess.run(
        [node, str(ROOT / "scripts" / "render_diagrams.mjs"), str(manifest_path)],
        cwd=ROOT,
        check=False,
    )
    if result.returncode != 0:
        return result.returncode
    # Mirror the root-level diagram copies used in the original deck/repo.
    for docs_name, root_name in ROOT_DUPLICATES.items():
        source = DIAG_DIR / docs_name
        if source.exists():
            (ROOT / root_name).write_bytes(source.read_bytes())
            print("mirrored", root_name)
    # Keep the hand-drawn original sketch copy in sync.
    sketch = DIAG_DIR / "00_original_sketch.jpeg"
    root_sketch = ROOT / "WhatsApp Image 2026-10-07 at 11.13.59 AM.jpeg"
    if (
        sketch.exists()
        and root_sketch.exists()
        and sketch.read_bytes() != root_sketch.read_bytes()
    ):
        root_sketch.write_bytes(sketch.read_bytes())
    print(f"generated {len(manifest)} images from {len(SPECS)} diagrams")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
