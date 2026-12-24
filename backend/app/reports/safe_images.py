"""Safe image rendering policy for verified image attachments.

Only raster images that the image analyzer marked clean in a complete report may
be rendered in the reader. SVG, HTML, unreadable/oversized files and images from
incomplete/unanalysed/suspicious reports stay hidden as metadata only. Remote
HTML images are never loaded at all (email HTML is never rendered).
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.models import AnalysisResult, Attachment, Email, ThreatReport
from app.extraction.filetype import detect_file_type

SAFE_IMAGE_TYPES: frozenset[str] = frozenset({"image/png", "image/jpeg", "image/gif", "image/webp"})
MAX_RENDER_IMAGE_BYTES = 8 * 1024 * 1024


def images_restricted(session: Session, email_row: Email) -> bool:
    """Hide images only for emails/images detected as malicious (or quarantined/spam)."""
    if (email_row.folder or "").lower() in {"quarantine", "spam"}:
        return True
    report = email_row.threat_report or session.scalar(
        select(ThreatReport).where(ThreatReport.email_id == email_row.email_id)
    )
    if report is None:
        return False
    if (report.risk_level or "").lower() in {"high", "critical"}:
        return True
    image_result = session.scalar(
        select(AnalysisResult).where(
            AnalysisResult.report_id == report.report_id,
            AnalysisResult.module == "image",
        )
    )
    return bool(
        image_result is not None
        and (image_result.verdict or "").lower() in {"malicious", "suspicious"}
    )


def safe_image_attachment_ids(session: Session, email_row: Email) -> set[int]:
    """Attachment ids on this email eligible for inline rendering."""
    candidates = [
        item for item in email_row.attachments if (item.file_type or "").lower() in SAFE_IMAGE_TYPES
    ]
    if not candidates or images_restricted(session, email_row):
        return set()
    safe: set[int] = set()
    for item in candidates:
        if item.size is not None and int(item.size) > MAX_RENDER_IMAGE_BYTES:
            continue
        if item.attachment_id is not None:
            safe.add(int(item.attachment_id))
    return safe


def load_safe_image_bytes(attachment: Attachment) -> tuple[bytes, str]:
    """Read and re-verify a safe raster attachment; raises ValueError/FileNotFoundError."""
    declared = (attachment.file_type or "").lower()
    if declared not in SAFE_IMAGE_TYPES:
        raise ValueError("unsupported_image_type")
    if attachment.size is not None and int(attachment.size) > MAX_RENDER_IMAGE_BYTES:
        raise ValueError("image_too_large")
    if not attachment.file_path:
        raise FileNotFoundError("image_file_missing")
    base = Path(get_settings().mail_store_dir).resolve()
    path = Path(attachment.file_path).resolve()
    if not path.is_relative_to(base) or not path.is_file():
        raise FileNotFoundError("image_file_missing")
    data = path.read_bytes()
    if not data or len(data) > MAX_RENDER_IMAGE_BYTES:
        raise ValueError("image_too_large")
    detected = detect_file_type(data, None)
    if detected != declared or detected not in SAFE_IMAGE_TYPES:
        raise ValueError("image_signature_mismatch")
    return data, detected
