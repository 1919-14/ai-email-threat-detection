"""Link/attachment extraction from parsed email."""

from app.extraction.attachments import AttachmentStore
from app.extraction.filetype import detect_file_type, extension_for, safe_display_name
from app.extraction.links import (
    ExtractedLink,
    LinkExtraction,
    extract_links,
    has_domain_mismatch,
    normalize_url,
)
from app.extraction.service import (
    ExtractionSummary,
    parse_and_extract_email,
    persist_extraction,
)

__all__ = [
    "AttachmentStore",
    "ExtractedLink",
    "ExtractionSummary",
    "LinkExtraction",
    "detect_file_type",
    "extension_for",
    "extract_links",
    "has_domain_mismatch",
    "normalize_url",
    "parse_and_extract_email",
    "persist_extraction",
    "safe_display_name",
]
