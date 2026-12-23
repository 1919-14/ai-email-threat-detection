"""Rule-based v0 document analyzer: static checks only, nothing is executed.

Covers signature/extension mismatches, executable and archive signatures,
PDF active-content markers, OOXML macro projects, the EICAR test signature and
unreadable attachment bytes. Deeper parsing (oletools, YARA, VirusTotal hash
lookup, no-network sandbox) arrives in Phase 6 behind this same Analyzer.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import ClassVar

from app.analyzers.base import Analyzer, FindingAccumulator, make_verdict
from app.analyzers.context import EmailAttachment, EmailContext
from app.analyzers.document_checks import (
    ENTROPY_WEAK_THRESHOLD,
    MAX_DEEP_SCAN_BYTES,
    DefaultYaraScanner,
    OleVbaScanner,
    VbaScanner,
    YaraScanner,
    byte_entropy,
    scan_pdf_deep,
    zip_entry_names_safe,
)
from app.analyzers.registry import register_analyzer
from app.extraction.filetype import detect_file_type
from app.schemas.verdict import EvidenceSeverity, ModuleName, Verdict

MODEL_VERSION = "document-static-v1"

OOXML_WORD = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
OOXML_EXCEL = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
OOXML_POWERPOINT = "application/vnd.openxmlformats-officedocument.presentationml.presentation"

OLE_STORAGE = "application/x-ole-storage"
_EXECUTABLE_MIMES = frozenset(
    {
        "application/x-dosexec",
        "application/x-executable",
        "application/x-mach-binary",
    }
)
_ARCHIVE_MIMES = frozenset(
    {
        "application/zip",
        "application/x-7z-compressed",
        "application/vnd.rar",
        "application/gzip",
        "application/x-bzip2",
        "application/x-xz",
        "application/vnd.ms-cab-compressed",
    }
)
_GENERIC_MIMES = frozenset({"", "application/octet-stream"})

# Extension -> MIME types the bytes are allowed to have.
_EXTENSION_MIMES: dict[str, frozenset[str]] = {
    ".pdf": frozenset({"application/pdf"}),
    ".doc": frozenset({"application/msword", OLE_STORAGE}),
    ".xls": frozenset({"application/vnd.ms-excel", OLE_STORAGE}),
    ".ppt": frozenset({"application/vnd.ms-powerpoint", OLE_STORAGE}),
    ".docx": frozenset({OOXML_WORD}),
    ".xlsx": frozenset({OOXML_EXCEL}),
    ".pptx": frozenset({OOXML_POWERPOINT}),
    ".zip": frozenset({"application/zip", OOXML_WORD, OOXML_EXCEL, OOXML_POWERPOINT}),
    ".rar": frozenset({"application/vnd.rar"}),
    ".7z": frozenset({"application/x-7z-compressed"}),
    ".gz": frozenset({"application/gzip"}),
    ".exe": frozenset({"application/x-dosexec"}),
    ".dll": frozenset({"application/x-dosexec"}),
    ".scr": frozenset({"application/x-dosexec"}),
    ".elf": frozenset({"application/x-executable"}),
    ".macho": frozenset({"application/x-mach-binary"}),
}
_OLE_COMPATIBLE = frozenset(
    {"application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint"}
)

EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

_PDF_MARKERS: tuple[tuple[str, EvidenceSeverity, bytes, float], ...] = (
    ("pdf_javascript", "high", b"/javascript", 0.55),
    ("pdf_auto_action", "medium", b"/openaction", 0.3),
    ("pdf_additional_actions", "medium", b"/aa", 0.25),
    ("pdf_launch_action", "high", b"/launch", 0.7),
    ("pdf_embedded_file", "high", b"/embeddedfile", 0.45),
    ("pdf_rich_media", "medium", b"/richmedia", 0.35),
    ("pdf_xfa_form", "low", b"/xfa", 0.25),
)
_PDF_JS_SHORT_RE = re.compile(rb"/js(?![a-z0-9])")


def _is_image_attachment(attachment: EmailAttachment) -> bool:
    return (attachment.file_type or "").lower().startswith("image/")


def _pdf_markers(data: bytes) -> list[tuple[str, EvidenceSeverity, float]]:
    lowered = data.lower()
    hits: list[tuple[str, EvidenceSeverity, float]] = []
    for code, severity, marker, weight in _PDF_MARKERS:
        found = lowered.find(marker) != -1
        if code == "pdf_javascript" and not found:
            found = _PDF_JS_SHORT_RE.search(lowered) is not None
        if found:
            hits.append((code, severity, weight))
    return hits


_PDF_WEIGHTS: dict[str, tuple[EvidenceSeverity, float]] = {
    code: (severity, weight) for code, severity, _marker, weight in _PDF_MARKERS
}


def _zip_names(data: bytes) -> list[str] | None:
    return zip_entry_names_safe(data)


def _analyze_document(
    attachment: EmailAttachment,
    findings: FindingAccumulator,
    *,
    yara_scanner: YaraScanner,
    vba_scanner: VbaScanner,
) -> bool:
    name = attachment.file_name or "unnamed"
    if attachment.data is None:
        findings.add(
            "document_unreadable_attachment",
            "high",
            0.0,
            f"{name}: attachment bytes are unavailable",
        )
        return False

    data = attachment.data
    declared = (attachment.file_type or "").lower()
    detected = detect_file_type(data, declared)
    suffix = PurePosixPath(name).suffix.lower()

    if EICAR_SIGNATURE in data[:MAX_DEEP_SCAN_BYTES]:
        findings.add(
            "document_eicar_signature",
            "critical",
            1.0,
            f"{name}: matches the EICAR antivirus test signature",
        )

    if detected in _EXECUTABLE_MIMES:
        findings.add(
            "document_executable",
            "critical",
            0.85,
            f"{name}: executable signature ({detected})",
        )
    elif detected in _ARCHIVE_MIMES:
        findings.add(
            "document_archive",
            "medium",
            0.3,
            f"{name}: archive container ({detected})",
        )

    allowed = _EXTENSION_MIMES.get(suffix)
    if allowed is not None:
        if detected not in allowed:
            findings.add(
                "document_extension_mismatch",
                "high",
                0.6,
                f"{name}: extension {suffix} does not match {detected} bytes",
            )
    elif declared not in _GENERIC_MIMES and declared != detected:
        ole_ok = detected == OLE_STORAGE and declared in _OLE_COMPATIBLE
        if not ole_ok:
            findings.add(
                "document_signature_mismatch",
                "high",
                0.45,
                f"{name}: declared {declared}, bytes are {detected}",
            )

    if detected == "application/pdf" or data.startswith(b"%PDF-"):
        marker_hits: dict[str, tuple[EvidenceSeverity, float, str]] = {}
        for code, severity, weight in _pdf_markers(data):
            marker_hits[code] = (severity, weight, f"{name} ({detected})")
        deep = scan_pdf_deep(data)
        deep_flags = {
            "pdf_javascript": deep.javascript,
            "pdf_auto_action": deep.open_action,
            "pdf_launch_action": deep.launch_action,
            "pdf_embedded_file": bool(deep.embedded_files),
            "pdf_xfa_form": deep.xfa,
            "pdf_additional_actions": deep.additional_actions,
            "pdf_rich_media": deep.rich_media,
        }
        for code, fired in deep_flags.items():
            if fired and code not in marker_hits:
                severity, weight = _PDF_WEIGHTS.get(code, ("medium", 0.3))
                extra = ""
                if code == "pdf_embedded_file" and deep.embedded_files:
                    extra = f": {', '.join(deep.embedded_files[:3])}"
                marker_hits[code] = (
                    severity,
                    weight,
                    f"{name} ({detected}{extra})",
                )
        for code, (severity, weight, detail) in marker_hits.items():
            findings.add(code, severity, weight, detail)

    if detected in {OOXML_WORD, OOXML_EXCEL, OOXML_POWERPOINT, "application/zip"}:
        names = _zip_names(data)
        macro_entries: list[str] = []
        if names is not None:
            macro_entries = [
                entry
                for entry in names
                if entry.replace("\\", "/").rsplit("/", 1)[-1].lower()
                in {"vbaproject.bin", "vbadata.xml"}
                or entry.lower().endswith(".vba")
            ]
            if macro_entries:
                findings.add(
                    "office_macro_project",
                    "high",
                    0.75,
                    f"{name}: contains VBA macro project ({macro_entries[0][:120]})",
                )

    if detected in {
        OOXML_WORD,
        OOXML_EXCEL,
        OOXML_POWERPOINT,
        OLE_STORAGE,
        "application/msword",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
    }:
        vba = vba_scanner.scan(name, data)
        zip_macro_already = detected in {
            OOXML_WORD,
            OOXML_EXCEL,
            OOXML_POWERPOINT,
            "application/zip",
        } and bool(macro_entries)
        if vba.macros and not zip_macro_already:
            findings.add(
                "office_macro_project",
                "high",
                0.75,
                f"{name}: oletools detected a VBA macro project",
            )
        if vba.suspicious_keywords or vba.auto_exec:
            keywords = ", ".join(vba.suspicious_keywords[:6]) or "auto-exec entry point"
            findings.add(
                "office_vba_suspicious",
                "high",
                0.8,
                f"{name}: suspicious VBA keywords ({keywords})",
            )

    if detected == OLE_STORAGE:
        findings.add(
            "document_legacy_ole_container",
            "low",
            0.2,
            f"{name}: legacy OLE compound document",
        )

    if len(data) >= 1024:
        entropy = byte_entropy(data)
        if entropy >= ENTROPY_WEAK_THRESHOLD:
            findings.add(
                "document_high_entropy",
                "low",
                0.1,
                f"{name}: high byte entropy ({entropy:.2f})",
            )

    yara_rules = yara_scanner.scan(data)
    if yara_rules:
        yara_severity: EvidenceSeverity = (
            "critical" if any("eicar" in rule.lower() for rule in yara_rules) else "high"
        )
        findings.add(
            "document_yara_match",
            yara_severity,
            0.6,
            f"{name}: YARA matched {', '.join(yara_rules[:5])}",
        )
    return True


@register_analyzer
class DocumentAnalyzer(Analyzer):
    """Static document checks over non-image attachments (YARA/PDF/VBA/entropy)."""

    module: ClassVar[ModuleName] = "document"
    model_version: ClassVar[str] = MODEL_VERSION

    def __init__(
        self,
        *,
        yara_scanner: YaraScanner | None = None,
        vba_scanner: VbaScanner | None = None,
    ) -> None:
        self._yara_scanner = yara_scanner
        self._vba_scanner = vba_scanner

    def analyze(self, email: EmailContext) -> Verdict:
        documents = [item for item in email.attachments if not _is_image_attachment(item)]
        if not documents:
            return make_verdict(self.module, [], model_version=MODEL_VERSION, skipped=True)
        findings = FindingAccumulator()
        yara_scanner = self._yara_scanner or DefaultYaraScanner()
        vba_scanner = self._vba_scanner or OleVbaScanner()
        all_readable = True
        for attachment in documents:
            if not _analyze_document(
                attachment,
                findings,
                yara_scanner=yara_scanner,
                vba_scanner=vba_scanner,
            ):
                all_readable = False
        verdict = make_verdict(self.module, findings.findings(), model_version=MODEL_VERSION)
        if not all_readable:
            return verdict.model_copy(update={"status": "failed", "label": "incomplete"})
        return verdict
