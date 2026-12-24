"""Rule-based v0 document analyzer: static checks only, nothing is executed.

Covers signature/extension mismatches, executable and archive signatures,
PDF active-content markers, OOXML macro projects, the EICAR test signature and
unreadable attachment bytes. Deeper parsing (oletools, YARA, VirusTotal hash
lookup, no-network sandbox) arrives in Phase 6 behind this same Analyzer.
"""

from __future__ import annotations

import logging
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
    pdf_bytes_outside_streams,
    scan_pdf_deep,
    zip_entry_names_safe,
)
from app.analyzers.registry import register_analyzer
from app.core.config import get_settings
from app.extraction.filetype import detect_file_type
from app.intel.sandbox import (
    MAX_SANDBOX_BYTES,
    SandboxAnalyzer,
    get_default_sandbox_client,
)
from app.intel.virustotal import (
    VirusTotalLookup,
    get_default_vt_client,
)
from app.schemas.verdict import EvidenceSeverity, ModuleName, Verdict

logger = logging.getLogger(__name__)

MODEL_VERSION = "document-static-v1"
MAX_SANDBOX_ATTACHMENTS_PER_EMAIL = 5
_SANDBOX_CODE_RE = re.compile(r"^sandbox_[a-z0-9_]{1,48}$")
_VALID_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})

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
    lowered = pdf_bytes_outside_streams(data).lower()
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
_PDF_WEIGHTS["pdf_auto_action"] = ("medium", 0.3)


def _zip_names(data: bytes) -> list[str] | None:
    return zip_entry_names_safe(data)


def _apply_virustotal(
    name: str,
    digest: str,
    vt_client: VirusTotalLookup | None,
    findings: FindingAccumulator,
    seen: set[str],
) -> None:
    if vt_client is None or digest in seen:
        return
    seen.add(digest)
    try:
        result = vt_client.lookup_hash(digest)
    except Exception as exc:  # enrichment must never fail the document verdict
        logger.info("virustotal_lookup_failed", extra={"error_type": type(exc).__name__})
        return
    if result.status == "analyzed":
        total = (
            result.malicious_engines
            + result.suspicious_engines
            + result.harmless_engines
            + result.undetected_engines
        )
        if result.malicious_engines >= 3:
            findings.add(
                "virustotal_malicious",
                "high",
                0.85,
                f"{name}: engines={result.malicious_engines}; "
                f"{result.malicious_engines}/{total} VirusTotal engines flagged this file",
            )
        elif result.malicious_engines or result.suspicious_engines:
            findings.add(
                "virustotal_suspicious",
                "low",
                0.2,
                f"{name}: engines={result.malicious_engines}; "
                f"{result.suspicious_engines} suspicious on VirusTotal",
            )
    elif result.status == "unknown":
        findings.add(
            "virustotal_unknown",
            "info",
            0.0,
            f"{name}: hash {digest[:12]}... is unknown to VirusTotal (not proven clean)",
        )


def _apply_sandbox(
    name: str,
    data: bytes,
    sandbox_client: SandboxAnalyzer | None,
    findings: FindingAccumulator,
) -> None:
    if sandbox_client is None:
        return
    try:
        result = sandbox_client.analyze(name, data, kind="document")
    except Exception as exc:
        logger.info("sandbox_analysis_failed", extra={"error_type": type(exc).__name__})
        return
    if result.status != "ok":
        return
    for item in result.findings[:20]:
        code = str(item.get("code", ""))
        if not _SANDBOX_CODE_RE.fullmatch(code):
            continue
        raw_severity = str(item.get("severity", "low"))
        severity: EvidenceSeverity = (
            raw_severity if raw_severity in _VALID_SEVERITIES else "low"  # type: ignore[assignment]
        )
        try:
            weight = float(item.get("weight", 0.2))
        except (TypeError, ValueError):
            weight = 0.2
        detail = str(item.get("detail", ""))[:300]
        findings.add(code, severity, weight, detail or f"{name}: sandbox finding")


def _analyze_document(
    attachment: EmailAttachment,
    findings: FindingAccumulator,
    *,
    yara_scanner: YaraScanner,
    vba_scanner: VbaScanner,
    vt_client: VirusTotalLookup | None,
    sandbox_client: SandboxAnalyzer | None,
    seen_hashes: set[str],
    sandbox_budget: list[int],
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
        if deep.encrypted:
            findings.add(
                "pdf_encrypted",
                "info",
                0.0,
                f"{name}: password-protected/encrypted PDF; content was not decrypted",
            )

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

    digest = (attachment.sha256 or "").strip().lower()
    _apply_virustotal(name, digest, vt_client, findings, seen_hashes)
    if sandbox_client is not None and len(data) <= MAX_SANDBOX_BYTES and sandbox_budget[0] > 0:
        sandbox_budget[0] -= 1
        _apply_sandbox(name, data, sandbox_client, findings)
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
        vt_client: VirusTotalLookup | None = None,
        sandbox_client: SandboxAnalyzer | None = None,
        use_virustotal: bool = True,
        use_sandbox: bool = True,
    ) -> None:
        self._yara_scanner = yara_scanner
        self._vba_scanner = vba_scanner
        self._vt_client = vt_client
        self._sandbox_client = sandbox_client
        self._use_virustotal = use_virustotal
        self._use_sandbox = use_sandbox

    def analyze(self, email: EmailContext) -> Verdict:
        documents = [item for item in email.attachments if not _is_image_attachment(item)]
        if not documents:
            return make_verdict(self.module, [], model_version=MODEL_VERSION, skipped=True)
        findings = FindingAccumulator()
        settings = get_settings()
        yara_scanner = self._yara_scanner or DefaultYaraScanner()
        vba_scanner = self._vba_scanner or OleVbaScanner()
        vt_client: VirusTotalLookup | None = self._vt_client if self._use_virustotal else None
        if vt_client is None and self._use_virustotal and settings.virustotal_enabled:
            vt_client = get_default_vt_client()
        sandbox_client: SandboxAnalyzer | None = self._sandbox_client if self._use_sandbox else None
        if sandbox_client is None and self._use_sandbox and settings.sandbox_enabled:
            sandbox_client = get_default_sandbox_client()
        seen_hashes: set[str] = set()
        sandbox_budget = [MAX_SANDBOX_ATTACHMENTS_PER_EMAIL]
        all_readable = True
        for attachment in documents:
            if not _analyze_document(
                attachment,
                findings,
                yara_scanner=yara_scanner,
                vba_scanner=vba_scanner,
                vt_client=vt_client,
                sandbox_client=sandbox_client,
                seen_hashes=seen_hashes,
                sandbox_budget=sandbox_budget,
            ):
                all_readable = False
        verdict = make_verdict(self.module, findings.findings(), model_version=MODEL_VERSION)
        if not all_readable:
            return verdict.model_copy(update={"status": "failed", "label": "incomplete"})
        return verdict
