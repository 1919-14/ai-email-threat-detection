"""Static document scanners: YARA, PDF object/stream inspection and VBA/oletools."""

from __future__ import annotations

import contextlib
import io
import logging
import math
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

logger = logging.getLogger(__name__)

YARA_RULES_PATH = Path(__file__).resolve().parent / "rules" / "malware.yar"
MAX_DEEP_SCAN_BYTES = 5_000_000
MAX_ZIP_ENTRIES = 1000
MAX_PDF_STREAMS = 50
MAX_PDF_COMPRESSED_STREAM = 500_000
MAX_PDF_DECOMPRESSED_STREAM = 1_000_000
MAX_PDF_PAGES = 200
MAX_VBA_SCAN_BYTES = 5_000_000
MAX_ENTROPY_SAMPLE = 4_000_000
ENTROPY_WEAK_THRESHOLD = 7.5

_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL | re.IGNORECASE)
_FLATE_HINT_RE = re.compile(rb"/FlateDecode", re.IGNORECASE)
_PDF_DEEP_MARKERS: tuple[tuple[str, bytes], ...] = (
    ("pdf_javascript", b"/javascript"),
    ("pdf_javascript", b"/js"),
    ("pdf_launch_action", b"/launch"),
    ("pdf_embedded_file", b"/embeddedfile"),
    ("pdf_additional_actions", b"/aa"),
    ("pdf_xfa_form", b"/xfa"),
    ("pdf_rich_media", b"/richmedia"),
)
_OPEN_ACTION_RE = re.compile(rb"/OpenAction\b", re.IGNORECASE)


def pdf_bytes_outside_streams(data: bytes) -> bytes:
    """Raw PDF bytes with stream payloads removed (avoids binary false hits)."""
    return _STREAM_RE.sub(b"", data[:MAX_DEEP_SCAN_BYTES])


def open_action_is_active(raw: bytes) -> bool:
    """True unless /OpenAction is a harmless initial-view page destination."""
    for match in _OPEN_ACTION_RE.finditer(raw[:MAX_DEEP_SCAN_BYTES]):
        tail = raw[match.end() : match.end() + 512].lstrip()
        if tail.startswith(b"["):
            # Page destination array e.g. [3 0 R /Fit] - just initial view.
            continue
        if tail.startswith(b"<<"):
            head = tail.lower()
            action = re.search(rb"/s\s*/([a-z0-9]+)", head)
            if action is not None and action.group(1) == b"goto":
                continue
            return True
        return True
    return False


_VBA_SUSPICIOUS_KEYWORDS = frozenset(
    {
        "autoopen",
        "auto_open",
        "document_open",
        "workbook_open",
        "shell",
        "createobject",
        "powershell",
        "wscript.shell",
        "xmlhttp",
        "urldownloadtofile",
        "environ",
    }
)


class YaraScanner(Protocol):
    def scan(self, data: bytes) -> list[str]: ...


class DefaultYaraScanner:
    """Compile in-repo YARA rules once and scan attachment bytes (no execution)."""

    def __init__(self, rules_path: Path = YARA_RULES_PATH) -> None:
        self._rules_path = rules_path
        self._rules: Any = None
        self._failed = False

    def _compile(self) -> Any:
        if self._rules is not None:
            return self._rules
        if self._failed:
            return None
        try:
            import yara

            if not self._rules_path.is_file():
                self._failed = True
                return None
            self._rules = yara.compile(filepath=str(self._rules_path))
            return self._rules
        except Exception as exc:
            logger.info("yara_compile_failed", extra={"error_type": type(exc).__name__})
            self._failed = True
            return None

    def scan(self, data: bytes) -> list[str]:
        if not data or len(data) > MAX_DEEP_SCAN_BYTES:
            return []
        rules = self._compile()
        if rules is None:
            return []
        try:
            matches = rules.match(data=data)
            return sorted({str(getattr(match, "rule", match)) for match in matches})
        except Exception as exc:
            logger.info("yara_scan_failed", extra={"error_type": type(exc).__name__})
            return []


@dataclass(frozen=True)
class VbaScanResult:
    macros: bool = False
    suspicious_keywords: tuple[str, ...] = field(default_factory=tuple)
    auto_exec: bool = False


class VbaScanner(Protocol):
    def scan(self, filename: str, data: bytes) -> VbaScanResult: ...


class OleVbaScanner:
    """Parse OLE/OOXML VBA projects with oletools (never executes code)."""

    def scan(self, filename: str, data: bytes) -> VbaScanResult:
        if not data or len(data) > MAX_VBA_SCAN_BYTES:
            return VbaScanResult()
        try:
            from oletools.olevba import VBA_Parser
        except ImportError:
            return VbaScanResult()
        parser = None
        try:
            parser = VBA_Parser(filename or "attachment.bin", data=data)
            if not parser.detect_vba_macros():
                return VbaScanResult()
            macros = True
            keywords: list[str] = []
            auto_exec = False
            for entry in parser.analyze_macros():
                if not isinstance(entry, tuple) or len(entry) < 2:
                    continue
                keyword = str(entry[1] or "").strip().lower()
                if not keyword:
                    continue
                if keyword in _VBA_SUSPICIOUS_KEYWORDS:
                    if keyword not in keywords:
                        keywords.append(keyword)
                    if keyword in {"autoopen", "auto_open", "document_open", "workbook_open"}:
                        auto_exec = True
            return VbaScanResult(
                macros=macros,
                suspicious_keywords=tuple(keywords[:10]),
                auto_exec=auto_exec,
            )
        except Exception as exc:
            logger.info("oletools_scan_failed", extra={"error_type": type(exc).__name__})
            return VbaScanResult()
        finally:
            if parser is not None:
                with contextlib.suppress(Exception):
                    parser.close()


@dataclass(frozen=True)
class PdfDeepFeatures:
    javascript: bool = False
    open_action: bool = False
    launch_action: bool = False
    embedded_files: tuple[str, ...] = ()
    xfa: bool = False
    additional_actions: bool = False
    rich_media: bool = False
    encrypted: bool = False
    page_count: int = 0
    stream_markers: tuple[str, ...] = ()


def _pdf_stream_payloads(data: bytes) -> list[bytes]:
    payloads: list[bytes] = []
    for index, match in enumerate(_STREAM_RE.finditer(data[:MAX_DEEP_SCAN_BYTES])):
        if index >= MAX_PDF_STREAMS:
            break
        raw = match.group(1)
        if len(raw) > MAX_PDF_COMPRESSED_STREAM:
            continue
        if _FLATE_HINT_RE.search(data[: match.start()][-500:]) or raw[:1] == b"x":
            try:
                decompressor = zlib.decompressobj()
                decoded = decompressor.decompress(raw, MAX_PDF_DECOMPRESSED_STREAM)
                if decoded:
                    payloads.append(decoded)
            except zlib.error:
                payloads.append(raw)
        else:
            payloads.append(raw)
    return payloads


def scan_pdf_deep(data: bytes) -> PdfDeepFeatures:
    """Inspect PDF objects and decoded streams with bounded pypdf use."""
    if not data or len(data) > MAX_DEEP_SCAN_BYTES or not data.startswith(b"%PDF-"):
        return PdfDeepFeatures()
    payloads = _pdf_stream_payloads(data)
    stream_blob = b"\n".join(payloads).lower()
    outside = pdf_bytes_outside_streams(data)
    markers: list[str] = []
    for code, marker in _PDF_DEEP_MARKERS:
        if marker in stream_blob and code not in markers:
            markers.append(code)

    javascript = "pdf_javascript" in markers
    open_action = open_action_is_active(outside) or open_action_is_active(stream_blob)
    launch_action = "pdf_launch_action" in markers
    embedded_files: list[str] = []
    xfa = "pdf_xfa_form" in markers
    additional = "pdf_additional_actions" in markers
    rich_media = "pdf_rich_media" in markers
    encrypted = False
    page_count = 0

    lowered = outside.lower()
    if b"/javascript" in lowered or re.search(rb"/js(?![a-z0-9])", lowered):
        javascript = True
    if b"/launch" in lowered:
        launch_action = True
    if b"/embeddedfile" in lowered:
        embedded_files.append("EmbeddedFile")
    if b"/xfa" in lowered:
        xfa = True
    if b"/aa" in lowered:
        additional = True
    if b"/richmedia" in lowered:
        rich_media = True

    try:
        import pypdf
        from pypdf.generic import DictionaryObject, IndirectObject

        reader = pypdf.PdfReader(io.BytesIO(data), strict=False)
        encrypted = bool(reader.is_encrypted)
        page_count = len(reader.pages)
        if page_count > MAX_PDF_PAGES:
            page_count = MAX_PDF_PAGES
        root = reader.trailer.get("/Root")
        root_dict = root.get_object() if isinstance(root, IndirectObject) else root
        if isinstance(root_dict, DictionaryObject):

            def _lookup(value: Any) -> Any:
                return value.get_object() if isinstance(value, IndirectObject) else value

            if "/OpenAction" in root_dict:
                resolved = _lookup(root_dict.get("/OpenAction"))
                if isinstance(resolved, DictionaryObject):
                    action_name = str(_lookup(resolved.get("/S")) or "")
                    open_action = action_name not in {"/GoTo"}
                elif isinstance(resolved, list):
                    # [page /Fit] or [page /XYZ ...] is only the initial view.
                    open_action = False
                else:
                    open_action = True
            else:
                open_action = False

            names = _lookup(root_dict.get("/Names"))
            if isinstance(names, DictionaryObject):
                embedded = _lookup(names.get("/EmbeddedFiles"))
                if isinstance(embedded, DictionaryObject):
                    embedded_files.append("Names/EmbeddedFiles")
            acroform = _lookup(root_dict.get("/AcroForm"))
            if isinstance(acroform, DictionaryObject) and "/XFA" in acroform:
                xfa = True
            if "/AA" in root_dict:
                additional = True
        pages = reader.pages[:MAX_PDF_PAGES]
        for page in pages:
            try:
                page_dict = page.get_object()
            except Exception:
                continue
            if not isinstance(page_dict, DictionaryObject):
                continue
            if "/AA" in page_dict:
                additional = True
            if "/JavaScript" in page_dict or "/JS" in page_dict:
                javascript = True
            annots = _lookup(page_dict.get("/Annots"))
            if isinstance(annots, list):
                for item in annots[:100]:
                    annot = _lookup(item)
                    if not isinstance(annot, DictionaryObject):
                        continue
                    action = _lookup(annot.get("/A"))
                    if isinstance(action, DictionaryObject):
                        if "/JavaScript" in action or "/JS" in action:
                            javascript = True
                        if "/Launch" in action:
                            launch_action = True
                        if "/RichMedia" in action:
                            rich_media = True
                    if "/FS" in annot or "/EF" in annot:
                        embedded_files.append("AnnotFileAttachment")
            for marker_name in ("/JS", "/JavaScript", "/Launch"):
                if marker_name in page_dict:
                    if marker_name == "/Launch":
                        launch_action = True
                    else:
                        javascript = True
    except Exception as exc:
        logger.info("pdf_deep_parse_failed", extra={"error_type": type(exc).__name__})

    return PdfDeepFeatures(
        javascript=javascript,
        open_action=open_action,
        launch_action=launch_action,
        embedded_files=tuple(sorted(set(embedded_files))[:10]),
        xfa=xfa,
        additional_actions=additional,
        rich_media=rich_media,
        encrypted=encrypted,
        page_count=page_count,
        stream_markers=tuple(markers),
    )


def zip_entry_names_safe(data: bytes) -> list[str] | None:
    """Return bounded zip entry names without extracting anything."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names: list[str] = []
            for info in archive.infolist():
                if len(names) >= MAX_ZIP_ENTRIES:
                    break
                names.append(info.filename)
            return names
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError):
        return None


def byte_entropy(data: bytes) -> float:
    sample = data[:MAX_ENTROPY_SAMPLE]
    if not sample:
        return 0.0
    counts = [0] * 256
    for byte in sample:
        counts[byte] += 1
    total = len(sample)
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


__all__ = [
    "ENTROPY_WEAK_THRESHOLD",
    "MAX_DEEP_SCAN_BYTES",
    "YARA_RULES_PATH",
    "DefaultYaraScanner",
    "OleVbaScanner",
    "PdfDeepFeatures",
    "VbaScanResult",
    "VbaScanner",
    "YaraScanner",
    "byte_entropy",
    "scan_pdf_deep",
    "zip_entry_names_safe",
]
