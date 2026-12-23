from __future__ import annotations

import hashlib
import io
import random
import zipfile
import zlib

from app.analyzers.context import EmailAttachment, EmailContext
from app.analyzers.document import EICAR_SIGNATURE, OOXML_WORD, DocumentAnalyzer
from app.analyzers.document_checks import (
    DefaultYaraScanner,
    OleVbaScanner,
    VbaScanResult,
    byte_entropy,
    scan_pdf_deep,
)


def _attachment(name: str, data: bytes, file_type: str) -> EmailAttachment:
    return EmailAttachment(
        file_name=name,
        file_type=file_type,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        is_inline_image=False,
        data=data,
    )


def _email(data: bytes, name: str = "file.pdf", file_type: str = "application/pdf") -> EmailContext:
    return EmailContext(
        email_id=1,
        subject="",
        sender="sender@example.test",
        body="",
        attachments=(_attachment(name, data, file_type),),
    )


def _zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _docx(macro: bool = False) -> bytes:
    entries = {"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"}
    if macro:
        entries["word/vbaProject.bin"] = b"macro-bytes"
    return _zip(entries)


def _clean_pdf() -> bytes:
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\n0 1\n%%EOF\n"


def _compressed_pdf_with_javascript() -> bytes:
    payload = b"<< /JavaScript (app.alert('hidden')) >>"
    compressed = zlib.compress(payload)
    return (
        b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length "
        + str(len(compressed)).encode()
        + b" >>\nstream\n"
        + compressed
        + b"\nendstream\nendobj\n%%EOF\n"
    )


def test_clean_pdf_docx_and_ole_have_no_yara_or_vba_findings() -> None:
    clean = DocumentAnalyzer().analyze(
        EmailContext(
            email_id=1,
            subject="",
            sender="sender@example.test",
            body="",
            attachments=(
                _attachment("report.pdf", _clean_pdf(), "application/pdf"),
                _attachment("report.docx", _docx(), OOXML_WORD),
            ),
        )
    )
    assert clean.status == "ok"
    assert clean.label == "clean"
    assert clean.score == 0.0
    assert clean.evidence == []
    assert clean.model_version == "document-static-v1"

    assert DefaultYaraScanner().scan(_clean_pdf()) == []
    assert DefaultYaraScanner().scan(_docx()) == []
    assert OleVbaScanner().scan("report.docx", _docx()).macros is False


def test_eicar_generated_at_test_time_is_flagged_by_rules_and_yara() -> None:
    verdict = DocumentAnalyzer().analyze(
        _email(b"prefix " + EICAR_SIGNATURE + b" suffix", "eicar.txt", "text/plain")
    )
    codes = {item.code for item in verdict.evidence}
    assert "document_eicar_signature" in codes
    assert "document_yara_match" in codes
    assert verdict.score == 1.0
    assert verdict.label == "malicious"
    assert "EICAR_Test_String" in DefaultYaraScanner().scan(EICAR_SIGNATURE)


def test_pdf_deep_scan_detects_javascript_inside_compressed_stream() -> None:
    data = _compressed_pdf_with_javascript()
    assert b"/JavaScript" not in data
    deep = scan_pdf_deep(data)
    assert deep.javascript is True
    verdict = DocumentAnalyzer().analyze(_email(data))
    assert "pdf_javascript" in {item.code for item in verdict.evidence}
    assert verdict.score >= 0.5


def test_pdf_openaction_and_embedded_files_trigger_yara_and_pdf_evidence() -> None:
    pdf = b"%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R /EmbeddedFile 3 0 R >>\nendobj\n%%EOF\n"
    verdict = DocumentAnalyzer().analyze(_email(pdf))
    codes = {item.code for item in verdict.evidence}
    assert {"pdf_auto_action", "pdf_embedded_file", "document_yara_match"} <= codes
    matched = [item for item in verdict.evidence if item.code == "document_yara_match"]
    assert matched and "PDF_Embedded_File_Action" in matched[0].detail


def test_ooxml_macro_and_injected_vba_scanner_suspicious_keywords() -> None:
    class FakeVba:
        def scan(self, filename: str, data: bytes) -> VbaScanResult:
            return VbaScanResult(
                macros=True,
                suspicious_keywords=("autoopen", "shell", "createobject"),
                auto_exec=True,
            )

    class NoYara:
        def scan(self, data: bytes) -> list[str]:
            return []

    verdict = DocumentAnalyzer(yara_scanner=NoYara(), vba_scanner=FakeVba()).analyze(
        _email(_docx(macro=True), "offer.docx", OOXML_WORD)
    )
    codes = {item.code for item in verdict.evidence}
    assert {"office_macro_project", "office_vba_suspicious"} <= codes
    assert verdict.label == "malicious"

    macro_verdict = DocumentAnalyzer(yara_scanner=NoYara()).analyze(
        _email(_docx(macro=True), "offer.docx", OOXML_WORD)
    )
    assert "office_macro_project" in {item.code for item in macro_verdict.evidence}


def test_injected_yara_scanner_and_high_entropy_weak_signal() -> None:
    class FakeYara:
        def scan(self, data: bytes) -> list[str]:
            return ["Suspicious_Test_Rule"]

    verdict = DocumentAnalyzer(yara_scanner=FakeYara()).analyze(
        _email(_docx(), "report.docx", OOXML_WORD)
    )
    assert "document_yara_match" in {item.code for item in verdict.evidence}
    assert verdict.score >= 0.6

    rng = random.Random(123)
    noise = bytes(rng.randrange(256) for _ in range(8192))
    assert byte_entropy(noise) > 7.5
    entropy_verdict = DocumentAnalyzer().analyze(
        _email(noise, "payload.bin", "application/octet-stream")
    )
    codes = {item.code for item in entropy_verdict.evidence}
    assert "document_high_entropy" in codes
    assert entropy_verdict.score < 0.3


def test_malformed_pdfs_archives_and_zip_entry_cap_do_not_crash() -> None:
    malformed_pdf = DocumentAnalyzer().analyze(_email(b"%PDF-1.7\nnot really a pdf"))
    assert malformed_pdf.status == "ok"

    malformed_zip = DocumentAnalyzer().analyze(
        _email(b"PK\x03\x04broken zip", "broken.docx", OOXML_WORD)
    )
    assert malformed_zip.status == "ok"

    many_entries = _zip({f"f{i}.txt": b"x" for i in range(1200)})
    verdict = DocumentAnalyzer().analyze(_email(many_entries, "many.zip", "application/zip"))
    assert verdict.status == "ok"


def test_argument_and_injection_safety_of_default_scanners() -> None:
    scanner = DefaultYaraScanner()
    assert scanner.scan(b"") == []
    assert scanner.scan(b"x" * (5_000_001)) == []
    assert OleVbaScanner().scan("empty.bin", b"") == VbaScanResult()
    assert scan_pdf_deep(b"").javascript is False
