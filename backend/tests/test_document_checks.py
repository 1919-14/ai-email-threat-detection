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
from app.intel.sandbox import SandboxError, SandboxResult
from app.intel.virustotal import VtResult
from app.schemas.verdict import Verdict
from app.scoring.risk import RiskScorer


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


def test_pdf_encrypted_is_informational_not_high_risk() -> None:
    import pypdf

    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.encrypt("secret")
    buffer = io.BytesIO()
    writer.write(buffer)
    data = buffer.getvalue()
    deep = scan_pdf_deep(data)
    assert deep.encrypted is True
    assert deep.open_action is False
    verdict = DocumentAnalyzer().analyze(_email(data))
    assert verdict.status == "ok"
    assert verdict.label == "clean"
    assert verdict.score < 0.3
    encrypted = [item for item in verdict.evidence if item.code == "pdf_encrypted"]
    assert encrypted and encrypted[0].severity == "info"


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


class _FakeVt:
    def __init__(self, result: VtResult | Exception) -> None:
        self.result = result
        self.calls: list[str] = []

    def lookup_hash(self, sha256: str) -> VtResult:
        self.calls.append(sha256)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _skipped(module: str) -> Verdict:
    return Verdict(
        module=module,  # type: ignore[arg-type]
        status="skipped",
        label="not_applicable",
        score=0.0,
        evidence=[],
        model_version="test",
    )


def test_virustotal_malicious_evidence_triggers_score_override() -> None:
    data = _clean_pdf()
    digest = hashlib.sha256(data).hexdigest()
    fake = _FakeVt(
        VtResult(
            sha256=digest,
            status="analyzed",
            malicious_engines=5,
            suspicious_engines=1,
            harmless_engines=60,
            undetected_engines=4,
        )
    )
    verdict = DocumentAnalyzer(vt_client=fake).analyze(_email(data))
    assert verdict.status == "ok"
    assert verdict.label == "malicious"
    assert verdict.score >= 0.85
    evidence = {item.code: item for item in verdict.evidence}
    assert "virustotal_malicious" in evidence
    assert "engines=5" in evidence["virustotal_malicious"].detail
    assert fake.calls == [digest]

    verdicts = {
        "text": _skipped("text"),
        "link": _skipped("link"),
        "image": _skipped("image"),
        "document": verdict,
    }
    scored = RiskScorer().score(verdicts)
    assert scored.risk_score >= 90
    assert scored.risk_level == "critical"
    assert "virustotal_malicious" in scored.overrides_applied


def test_virustotal_unknown_is_not_clean_and_unavailable_is_quiet() -> None:
    data = _clean_pdf()
    digest = hashlib.sha256(data).hexdigest()
    unknown = DocumentAnalyzer(
        vt_client=_FakeVt(VtResult(sha256=digest, status="unknown", error="not_found"))
    ).analyze(_email(data))
    assert unknown.status == "ok"
    assert unknown.score == 0.0
    assert unknown.label == "clean"
    codes = {item.code for item in unknown.evidence}
    assert codes == {"virustotal_unknown"}
    assert "not proven clean" in unknown.evidence[0].detail

    unavailable = DocumentAnalyzer(
        vt_client=_FakeVt(VtResult(sha256=digest, status="unavailable", error="api_key_missing"))
    ).analyze(_email(data))
    assert unavailable.evidence == []
    assert unavailable.score == 0.0

    failing = DocumentAnalyzer(vt_client=_FakeVt(RuntimeError("vt down"))).analyze(_email(data))
    assert failing.status == "ok"
    assert failing.evidence == []


def test_virustotal_lookup_is_deduplicated_and_can_be_disabled() -> None:
    data = _clean_pdf()
    digest = hashlib.sha256(data).hexdigest()
    fake = _FakeVt(VtResult(sha256=digest, status="analyzed", malicious_engines=0))
    email = EmailContext(
        email_id=1,
        subject="",
        sender="sender@example.test",
        body="",
        attachments=(
            _attachment("one.pdf", data, "application/pdf"),
            _attachment("two.pdf", data, "application/pdf"),
        ),
    )
    verdict = DocumentAnalyzer(vt_client=fake).analyze(email)
    assert verdict.status == "ok"
    assert fake.calls == [digest]

    disabled = _FakeVt(VtResult(sha256=digest, status="analyzed", malicious_engines=9))
    off = DocumentAnalyzer(vt_client=disabled, use_virustotal=False).analyze(email)
    assert off.evidence == []
    assert disabled.calls == []


def test_sandbox_findings_are_validated_and_errors_are_graceful() -> None:
    class FakeSandbox:
        def __init__(self, result: SandboxResult | Exception) -> None:
            self.result = result
            self.calls = 0

        def analyze(
            self,
            filename: str,
            data: bytes,
            *,
            kind: str = "document",
            timeout: float | None = None,
        ) -> SandboxResult:
            self.calls += 1
            if isinstance(self.result, Exception):
                raise self.result
            return self.result

    fake = FakeSandbox(
        SandboxResult(
            job_id="job-1",
            status="ok",
            findings=(
                {
                    "code": "sandbox_pdf_javascript",
                    "severity": "high",
                    "weight": 0.55,
                    "detail": "sandbox saw JS",
                },
                {"code": "evil_code", "severity": "critical", "weight": 1.0},
                {"code": "sandbox_weird", "severity": "bogus", "weight": 0.2},
            ),
        )
    )
    verdict = DocumentAnalyzer(sandbox_client=fake).analyze(_email(_clean_pdf()))
    assert verdict.status == "ok"
    codes = {item.code for item in verdict.evidence}
    assert "sandbox_pdf_javascript" in codes
    assert "sandbox_weird" in codes
    assert "evil_code" not in codes
    weird = next(item for item in verdict.evidence if item.code == "sandbox_weird")
    assert weird.severity == "low"
    assert fake.calls == 1

    failing = DocumentAnalyzer(sandbox_client=FakeSandbox(SandboxError("timeout"))).analyze(
        _email(_clean_pdf())
    )
    assert failing.status == "ok"
    assert failing.evidence == []

    unsupported = DocumentAnalyzer(
        sandbox_client=FakeSandbox(
            SandboxResult(job_id="job-2", status="unsupported", detail="no handler")
        )
    ).analyze(_email(_clean_pdf()))
    assert unsupported.evidence == []
