from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path
from typing import Any, ClassVar

import pytest
from app.analyzers import DocumentAnalyzer, ImageAnalyzer, LinkAnalyzer, TextAnalyzer
from app.analyzers.base import Analyzer, clamp_score, combine_weights, label_for_score
from app.analyzers.context import EmailAttachment, EmailContext, EmailLink, load_email_context
from app.analyzers.document import EICAR_SIGNATURE, OOXML_WORD
from app.analyzers.registry import (
    AnalyzerRegistryError,
    create_analyzer,
    create_analyzers,
    get_analyzer_class,
    register_analyzer,
    registered_modules,
)
from app.analyzers.text_model import (
    TextModel,
    TextModelInferenceError,
    TextPrediction,
    TextSignals,
    reset_text_model_cache,
)
from app.core.config import get_settings
from app.db.models import Attachment, Email, Link, MailAccount
from app.schemas.verdict import EvidenceItem, Verdict
from pydantic import ValidationError
from sqlalchemy.orm import Session

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _png(
    width: int = 100, height: int = 100, *, payload: bytes = b"", trailer: bytes = b""
) -> bytes:
    header = (
        PNG_SIGNATURE
        + b"\x00\x00\x00\rIHDR"
        + width.to_bytes(4, "big")
        + height.to_bytes(4, "big")
        + b"\x08\x06\x00\x00\x00"
        + b"\x00\x00\x00\x00"
    )
    return header + payload + b"IEND" + b"\x00\x00\x00\x00" + trailer


def _jpeg(*, trailer: bytes = b"") -> bytes:
    return (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        + b"\x11\x22\x33"
        + b"\xff\xd9"
        + trailer
    )


def _clean_pdf() -> bytes:
    return b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\n0 1\n%%EOF\n"


def _zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _docx(*, macro: bool = False) -> bytes:
    entries = {"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"}
    if macro:
        entries["word/vbaProject.bin"] = b"macro-bytes"
    return _zip(entries)


def _attachment(
    name: str | None,
    file_type: str | None,
    data: bytes | None,
    *,
    inline: bool = False,
) -> EmailAttachment:
    return EmailAttachment(
        file_name=name,
        file_type=file_type,
        sha256=hashlib.sha256(data or b"").hexdigest(),
        size=len(data or b""),
        is_inline_image=inline,
        data=data,
    )


def _email(
    *,
    subject: str = "",
    body: str = "",
    links: tuple[EmailLink, ...] = (),
    attachments: tuple[EmailAttachment, ...] = (),
) -> EmailContext:
    return EmailContext(
        email_id=1,
        subject=subject,
        sender="sender@example.test",
        body=body,
        links=links,
        attachments=attachments,
    )


def _codes(verdict: Verdict) -> set[str]:
    return {item.code for item in verdict.evidence}


def _assert_valid(verdict: Verdict) -> None:
    assert 0.0 <= verdict.score <= 1.0
    assert verdict.label
    assert isinstance(verdict.model_version, str) and verdict.model_version


# --- verdict schema and helpers -------------------------------------------------


def test_verdict_schema_clamps_score_and_rejects_bad_values() -> None:
    verdict = Verdict(
        module="text",
        status="ok",
        label="clean",
        score=2.5,
        evidence=[EvidenceItem(code="x", severity="info", detail="d")],
    )
    assert verdict.score == 1.0
    assert Verdict(module="link", status="skipped", label="n/a", score=-3).score == 0.0

    with pytest.raises(ValidationError):
        Verdict(module="image", status="ok", label="x", score=float("nan"))
    with pytest.raises(ValidationError):
        Verdict(module="image", status="ok", label="x", score=0.5, extra_field=1)
    with pytest.raises(ValidationError):
        Verdict(module="unknown", status="ok", label="x", score=0.0)
    with pytest.raises(ValidationError):
        Verdict(module="text", status="bogus", label="x", score=0.0)


def test_score_helpers() -> None:
    assert clamp_score(-1) == 0.0
    assert clamp_score(1.5) == 1.0
    assert clamp_score(float("inf")) == 0.0
    assert clamp_score("nope") == 0.0  # type: ignore[arg-type]
    assert combine_weights([]) == pytest.approx(0.0)
    assert combine_weights([0.5, 0.5]) == pytest.approx(0.75)
    assert combine_weights([2.0]) == pytest.approx(1.0)
    assert label_for_score(0.0) == "clean"
    assert label_for_score(0.29) == "clean"
    assert label_for_score(0.3) == "suspicious"
    assert label_for_score(0.75) == "malicious"


# --- registry and base class ----------------------------------------------------


def test_registry_registers_all_four_analyzers_in_order() -> None:
    assert registered_modules() == ("text", "link", "image", "document")
    analyzers = create_analyzers()
    assert list(analyzers) == ["text", "link", "image", "document"]
    assert isinstance(analyzers["text"], TextAnalyzer)
    assert isinstance(analyzers["link"], LinkAnalyzer)
    assert isinstance(analyzers["image"], ImageAnalyzer)
    assert isinstance(analyzers["document"], DocumentAnalyzer)
    assert isinstance(create_analyzer("link"), LinkAnalyzer)
    assert get_analyzer_class("document") is DocumentAnalyzer
    assert create_analyzer("link") is not create_analyzer("link")


def test_registry_rejects_duplicates_invalid_modules_and_missing_modules() -> None:
    class DuplicateText(Analyzer):
        module: ClassVar[Any] = "text"

        def analyze(self, email: EmailContext) -> Verdict:
            raise AssertionError("not used")

    with pytest.raises(ValueError, match="already registered"):
        register_analyzer(DuplicateText)

    class BadModule(Analyzer):
        module: ClassVar[Any] = "audio"

        def analyze(self, email: EmailContext) -> Verdict:
            raise AssertionError("not used")

    with pytest.raises(ValueError, match="must be one of"):
        register_analyzer(BadModule)

    with pytest.raises(AnalyzerRegistryError):
        get_analyzer_class("nope")
    with pytest.raises(AnalyzerRegistryError):
        create_analyzer("nope")


def test_analyzer_run_records_duration_and_turns_crashes_into_failed_verdict() -> None:
    class CrashingAnalyzer(Analyzer):
        module: ClassVar[Any] = "image"

        def analyze(self, email: EmailContext) -> Verdict:
            raise RuntimeError("boom with secret-ish detail")

    verdict = CrashingAnalyzer().run(_email(body="hi"))
    _assert_valid(verdict)
    assert verdict.status == "failed"
    assert verdict.label == "incomplete"
    assert verdict.score == 0.0
    assert _codes(verdict) == {"analyzer_error"}
    assert "boom" not in verdict.evidence[0].detail
    assert "RuntimeError" in verdict.evidence[0].detail
    assert verdict.duration_ms >= 0

    ok = TextAnalyzer().run(_email(body="hello team"))
    assert ok.status == "ok"
    assert ok.module == "text"
    assert ok.duration_ms >= 0


# --- text analyzer --------------------------------------------------------------


def test_text_analyzer_flags_phishing_fixture_with_codes() -> None:
    email = _email(
        subject="URGENT: Final notice - account will be suspended",
        body=(
            "Your account will be suspended within 24 hours. "
            "Verify your account password immediately and pay the overdue invoice "
            "with a wire transfer. Click here to verify or lose access."
        ),
    )
    verdict = TextAnalyzer().analyze(email)
    _assert_valid(verdict)
    assert verdict.status == "ok"
    assert verdict.model_version == "tfidf-logreg-v1"
    assert verdict.score >= 0.75
    assert verdict.label == "malicious"
    assert "text_model_score" in _codes(verdict)
    assert {
        "text_urgency_language",
        "text_credential_request",
        "text_financial_lure",
        "text_threat_language",
    } <= _codes(verdict)


def test_text_analyzer_leaves_clean_mail_unflagged() -> None:
    clean = _email(
        subject="Meeting notes from Tuesday",
        body=(
            "Hi team, please find the meeting notes attached. Let me know if you "
            "have any questions. Thanks, Alice"
        ),
    )
    verdict = TextAnalyzer().analyze(clean)
    _assert_valid(verdict)
    assert verdict.status == "ok"
    assert verdict.model_version == "tfidf-logreg-v1"
    assert verdict.score < 0.3
    assert verdict.label == "clean"
    assert _codes(verdict) == {"text_model_score"}
    assert verdict.evidence[0].severity == "info"


def test_text_analyzer_does_not_flag_password_to_open_attached_pdf() -> None:
    """Regression: a legitimate notice saying 'use your password to open the attached PDF'
    must stay low risk, not be treated as credential phishing."""
    pdf = _attachment("bse-circular.pdf", "application/pdf", _clean_pdf())
    email = _email(
        subject="BSE circular",
        body=(
            "Dear Sir/Madam,\n\n"
            "Please use your password to open the attached PDF file sent along with this "
            "email. This is a system generated email, please do not reply.\n\n"
            "Regards,\nBSE"
        ),
        attachments=(pdf,),
    )
    verdict = TextAnalyzer().analyze(email)
    assert verdict.status == "ok"
    assert verdict.score <= 0.25
    assert verdict.label == "clean"
    assert "text_password_protected_attachment" in _codes(verdict)
    assert "text_credential_request" not in _codes(verdict)


def test_text_analyzer_still_flags_password_solicitation_alongside_attachment() -> None:
    pdf = _attachment("invoice.pdf", "application/pdf", _clean_pdf())
    email = _email(
        subject="Action required",
        body="Please confirm your password immediately to open the attached PDF.",
        attachments=(pdf,),
    )
    verdict = TextAnalyzer().analyze(email)
    assert verdict.score >= 0.3
    assert verdict.label != "clean"
    assert "text_credential_request" in _codes(verdict)
    assert "text_password_protected_attachment" not in _codes(verdict)


def test_text_analyzer_does_not_cap_password_when_login_is_requested() -> None:
    pdf = _attachment("invoice.pdf", "application/pdf", _clean_pdf())
    email = _email(
        subject="Account notice",
        body=(
            "Login to your account using your password and open the attached PDF "
            "to avoid suspension."
        ),
        attachments=(pdf,),
    )
    verdict = TextAnalyzer().analyze(email)
    assert verdict.score >= 0.3
    assert verdict.label != "clean"
    assert "text_password_protected_attachment" not in _codes(verdict)


@pytest.mark.parametrize(
    "subject,body",
    [
        (
            "Your order #A1042 has shipped",
            "Hello, Thank you for your recent order. Your package was shipped today. "
            "Order total: $42.50 Track your delivery at https://shop.example.org/orders/A1042 "
            "Thanks for shopping with us.",
        ),
        (
            "Receipt for your payment",
            "You sent a payment of $18.00 to Example Store. "
            "View the transaction at https://www.paypal.com/activity",
        ),
        (
            "Your flight itinerary confirmation",
            "Thank you for booking with Example Travel. Your itinerary is confirmed. "
            "View details at https://travel.example.org/itinerary/7781",
        ),
        (
            "Order confirmation",
            "Order confirmed. Thank you for your order. View order at "
            "https://shop.example.org/orders/A1043",
        ),
    ],
)
def test_text_analyzer_keeps_transactional_acknowledgements_low(subject: str, body: str) -> None:
    verdict = TextAnalyzer().analyze(_email(subject=subject, body=body))
    _assert_valid(verdict)
    assert verdict.status == "ok"
    assert verdict.score <= 0.25
    assert verdict.label == "clean"
    assert "text_transactional_acknowledgement" in _codes(verdict)
    assert "text_financial_lure" not in _codes(verdict)


def test_text_analyzer_does_not_cap_transactional_words_when_phishing_wording_present() -> None:
    email = _email(
        subject="Order confirmation: urgent action needed",
        body=(
            "Thank you for your order. Your payment failed. Verify your account immediately "
            "and confirm your password to keep your order confirmed."
        ),
    )
    verdict = TextAnalyzer().analyze(email)
    assert verdict.score >= 0.75
    assert verdict.label == "malicious"
    assert "text_transactional_acknowledgement" not in _codes(verdict)
    assert {"text_credential_request", "text_financial_lure", "text_urgency_language"} <= _codes(
        verdict
    )


def test_text_analyzer_skips_empty_mail() -> None:
    verdict = TextAnalyzer().analyze(_email())
    _assert_valid(verdict)
    assert verdict.status == "skipped"
    assert verdict.label == "not_applicable"
    assert verdict.score == 0.0
    assert verdict.model_version == "tfidf-logreg-v1"


def test_text_analyzer_missing_model_is_incomplete_never_clean(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("TEXT_MODEL_BACKEND", "baseline")
    monkeypatch.setenv("TEXT_MODEL_PATH", str(tmp_path / "missing.joblib"))
    get_settings.cache_clear()
    reset_text_model_cache()
    try:
        verdict = TextAnalyzer().analyze(_email(subject="Hello", body="body text"))
    finally:
        get_settings.cache_clear()
        reset_text_model_cache()
    assert verdict.status == "failed"
    assert verdict.label == "incomplete"
    assert verdict.score == 0.0
    assert verdict.model_version == "baseline-unavailable"
    assert _codes(verdict) == {"text_model_unavailable"}


def test_text_analyzer_inference_error_is_incomplete_never_clean() -> None:
    class BrokenModel(TextModel):
        model_version = "broken-v1"
        context_chars = 100
        threshold = 0.5

        def predict(self, text: str) -> TextPrediction:
            raise TextModelInferenceError("model blew up")

    verdict = TextAnalyzer(model=BrokenModel()).analyze(_email(body="hello team"))
    assert verdict.status == "failed"
    assert verdict.label == "incomplete"
    assert verdict.score == 0.0
    assert verdict.model_version == "broken-v1"
    assert _codes(verdict) == {"text_model_inference_error"}


def test_text_analyzer_maps_typed_model_signals_to_evidence() -> None:
    class TypedModel(TextModel):
        model_version = "laya-test"
        context_chars = 200
        threshold = 0.5

        def predict(self, text: str) -> TextPrediction:
            return TextPrediction(
                p_malicious=0.91,
                label="malicious",
                model_version="laya-test",
                signals=TextSignals(
                    is_spam=0.2,
                    is_phishing=0.91,
                    category="phishing",
                    category_probabilities={"ham": 0.05, "spam": 0.1, "phishing": 0.85},
                    urgency=0.7,
                    credential_request=0.88,
                ),
                chunks=2,
            )

    verdict = TextAnalyzer(model=TypedModel()).analyze(
        _email(subject="Verify your account", body="Please confirm the password today.")
    )
    assert verdict.status == "ok"
    assert verdict.model_version == "laya-test"
    assert verdict.score == pytest.approx(0.91)
    assert verdict.label == "malicious"
    codes = _codes(verdict)
    assert {
        "text_model_score",
        "text_q_is_spam",
        "text_q_is_phishing",
        "text_q_category",
        "text_q_urgency",
        "text_q_credential_request",
    } <= codes
    score_item = next(item for item in verdict.evidence if item.code == "text_model_score")
    assert "model=laya-test" in score_item.detail
    assert "chunks=2" in score_item.detail
    category_item = next(item for item in verdict.evidence if item.code == "text_q_category")
    assert "category=phishing" in category_item.detail
    assert "0.85" in category_item.detail


def test_text_analyzer_uses_laya_adapter_end_to_end() -> None:
    from app.analyzers.text_model import LayaTextModel

    class FakeAgent:
        def predict(self, state: str, questions: dict[str, Any]) -> dict[str, Any]:
            assert "is_phishing" in questions
            return {
                "answers": {
                    "is_spam": {"type": "noul", "noul": 0.1},
                    "is_phishing": {"type": "noul", "noul": 0.92},
                    "category": {
                        "type": "choice",
                        "choice": "phishing",
                        "probabilities": {"ham": 0.02, "spam": 0.08, "phishing": 0.9},
                    },
                    "urgency": {
                        "type": "score",
                        "score": 2.0,
                        "legend": {"0": "low", "1": "medium", "2": "high"},
                    },
                    "credential_request": {"type": "noul", "noul": 0.8},
                }
            }

    model = LayaTextModel(agent=FakeAgent(), chunk_chars=40, model_version="laya-fake")
    verdict = TextAnalyzer(model=model).analyze(
        _email(subject="Password expires", body="Confirm your password immediately or lose access.")
    )
    assert verdict.status == "ok"
    assert verdict.model_version == "laya-fake"
    assert verdict.score == pytest.approx(0.92)
    assert verdict.label == "malicious"
    assert "text_q_credential_request" in _codes(verdict)


# --- link analyzer --------------------------------------------------------------


def test_link_analyzer_flags_suspicious_links_and_aggregates_evidence() -> None:
    links = (
        EmailLink("http://203.0.113.5/login", "203.0.113.5", None),
        EmailLink("http://198.51.100.9/verify", "198.51.100.9", None),
        EmailLink("https://bit.ly/abc123", "bit.ly", None),
        EmailLink("https://www.paypa1.com/login", "paypa1.com", None),
        EmailLink("https://xn--pypal-4ve.com/login", "xn--pypal-4ve.com", None),
        EmailLink(
            "https://paypal.com@evil.example/verify",
            "evil.example",
            "https://www.paypal.com/signin",
            True,
        ),
        EmailLink("https://paypal.evil.example/secure", "paypal.evil.example", None),
        EmailLink("https://files.example.zip/download", "files.example.zip", None),
        EmailLink("https://files.example:8443/a", "files.example", None),
        EmailLink("http://plain.example/", "plain.example", None),
    )
    verdict = LinkAnalyzer().analyze(_email(links=links))
    _assert_valid(verdict)
    assert verdict.status == "ok"
    assert verdict.score >= 0.95
    assert verdict.label == "malicious"
    expected = {
        "link_ip_host",
        "link_shortener",
        "link_brand_lookalike",
        "link_punycode_host",
        "link_userinfo_obfuscation",
        "link_domain_mismatch",
        "link_suspicious_tld",
        "link_nonstandard_port",
        "link_insecure_http",
    }
    assert expected <= _codes(verdict)
    ip_evidence = [item for item in verdict.evidence if item.code == "link_ip_host"]
    assert len(ip_evidence) == 1
    assert "2 item(s)" in ip_evidence[0].detail
    assert {item.severity for item in verdict.evidence if item.code == "link_ip_host"} == {"high"}


def test_link_analyzer_leaves_legitimate_links_unflagged() -> None:
    links = (
        EmailLink("https://example.com/", "example.com", None),
        EmailLink("https://www.paypal.com/signin", "paypal.com", "PayPal"),
        EmailLink("https://login.microsoftonline.com/common", "login.microsoftonline.com", None),
        EmailLink("https://docs.google.com/document/d/1", "docs.google.com", None),
        EmailLink("https://github.com/org/repo", "github.com", None),
    )
    verdict = LinkAnalyzer().analyze(_email(links=links))
    _assert_valid(verdict)
    assert verdict.status == "ok"
    assert verdict.label == "clean"
    assert verdict.score == 0.0
    assert verdict.evidence == []


def test_link_analyzer_domain_mismatch_and_malformed_url() -> None:
    links = (
        EmailLink(
            "https://billing.example.net/pay",
            "billing.example.net",
            "https://www.paypal.com/signin",
            True,
        ),
        EmailLink("https://example.com:99999/x", "example.com", None),
    )
    verdict = LinkAnalyzer().analyze(_email(links=links))
    _assert_valid(verdict)
    assert _codes(verdict) == {"link_domain_mismatch", "link_malformed_url"}
    assert 0.3 <= verdict.score <= 1.0


def test_link_analyzer_skips_mail_without_links() -> None:
    verdict = LinkAnalyzer().analyze(_email(body="no links here"))
    _assert_valid(verdict)
    assert verdict.status == "skipped"
    assert verdict.score == 0.0


def test_link_analyzer_brand_lookalike_positive_and_negative_cases() -> None:
    lookalikes = (
        "https://paypal-secure.example/login",
        "https://paypalsecure.com/login",
        "https://secure-paypal.net/login",
        "https://secure.paypal.com.evil.example/login",
        "https://micros0ft.com/login",
        "https://appleid.apple.com.evil.example/",
    )
    verdict = LinkAnalyzer().analyze(
        _email(links=tuple(EmailLink(url, None, None) for url in lookalikes))
    )
    assert "link_brand_lookalike" in _codes(verdict)

    clean_hosts = (
        "https://www.apple.com/",
        "https://appleid.apple.com/",
        "https://mail.google.com/",
        "https://pineapple.example/",
        "https://notpaypal.example/",
        "https://microsoft.com/",
    )
    clean = LinkAnalyzer().analyze(
        _email(links=tuple(EmailLink(url, None, None) for url in clean_hosts))
    )
    assert clean.score == 0.0
    assert clean.evidence == []


# --- image analyzer -------------------------------------------------------------


def test_image_analyzer_flags_clean_png_subset_and_ignores_clean_images() -> None:
    clean = _email(
        attachments=(
            _attachment("logo.png", "image/png", _png()),
            _attachment("photo.jpg", "image/jpeg", _jpeg()),
        )
    )
    verdict = ImageAnalyzer().analyze(clean)
    _assert_valid(verdict)
    assert verdict.status == "ok"
    assert verdict.label == "clean"
    assert verdict.score == 0.0
    assert verdict.evidence == []


def test_image_analyzer_flags_appended_fake_extension_embedded_and_bomb() -> None:
    attachments = (
        _attachment("logo.png", "image/png", _png(trailer=b"PK\x03\x04hidden-zip")),
        _attachment("photo.jpg", "image/png", _png()),
        _attachment("fake.png", "image/png", b"this is really plain text"),
        _attachment("mid.png", "image/png", _png(payload=b"PK\x03\x04payload")),
        _attachment("huge.png", "image/png", _png(width=20000, height=20000)),
        _attachment("inline", None, _jpeg(trailer=b"appended-bytes"), inline=True),
    )
    verdict = ImageAnalyzer().analyze(_email(attachments=attachments))
    _assert_valid(verdict)
    assert verdict.score >= 0.95
    assert verdict.label == "malicious"
    assert {
        "image_appended_data",
        "image_extension_mismatch",
        "image_signature_mismatch",
        "image_embedded_payload",
        "image_dimensions_excessive",
    } <= _codes(verdict)
    # "logo.png" + "inline" both have appended payload; grouped evidence.
    appended = [item for item in verdict.evidence if item.code == "image_appended_data"]
    assert len(appended) == 1
    assert "2 item(s)" in appended[0].detail


def test_image_analyzer_extension_mismatch_alone_is_flagged() -> None:
    # Declared JPEG + .jpg filename but PNG bytes trigger both the declared-type
    # mismatch and the extension mismatch; either way the module is not clean.
    mismatch = _attachment("photo.jpg", "image/jpeg", _png())
    verdict = ImageAnalyzer().analyze(_email(attachments=(mismatch,)))
    _assert_valid(verdict)
    assert verdict.status == "ok"
    assert verdict.score >= 0.55
    assert verdict.label == "malicious"
    assert {"image_extension_mismatch", "image_signature_mismatch"} <= _codes(verdict)

    # Extension-only mismatch (declared type matches the real PNG bytes) is still
    # suspicious on its own.
    declared_png = _attachment("photo.jpg", "image/png", _png())
    only_extension = ImageAnalyzer().analyze(_email(attachments=(declared_png,)))
    assert only_extension.score == pytest.approx(0.6)
    assert only_extension.label == "suspicious"
    assert _codes(only_extension) == {"image_extension_mismatch"}


def test_image_analyzer_flags_active_svg_and_malformed_header() -> None:
    active = _attachment(
        "banner.svg",
        "image/svg+xml",
        b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
    )
    verdict = ImageAnalyzer().analyze(_email(attachments=(active,)))
    _assert_valid(verdict)
    assert "image_svg_active_content" in _codes(verdict)
    assert verdict.score >= 0.6

    clean_svg = _attachment(
        "logo.svg",
        "image/svg+xml",
        b'<svg xmlns="http://www.w3.org/2000/svg"><circle r="4"/></svg>',
    )
    clean = ImageAnalyzer().analyze(_email(attachments=(clean_svg,)))
    assert clean.score == 0.0
    assert clean.label == "clean"

    malformed = _attachment("zero.png", "image/png", _png(width=0, height=100))
    zero = ImageAnalyzer().analyze(_email(attachments=(malformed,)))
    assert "image_malformed_header" in _codes(zero)


def test_image_analyzer_unreadable_is_failed_and_no_images_is_skipped() -> None:
    unreadable = ImageAnalyzer().analyze(
        _email(attachments=(_attachment("missing.png", "image/png", None),))
    )
    _assert_valid(unreadable)
    assert unreadable.status == "failed"
    assert unreadable.label == "incomplete"
    assert "image_unreadable_attachment" in _codes(unreadable)

    skipped = ImageAnalyzer().analyze(
        _email(attachments=(_attachment("invoice.pdf", "application/pdf", _clean_pdf()),))
    )
    _assert_valid(skipped)
    assert skipped.status == "skipped"
    assert skipped.score == 0.0


# --- document analyzer ----------------------------------------------------------


def test_document_analyzer_leaves_clean_pdf_docx_and_ole_doc_unflagged() -> None:
    clean = _email(
        attachments=(
            _attachment("report.pdf", "application/pdf", _clean_pdf()),
            _attachment("report.docx", OOXML_WORD, _docx()),
        )
    )
    verdict = DocumentAnalyzer().analyze(clean)
    _assert_valid(verdict)
    assert verdict.status == "ok"
    assert verdict.label == "clean"
    assert verdict.score == 0.0
    assert verdict.evidence == []

    legacy = DocumentAnalyzer().analyze(
        _email(
            attachments=(
                _attachment(
                    "old.doc",
                    "application/msword",
                    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64,
                ),
            )
        )
    )
    _assert_valid(legacy)
    assert "document_legacy_ole_container" in _codes(legacy)
    assert legacy.score < 0.3
    assert legacy.label == "clean"


def test_document_analyzer_ignores_benign_pdf_initial_view_open_action() -> None:
    pdf = (
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction [2 0 R /Fit] >>\n"
        b"endobj\n2 0 obj\n<< /Type /Page >>\nendobj\n%%EOF\n"
    )
    verdict = DocumentAnalyzer().analyze(
        _email(attachments=(_attachment("circular.pdf", "application/pdf", pdf),))
    )
    _assert_valid(verdict)
    assert verdict.status == "ok"
    assert verdict.label == "clean"
    assert "pdf_auto_action" not in _codes(verdict)
    assert verdict.score == 0.0


def test_document_analyzer_flags_pdf_javascript_and_launch() -> None:
    pdf = (
        b"%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R /JavaScript (app.alert(1)) "
        b"/Launch (cmd.exe) /EmbeddedFile 3 0 R >>\nendobj\n%%EOF\n"
    )
    verdict = DocumentAnalyzer().analyze(
        _email(attachments=(_attachment("invoice.pdf", "application/pdf", pdf),))
    )
    _assert_valid(verdict)
    assert verdict.label == "malicious"
    assert verdict.score >= 0.9
    assert {
        "pdf_javascript",
        "pdf_auto_action",
        "pdf_launch_action",
        "pdf_embedded_file",
    } <= _codes(verdict)


def test_document_analyzer_flags_eicar_executables_archives_and_mismatches() -> None:
    exe = b"MZ\x90\x00" + b"\x00" * 60
    disguised_zip = _zip({"readme.txt": b"hello"})
    attachments = (
        _attachment("eicar.txt", "text/plain", b"prefix " + EICAR_SIGNATURE + b" suffix"),
        _attachment("invoice.pdf", "application/pdf", exe),
        _attachment("tool.exe", "application/x-dosexec", exe),
        _attachment("bundle.zip", "application/zip", disguised_zip),
        _attachment("mismatch", "application/pdf", _png()),
        _attachment("declared.pdf", "application/pdf", b"plain text pretending"),
    )
    verdict = DocumentAnalyzer().analyze(_email(attachments=attachments))
    _assert_valid(verdict)
    assert verdict.score == 1.0
    assert verdict.label == "malicious"
    assert {
        "document_eicar_signature",
        "document_executable",
        "document_archive",
        "document_extension_mismatch",
        "document_signature_mismatch",
    } <= _codes(verdict)


def test_document_analyzer_flags_macro_project_and_skips_images() -> None:
    macro = DocumentAnalyzer().analyze(
        _email(attachments=(_attachment("offer.docx", OOXML_WORD, _docx(macro=True)),))
    )
    _assert_valid(macro)
    assert "office_macro_project" in _codes(macro)
    assert macro.score == pytest.approx(0.75)
    assert macro.label == "malicious"

    only_image = DocumentAnalyzer().analyze(
        _email(attachments=(_attachment("logo.png", "image/png", _png()),))
    )
    _assert_valid(only_image)
    assert only_image.status == "skipped"
    assert only_image.score == 0.0

    unreadable = DocumentAnalyzer().analyze(
        _email(attachments=(_attachment("missing.pdf", "application/pdf", None),))
    )
    _assert_valid(unreadable)
    assert unreadable.status == "failed"
    assert unreadable.label == "incomplete"
    assert "document_unreadable_attachment" in _codes(unreadable)


# --- context loader integration -------------------------------------------------


def test_load_email_context_returns_persisted_links_and_attachment_bytes(
    db_session: Session, tmp_path: Path
) -> None:
    account = MailAccount(provider="eml", address="local-uploads@localhost", auth_type="none")
    db_session.add(account)
    db_session.flush()
    email_row = Email(
        account_id=account.account_id,
        message_id="<ctx@example.test>",
        message_hash="a" * 64,
        sender="attacker@evil.example",
        subject="Context subject",
        body="Body text",
    )
    db_session.add(email_row)
    db_session.flush()
    db_session.add(
        Link(
            email_id=email_row.email_id,
            url="https://evil.example/login",
            domain="evil.example",
            anchor_text="https://www.paypal.com/signin",
            is_domain_mismatch=True,
        )
    )
    pdf_path = tmp_path / "doc.pdf"
    pdf_path.write_bytes(_clean_pdf())
    db_session.add(
        Attachment(
            email_id=email_row.email_id,
            file_name="doc.pdf",
            file_type="application/pdf",
            sha256=hashlib.sha256(_clean_pdf()).hexdigest(),
            size=len(_clean_pdf()),
            is_inline_image=False,
            file_path=str(pdf_path),
        )
    )
    db_session.flush()

    context = load_email_context(db_session, email_row)

    assert context.email_id == email_row.email_id
    assert context.subject == "Context subject"
    assert context.body == "Body text"
    assert len(context.links) == 1
    assert context.links[0].is_domain_mismatch is True
    assert context.links[0].domain == "evil.example"
    assert len(context.attachments) == 1
    assert context.attachments[0].data == _clean_pdf()
    assert context.attachments[0].file_name == "doc.pdf"

    link_verdict = LinkAnalyzer().analyze(context)
    assert "link_domain_mismatch" in _codes(link_verdict)

    # Missing attachment file bytes are still surfaced as unreadable, not clean.
    db_session.add(
        Attachment(
            email_id=email_row.email_id,
            file_name="gone.pdf",
            file_type="application/pdf",
            sha256=hashlib.sha256(b"gone").hexdigest(),
            size=4,
            file_path=str(tmp_path / "does-not-exist.pdf"),
        )
    )
    db_session.flush()
    context_missing = load_email_context(db_session, email_row)
    assert any(item.data is None for item in context_missing.attachments)
    assert DocumentAnalyzer().analyze(context_missing).status == "failed"
