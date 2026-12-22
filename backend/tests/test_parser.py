from __future__ import annotations

import base64
import gzip
import hashlib
import io
import zipfile
from datetime import datetime
from pathlib import Path

import pytest
from app.core.config import get_settings
from app.parsing.archive import ArchiveGuard, ArchiveLimitError, ArchiveLimits
from app.parsing.parser import EmailParser, ParsedEmail, ParseError

FIXTURES = Path(__file__).parent / "fixtures" / "emails"


def load_fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def make_zip(entries: dict[str, bytes], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=compression) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def nested_zip(levels: int, payload: bytes = b"safe small payload") -> bytes:
    data = payload
    for _ in range(levels):
        data = make_zip({f"nested-{len(data)}.bin": data}, compression=zipfile.ZIP_STORED)
    return data


def eml_with_attachment(
    file_name: str,
    data: bytes,
    content_type: str = "application/octet-stream",
    *,
    subject: str = "Attachment test",
) -> bytes:
    encoded = base64.encodebytes(data).decode("ascii").replace("\n", "\r\n")
    return (
        "From: sender@example.com\r\n"
        "To: victim@example.com\r\n"
        f"Subject: {subject}\r\n"
        "Date: Wed, 23 Dec 2026 09:00:00 +0000\r\n"
        "Message-ID: <attachment-001@example.com>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="mix-bound"\r\n'
        "\r\n"
        "--mix-bound\r\n"
        'Content-Type: text/plain; charset="utf-8"\r\n'
        "\r\n"
        "Please find the file attached.\r\n"
        "--mix-bound\r\n"
        f'Content-Type: {content_type}; name="{file_name}"\r\n'
        f'Content-Disposition: attachment; filename="{file_name}"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{encoded}\r\n"
        "--mix-bound--\r\n"
    ).encode()


def test_multipart_alternative_fixture_decodes_headers_text_and_html() -> None:
    parsed = EmailParser().parse(load_fixture("multipart_alternative.eml"))

    assert isinstance(parsed, ParsedEmail)
    assert parsed.message_id == "<alt-001@acme.example>"
    assert parsed.subject == "Urgent: verify your account"
    assert parsed.sender is not None
    assert "security@acme.example" in parsed.sender
    assert parsed.received_at == datetime(2026, 12, 22, 10, 30, 0)
    assert "Hello ✓ please verify: https://acme.example/login?x=1" in parsed.text_body
    assert '<a href="https://acme.example/login?x=1">verify</a>' in parsed.html_body
    assert parsed.attachments == ()
    assert parsed.parts_count >= 3
    assert parsed.headers["subject"] == ("Urgent: verify your account",)
    assert "Message-ID: <alt-001@acme.example>" in parsed.raw_headers
    assert "Hello" not in parsed.raw_headers


def test_html_only_fixture_has_no_plain_text_and_normalises_date_to_utc() -> None:
    parsed = EmailParser().parse(load_fixture("html_only.eml"))

    assert parsed.text_body == ""
    assert "Account locked" in parsed.html_body
    assert 'href="http://198.51.100.7/login"' in parsed.html_body
    assert parsed.received_at == datetime(2026, 12, 22, 5, 30, 0)


def test_nested_rfc822_fixture_collects_inner_body_and_attachment() -> None:
    parsed = EmailParser().parse(load_fixture("nested_rfc822.eml"))

    assert parsed.nested_messages == 1
    assert "Please see the forwarded message below." in parsed.text_body
    assert "Inner body with trapping: https://evil.example/login" in parsed.text_body
    assert len(parsed.attachments) == 1
    attachment = parsed.attachments[0]
    assert attachment.file_name == "inner-notes.txt"
    assert attachment.content_type == "text/plain"
    assert attachment.data == b"attached notes inside forwarded message"
    assert attachment.sha256 == hashlib.sha256(attachment.data).hexdigest()
    assert attachment.size == len(attachment.data)
    assert attachment.is_inline_image is False


def test_bad_charset_fixture_falls_back_safely() -> None:
    parsed = EmailParser().parse(load_fixture("bad_charset.eml"))

    assert parsed.text_body == "café body with bad charset"


def test_malformed_fixture_parses_without_crashing() -> None:
    parsed = EmailParser().parse(load_fixture("malformed.eml"))

    assert parsed.subject == "Broken MIME"
    assert parsed.received_at is None
    assert "never closed" in parsed.text_body


def test_raw_garbage_does_not_crash_parser() -> None:
    parsed = EmailParser().parse(b"\x00\xff\xfe random garbage without headers")

    assert isinstance(parsed, ParsedEmail)
    assert parsed.subject is None


def test_folded_message_id_and_rfc2047_subject_are_handled() -> None:
    raw = (
        b"From: =?utf-8?B?SsO2cmc=?= <jorg@example.com>\r\n"
        b"Subject: =?utf-8?Q?Caf=C3=A9_invite?=\r\n"
        b"Message-ID: <folded\r\n   part@example.com>\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: text/plain; charset="utf-8"\r\n'
        b"\r\n"
        b"body"
    )

    parsed = EmailParser().parse(raw)

    assert parsed.subject == "Café invite"
    assert parsed.sender is not None and "jorg@example.com" in parsed.sender
    assert parsed.message_id == "<folded part@example.com>"


def test_inline_image_is_detected_with_content_id() -> None:
    png = b"\x89PNG\r\n\x1a\n" + b"fake-image-bytes"
    encoded = base64.encodebytes(png).decode("ascii").replace("\n", "\r\n")
    raw = (
        "From: sender@example.com\r\n"
        "Subject: Inline image\r\n"
        "Message-ID: <inline-001@example.com>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/related; boundary="rel-bound"\r\n'
        "\r\n"
        "--rel-bound\r\n"
        'Content-Type: text/html; charset="utf-8"\r\n'
        "\r\n"
        '<img src="cid:logo@example.com">\r\n'
        "--rel-bound\r\n"
        'Content-Type: image/png; name="logo.png"\r\n'
        "Content-ID: <logo@example.com>\r\n"
        'Content-Disposition: inline; filename="logo.png"\r\n'
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        f"{encoded}\r\n"
        "--rel-bound--\r\n"
    ).encode()

    parsed = EmailParser().parse(raw)

    assert "cid:logo@example.com" in parsed.html_body
    assert len(parsed.attachments) == 1
    image = parsed.attachments[0]
    assert image.content_type == "image/png"
    assert image.is_inline_image is True
    assert image.content_id == "<logo@example.com>"
    assert image.data == png


def test_oversize_email_rejected_before_parsing() -> None:
    limit = get_settings().max_email_bytes
    raw = b"X" * (limit + 1)

    with pytest.raises(ParseError) as excinfo:
        EmailParser().parse(raw)

    assert excinfo.value.reason == "email_too_large"
    assert str(limit) in str(excinfo.value)


@pytest.mark.parametrize("raw", [b"", b"   \r\n\r\n"])
def test_empty_email_rejected(raw: bytes) -> None:
    with pytest.raises(ParseError) as excinfo:
        EmailParser().parse(raw)
    assert excinfo.value.reason == "empty_email"


def test_too_many_parts_rejected() -> None:
    count = get_settings().max_email_parts + 2
    parts = []
    for index in range(count):
        parts.append(f'--many\r\nContent-Type: text/plain; charset="utf-8"\r\n\r\npart {index}\r\n')
    raw = (
        "From: bulk@example.com\r\n"
        "Subject: Many parts\r\n"
        "Message-ID: <many-001@example.com>\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="many"\r\n'
        "\r\n" + "".join(parts) + "--many--\r\n"
    ).encode("utf-8")

    with pytest.raises(ParseError) as excinfo:
        EmailParser().parse(raw)

    assert excinfo.value.reason == "too_many_parts"


def test_too_many_attachments_rejected() -> None:
    limit = get_settings().max_email_attachments
    boundary = "att-bound"
    parts = []
    for index in range(limit + 1):
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Type: application/octet-stream; name="file{index}.bin"\r\n'
            f'Content-Disposition: attachment; filename="file{index}.bin"\r\n'
            "Content-Transfer-Encoding: base64\r\n"
            "\r\n"
            "aGVsbG8=\r\n"
        )
    raw = (
        "From: bulk@example.com\r\n"
        "Subject: Many attachments\r\n"
        "Message-ID: <att-001@example.com>\r\n"
        "MIME-Version: 1.0\r\n"
        f'Content-Type: multipart/mixed; boundary="{boundary}"\r\n'
        "\r\n" + "".join(parts) + f"--{boundary}--\r\n"
    ).encode("utf-8")

    with pytest.raises(ParseError) as excinfo:
        EmailParser().parse(raw)

    assert excinfo.value.reason == "too_many_attachments"


def test_excessive_mime_nesting_rejected() -> None:
    raw: bytes = (
        b"From: deep@example.com\r\nSubject: leaf\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: text/plain; charset="utf-8"\r\n\r\nleaf body'
    )
    for _ in range(get_settings().max_mime_depth + 3):
        raw = (
            b"From: deep@example.com\r\nSubject: wrap\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: message/rfc822\r\n\r\n" + raw
        )

    with pytest.raises(ParseError) as excinfo:
        EmailParser().parse(raw)

    assert excinfo.value.reason == "mime_too_deep"


def test_zip_bomb_attachment_rejected_quickly() -> None:
    bomb = make_zip({"bomb.txt": b"0" * (5 * 1024 * 1024)})
    assert len(bomb) < 100_000
    raw = eml_with_attachment("bomb.zip", bomb, "application/zip")

    with pytest.raises(ParseError) as excinfo:
        EmailParser().parse(raw)

    assert excinfo.value.reason == "zip_bomb"
    assert "archive_ratio_exceeded" in str(excinfo.value)


def test_gzip_bomb_attachment_rejected() -> None:
    bomb = gzip.compress(b"\x00" * (2 * 1024 * 1024))
    raw = eml_with_attachment("bomb.gz", bomb, "application/gzip")

    with pytest.raises(ParseError) as excinfo:
        EmailParser().parse(raw)

    assert excinfo.value.reason == "zip_bomb"
    assert "archive_ratio_exceeded" in str(excinfo.value)


def test_clean_zip_attachment_is_allowed() -> None:
    safe = make_zip({"notes.txt": b"hello world"})
    raw = eml_with_attachment("notes.zip", safe, "application/zip")

    parsed = EmailParser().parse(raw)

    assert len(parsed.attachments) == 1
    assert parsed.attachments[0].file_name == "notes.zip"
    assert parsed.text_body.strip() == "Please find the file attached."


def test_nested_archive_depth_allows_three_levels_and_rejects_fourth() -> None:
    ok_raw = eml_with_attachment("ok.zip", nested_zip(3), "application/zip")
    parsed = EmailParser().parse(ok_raw)
    assert len(parsed.attachments) == 1

    too_deep_raw = eml_with_attachment("deep.zip", nested_zip(4), "application/zip")
    with pytest.raises(ParseError) as excinfo:
        EmailParser().parse(too_deep_raw)
    assert excinfo.value.reason == "zip_bomb"
    assert "archive_depth_exceeded" in str(excinfo.value)


def test_archive_guard_enforces_entry_count_and_size_caps() -> None:
    limits = ArchiveLimits(
        max_depth=3,
        max_ratio=1000,
        max_entries=2,
        max_archive_bytes=1024,
        max_total_bytes=1500,
    )
    many = make_zip({"a": b"1", "b": b"2", "c": b"3"}, compression=zipfile.ZIP_STORED)
    with pytest.raises(ArchiveLimitError) as entries_exc:
        ArchiveGuard(limits).inspect(many)
    assert entries_exc.value.code == "archive_entry_count_exceeded"

    per_archive = make_zip(
        {"a.bin": b"a" * 900, "b.bin": b"b" * 900}, compression=zipfile.ZIP_STORED
    )
    with pytest.raises(ArchiveLimitError) as size_exc:
        ArchiveGuard(limits).inspect(per_archive)
    assert size_exc.value.code == "archive_uncompressed_size_exceeded"

    guard = ArchiveGuard(limits)
    first = make_zip({"a.bin": b"a" * 900}, compression=zipfile.ZIP_STORED)
    second = make_zip({"b.bin": b"b" * 900}, compression=zipfile.ZIP_STORED)
    guard.inspect(first)
    with pytest.raises(ArchiveLimitError) as total_exc:
        guard.inspect(second)
    assert total_exc.value.code == "total_uncompressed_size_exceeded"


def test_archive_guard_ignores_non_archive_bytes() -> None:
    guard = ArchiveGuard()
    guard.inspect(b"plain text, not an archive", "notes.txt")
    assert guard.total_uncompressed == 0
