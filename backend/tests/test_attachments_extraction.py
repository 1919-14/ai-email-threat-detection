from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path

import pytest
from app.extraction.attachments import AttachmentStore
from app.extraction.filetype import detect_file_type, extension_for, safe_display_name

PNG = b"\x89PNG\r\n\x1a\n" + b"fake-png-payload"


def _ooxml(prefix: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr(f"{prefix}document.xml", "<doc/>")
    return buffer.getvalue()


def test_magic_bytes_override_declared_type() -> None:
    assert detect_file_type(PNG, "application/pdf") == "image/png"
    assert detect_file_type(PNG, "image/png") == "image/png"
    assert detect_file_type(b"%PDF-1.7\n%body", "text/plain") == "application/pdf"
    assert detect_file_type(b"GIF89a...", "") == "image/gif"
    assert detect_file_type(b"\xff\xd8\xff\xe0", "image/jpeg") == "image/jpeg"
    assert detect_file_type(b"RIFF\x00\x00\x00\x00WEBPxxxx", "image/png") == "image/webp"
    assert detect_file_type(b"MZ\x90\x00\x03", "application/pdf") == "application/x-dosexec"
    assert detect_file_type(b"\x7fELF\x02\x01", None) == "application/x-executable"
    assert detect_file_type(b"hello plain text", "text/plain") == "text/plain"
    assert detect_file_type(b"<svg xmlns='x'></svg>", "image/svg+xml") == "image/svg+xml"
    assert detect_file_type(b"\x00\x01\x02garbage", "image/png") == "application/octet-stream"
    assert detect_file_type(b"", "image/png") == "application/octet-stream"
    assert detect_file_type(b"hello", None) == "application/octet-stream"
    assert detect_file_type(b"hello", "not a mime type") == "application/octet-stream"
    assert detect_file_type(b"hello", "application/x-custom") == "application/x-custom"


def test_ooxml_containers_are_classified_by_inner_structure() -> None:
    assert detect_file_type(_ooxml("word/"), "application/zip") == (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    )
    assert detect_file_type(_ooxml("xl/"), "application/zip") == (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
    assert (
        extension_for("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        == ".docx"
    )


def test_extension_whitelist_falls_back_to_bin() -> None:
    assert extension_for("image/png") == ".png"
    assert extension_for("application/x-unknown") == ".bin"
    assert extension_for("../../etc/passwd") == ".bin"


def test_safe_display_name_strips_paths_controls_and_empty_values() -> None:
    assert safe_display_name("../../etc/passwd") == "passwd"
    assert safe_display_name("..\\..\\Windows\\evil.exe") == "evil.exe"
    assert safe_display_name("invoice.pdf") == "invoice.pdf"
    assert safe_display_name("a\x00b\nc.txt") == "abc.txt"
    assert safe_display_name("..") is None
    assert safe_display_name(".") is None
    assert safe_display_name("   ") is None
    assert safe_display_name("") is None
    assert safe_display_name(None) is None
    assert len(safe_display_name("x" * 600) or "") == 255


def test_attachment_store_writes_content_addressed_file_inside_base(tmp_path: Path) -> None:
    store = AttachmentStore(tmp_path / "mail")
    sha = hashlib.sha256(PNG).hexdigest()

    path = store.save(sha, ".png", PNG)

    expected = tmp_path / "mail" / "attachments" / sha[:2] / f"{sha}.png"
    assert path == expected
    assert path.read_bytes() == PNG
    assert path.resolve().is_relative_to((tmp_path / "mail").resolve())
    assert store.save(sha, ".png", PNG) == path
    assert list(path.parent.iterdir()) == [path]


def test_attachment_store_rejects_unsafe_components(tmp_path: Path) -> None:
    store = AttachmentStore(tmp_path / "mail")
    sha = hashlib.sha256(PNG).hexdigest()

    with pytest.raises(ValueError):
        store.path_for("../../escape", ".png")
    with pytest.raises(ValueError):
        store.path_for("A" * 64, ".png")
    with pytest.raises(ValueError):
        store.path_for(sha, "../.png")
    with pytest.raises(ValueError):
        store.path_for(sha, ".p/ng")
    with pytest.raises(ValueError):
        store.path_for(sha, "png")
    with pytest.raises(ValueError):
        store.save(sha, "/abs", PNG)
