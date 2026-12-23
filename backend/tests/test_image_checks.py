from __future__ import annotations

import hashlib
import io
import random

from app.analyzers.context import EmailAttachment, EmailContext
from app.analyzers.image import ImageAnalyzer
from PIL import Image, PngImagePlugin


def _attachment(name: str, data: bytes, file_type: str = "image/png") -> EmailAttachment:
    return EmailAttachment(
        file_name=name,
        file_type=file_type,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        is_inline_image=False,
        data=data,
    )


def _email(data: bytes, name: str = "picture.png", file_type: str = "image/png") -> EmailContext:
    return EmailContext(
        email_id=1,
        subject="",
        sender="sender@example.test",
        body="",
        attachments=(_attachment(name, data, file_type),),
    )


def _real_png(image: Image.Image, *, text: dict[str, str] | None = None) -> bytes:
    info = PngImagePlugin.PngInfo()
    for key, value in (text or {}).items():
        info.add_text(key, value)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", pnginfo=info)
    return buffer.getvalue()


def _random_image(seed: int = 1) -> Image.Image:
    rng = random.Random(seed)
    data = bytes(rng.randrange(256) for _ in range(128 * 128 * 3))
    return Image.frombytes("RGB", (128, 128), data)


def test_clean_real_png_and_jpeg_have_no_findings() -> None:
    png = _real_png(_random_image(1))
    clean_png = ImageAnalyzer().analyze(_email(png))
    assert clean_png.status == "ok"
    assert clean_png.label == "clean"
    assert clean_png.evidence == []
    assert clean_png.model_version == "image-static-v1"

    jpeg_buffer = io.BytesIO()
    _random_image(2).save(jpeg_buffer, format="JPEG", quality=85)
    jpeg = jpeg_buffer.getvalue()
    clean_jpeg = ImageAnalyzer().analyze(_email(jpeg, "photo.jpg", "image/jpeg"))
    assert clean_jpeg.status == "ok"
    assert clean_jpeg.label == "clean"
    assert clean_jpeg.evidence == []


def test_png_metadata_with_active_payload_is_flagged() -> None:
    png = _real_png(
        _random_image(3),
        text={"Comment": "<script>alert(1)</script>", "Author": "someone"},
    )
    verdict = ImageAnalyzer().analyze(_email(png))
    assert "image_metadata_payload" in {item.code for item in verdict.evidence}
    assert verdict.score >= 0.5


def test_png_metadata_with_executable_signature_is_flagged() -> None:
    png = _real_png(_random_image(4), text={"Comment": "PK\x03\x04hidden-archive"})
    verdict = ImageAnalyzer().analyze(_email(png))
    assert "image_metadata_payload" in {item.code for item in verdict.evidence}


def test_png_oversized_metadata_is_only_a_weak_signal() -> None:
    png = _real_png(_random_image(5), text={"Comment": "benign note " * 15_000})
    verdict = ImageAnalyzer().analyze(_email(png))
    codes = {item.code for item in verdict.evidence}
    assert "image_metadata_oversized" in codes
    assert "image_metadata_payload" not in codes
    assert verdict.score < 0.3


def test_png_lsb_anomaly_is_weak_signal_but_clean_random_not_flagged() -> None:
    clean = ImageAnalyzer().analyze(_email(_real_png(_random_image(6))))
    assert clean.evidence == []

    rng = random.Random(7)
    even_pixels = bytes((rng.randrange(256) & 0xFE) for _ in range(128 * 128 * 3))
    stego_image = Image.frombytes("RGB", (128, 128), even_pixels)
    stego = ImageAnalyzer().analyze(_email(_real_png(stego_image)))
    codes = {item.code for item in stego.evidence}
    assert "image_lsb_anomaly" in codes
    # Weak signal only: score stays in the low/suspicious band, not malicious.
    assert stego.score < 0.3


def test_jpeg_dimensions_and_bomb_guard_without_decoding_huge_image() -> None:
    rng = random.Random(8)
    raw = bytes(rng.randrange(256) for _ in range(64 * 64 * 3))
    buffer = io.BytesIO()
    Image.frombytes("RGB", (64, 64), raw).save(buffer, format="JPEG", quality=80)
    clean = ImageAnalyzer().analyze(_email(buffer.getvalue(), "small.jpg", "image/jpeg"))
    assert clean.evidence == []

    # A JPEG header claiming 20000x20000 px is rejected before pixel decoding.
    huge = b"\xff\xd8\xff\xc0\x00\x11\x08" + (20000).to_bytes(2, "big") * 2 + b"\x03" + b"\x00" * 12
    bomb = ImageAnalyzer().analyze(_email(huge, "huge.jpg", "image/jpeg"))
    assert bomb.status == "ok"
    assert "image_dimensions_excessive" in {item.code for item in bomb.evidence}


def test_embedded_pdf_signature_is_flagged() -> None:
    # Existing clean PNG base plus embedded PDF signature in the payload.
    header = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\rIHDR"
        + (10).to_bytes(4, "big")
        + (10).to_bytes(4, "big")
        + b"\x08\x06\x00\x00\x00"
        + b"\x00\x00\x00\x00"
    )
    data = header + b"%PDF-1.7 hidden" + b"IEND\x00\x00\x00\x00"
    verdict = ImageAnalyzer().analyze(_email(data))
    assert "image_embedded_payload" in {item.code for item in verdict.evidence}
