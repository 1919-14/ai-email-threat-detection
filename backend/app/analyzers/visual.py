"""Perceptual-hash visual brand-clone matching.

Uses a 64-bit DCT perceptual hash (Pillow + numpy/scipy) and optionally a
pretrained image-embedding provider (PyTorch/torchvision, lazy and opt-in)
with a pHash-only fallback when weights/runtime are unavailable.

High signal rule (docs/04): looks like reference brand X AND the candidate
registrable domain/host is not one of the reference's ``allowed_domains``.
The evidence code is ``brand_clone_wrong_domain``, which RiskScorer already
raises to the configurable brand-clone floor (>= 85 by default).
"""

from __future__ import annotations

import io
import logging
import math
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import numpy as np
from PIL import Image, UnidentifiedImageError
from scipy.fftpack import dct

from app.core.domains import host_matches_domains

logger = logging.getLogger(__name__)

Image.MAX_IMAGE_PIXELS = 25_000_000
VISUAL_BRAND_CLONE_CODE = "brand_clone_wrong_domain"
DEFAULT_PHASH_MAX_DISTANCE = 10
DEFAULT_EMBEDDING_THRESHOLD = 0.92


class VisualError(ValueError):
    pass


class EmbeddingProvider(Protocol):
    def embed(self, image_bytes: bytes) -> list[float] | None: ...


@dataclass(frozen=True)
class ReferenceImage:
    page_id: int | None
    brand: str
    allowed_domains: tuple[str, ...]
    screenshot: bytes | None = None
    screenshot_path: str | None = None
    phash: str | None = None


@dataclass(frozen=True)
class VisualMatch:
    matched: bool
    high_signal: bool
    brand: str | None
    page_id: int | None
    candidate_host: str
    domain_allowed: bool
    phash_distance: int | None
    phash_similarity: float
    embedding_similarity: float | None = None
    evidence_code: str = VISUAL_BRAND_CLONE_CODE

    def detail(self) -> str:
        parts = [
            f"looks like {self.brand or 'reference brand'}",
            f"host={self.candidate_host}",
            f"phash_similarity={self.phash_similarity:.4f}",
        ]
        if self.phash_distance is not None:
            parts.append(f"phash_distance={self.phash_distance}")
        if self.embedding_similarity is not None:
            parts.append(f"embedding_similarity={self.embedding_similarity:.4f}")
        parts.append(f"allowed_domain={self.domain_allowed}")
        return "; ".join(parts)


def perceptual_hash(image_bytes: bytes) -> str:
    """Return a deterministic 64-bit DCT perceptual hash as 16 hex chars."""
    if not image_bytes:
        raise VisualError("empty image")
    try:
        with Image.open(io.BytesIO(image_bytes)) as image:
            grayscale = image.convert("L").resize((32, 32), Image.Resampling.LANCZOS)
            pixels = np.asarray(grayscale, dtype=np.float32)
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError) as exc:
        raise VisualError("unreadable image") from exc
    coefficients = dct(dct(pixels, axis=0, norm="ortho"), axis=1, norm="ortho")
    low = coefficients[:8, :8].flatten()
    median = float(np.median(low[1:]))
    value = 0
    for coefficient in low:
        value = (value << 1) | (1 if float(coefficient) > median else 0)
    return f"{value:016x}"


def hamming_distance(left: str, right: str) -> int:
    try:
        a = int(left, 16)
        b = int(right, 16)
    except (TypeError, ValueError) as exc:
        raise VisualError("invalid perceptual hash") from exc
    if left.startswith("-") or right.startswith("-"):
        raise VisualError("invalid perceptual hash")
    return (a ^ b).bit_count()


def cosine_similarity(left: Sequence[float], right: Sequence[float]) -> float:
    if not left or not right or len(left) != len(right):
        return 0.0
    dot = sum(float(a) * float(b) for a, b in zip(left, right, strict=True))
    norm_left = math.sqrt(sum(float(a) * float(a) for a in left))
    norm_right = math.sqrt(sum(float(b) * float(b) for b in right))
    if norm_left == 0.0 or norm_right == 0.0:
        return 0.0
    return dot / (norm_left * norm_right)


class TorchVisionEmbeddingProvider:
    """Optional ResNet18 embedding provider; silently disables if unavailable."""

    def __init__(self) -> None:
        self._model: Any = None
        self._transform: Any = None
        self._failed = False

    def embed(self, image_bytes: bytes) -> list[float] | None:
        if self._failed or not image_bytes:
            return None
        try:
            import torch
            from torchvision import transforms
            from torchvision.models import ResNet18_Weights, resnet18

            if self._model is None:
                weights = ResNet18_Weights.DEFAULT
                model = resnet18(weights=weights)
                model.fc = torch.nn.Identity()
                model.eval()
                self._model = model
                self._transform = transforms.Compose(
                    [
                        transforms.Resize(256),
                        transforms.CenterCrop(224),
                        transforms.ToTensor(),
                        transforms.Normalize(
                            mean=[0.485, 0.456, 0.406],
                            std=[0.229, 0.224, 0.225],
                        ),
                    ]
                )
            with Image.open(io.BytesIO(image_bytes)) as image:
                tensor = self._transform(image.convert("RGB")).unsqueeze(0)
            with torch.no_grad():
                vector = self._model(tensor).squeeze(0).tolist()
            return [float(value) for value in vector]
        except Exception as exc:
            logger.info("visual_embeddings_unavailable", extra={"error_type": type(exc).__name__})
            self._failed = True
            return None


def load_default_embedding_provider(*, enabled: bool | None = None) -> EmbeddingProvider | None:
    if enabled is None:
        try:
            from app.core.config import get_settings

            enabled = bool(get_settings().visual_embeddings_enabled)
        except Exception:
            enabled = False
    if not enabled:
        return None
    try:
        import torch  # noqa: F401
        import torchvision  # noqa: F401
    except ImportError:
        return None
    return TorchVisionEmbeddingProvider()


class VisualMatcher:
    """Compare candidate screenshots with reference screenshots + domain check."""

    def __init__(
        self,
        *,
        phash_max_distance: int = DEFAULT_PHASH_MAX_DISTANCE,
        embedding_provider: EmbeddingProvider | None = None,
        embedding_threshold: float = DEFAULT_EMBEDDING_THRESHOLD,
    ) -> None:
        if phash_max_distance < 0 or phash_max_distance > 64:
            raise ValueError("phash_max_distance must be between 0 and 64")
        self.phash_max_distance = phash_max_distance
        self.embedding_provider = embedding_provider
        self.embedding_threshold = embedding_threshold

    def _reference_bytes(self, reference: ReferenceImage) -> bytes | None:
        if reference.screenshot is not None:
            return reference.screenshot
        if reference.screenshot_path:
            try:
                return Path(reference.screenshot_path).read_bytes()
            except OSError:
                return None
        return None

    def _candidate_host(self, candidate_url: str) -> str | None:
        try:
            host = (urlsplit(candidate_url).hostname or "").strip().lower().rstrip(".")
        except ValueError:
            return None
        if not host:
            return None
        try:
            return host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return host

    def match(
        self,
        candidate_image: bytes,
        candidate_url: str,
        references: Sequence[ReferenceImage],
    ) -> VisualMatch | None:
        if not candidate_image or not references:
            return None
        try:
            candidate_hash = perceptual_hash(candidate_image)
        except VisualError:
            return None
        host = self._candidate_host(candidate_url)
        if not host:
            return None
        candidate_embedding = (
            self.embedding_provider.embed(candidate_image)
            if self.embedding_provider is not None
            else None
        )
        best: VisualMatch | None = None
        for reference in references:
            if not reference.allowed_domains:
                continue
            image = self._reference_bytes(reference)
            if image is None:
                continue
            try:
                reference_hash = reference.phash or perceptual_hash(image)
                distance = hamming_distance(candidate_hash, reference_hash)
            except VisualError:
                continue
            phash_match = distance <= self.phash_max_distance
            phash_similarity = max(0.0, 1.0 - distance / 64.0)
            embedding_similarity: float | None = None
            if candidate_embedding is not None and self.embedding_provider is not None:
                reference_embedding = self.embedding_provider.embed(image)
                if reference_embedding is not None:
                    embedding_similarity = cosine_similarity(
                        candidate_embedding, reference_embedding
                    )
            embedding_match = (
                embedding_similarity is not None
                and embedding_similarity >= self.embedding_threshold
            )
            if not (phash_match or embedding_match):
                continue
            domain_allowed = host_matches_domains(host, reference.allowed_domains)
            similarity = max(phash_similarity, embedding_similarity or 0.0)
            match = VisualMatch(
                matched=True,
                high_signal=not domain_allowed,
                brand=reference.brand,
                page_id=reference.page_id,
                candidate_host=host,
                domain_allowed=domain_allowed,
                phash_distance=distance,
                phash_similarity=round(phash_similarity, 4),
                embedding_similarity=(
                    round(embedding_similarity, 4) if embedding_similarity is not None else None
                ),
            )
            if best is None:
                best = match
                continue
            best_key = (
                1 if best.high_signal else 0,
                max(best.phash_similarity, best.embedding_similarity or 0.0),
                -(best.phash_distance if best.phash_distance is not None else 64),
            )
            match_key = (
                1 if match.high_signal else 0,
                similarity,
                -distance,
            )
            if match_key > best_key:
                best = match
        return best


__all__ = [
    "DEFAULT_EMBEDDING_THRESHOLD",
    "DEFAULT_PHASH_MAX_DISTANCE",
    "VISUAL_BRAND_CLONE_CODE",
    "EmbeddingProvider",
    "ReferenceImage",
    "TorchVisionEmbeddingProvider",
    "VisualError",
    "VisualMatch",
    "VisualMatcher",
    "cosine_similarity",
    "hamming_distance",
    "load_default_embedding_provider",
    "perceptual_hash",
]
