"""Analyzer plug-ins; importing this package registers the built-in modules."""

from __future__ import annotations

from app.analyzers.base import Analyzer
from app.analyzers.document import DocumentAnalyzer
from app.analyzers.image import ImageAnalyzer
from app.analyzers.link import LinkAnalyzer
from app.analyzers.registry import (
    AnalyzerRegistryError,
    create_analyzer,
    create_analyzers,
    get_analyzer_class,
    register_analyzer,
    registered_modules,
)
from app.analyzers.text import TextAnalyzer

__all__ = [
    "Analyzer",
    "AnalyzerRegistryError",
    "DocumentAnalyzer",
    "ImageAnalyzer",
    "LinkAnalyzer",
    "TextAnalyzer",
    "create_analyzer",
    "create_analyzers",
    "get_analyzer_class",
    "register_analyzer",
    "registered_modules",
]
