"""Single analyzer registry: register a subclass once, get it everywhere."""

from __future__ import annotations

from collections.abc import Callable

from app.analyzers.base import Analyzer
from app.schemas.verdict import VERDICT_MODULES

_REGISTRY: dict[str, type[Analyzer]] = {}


class AnalyzerRegistryError(LookupError):
    """Raised when an analyzer is missing or registered inconsistently."""


def register_analyzer(cls: type[Analyzer]) -> type[Analyzer]:
    """Class decorator: register ``cls`` under its ``module`` name."""
    module = getattr(cls, "module", None)
    if module not in VERDICT_MODULES:
        raise ValueError(f"Analyzer module must be one of {VERDICT_MODULES}, got {module!r}")
    existing = _REGISTRY.get(module)
    if existing is not None and existing is not cls:
        raise ValueError(f"Analyzer for module {module!r} is already registered")
    _REGISTRY[module] = cls
    return cls


def registered_modules() -> tuple[str, ...]:
    """Registered module names in canonical report order."""
    return tuple(module for module in VERDICT_MODULES if module in _REGISTRY)


def get_analyzer_class(module: str) -> type[Analyzer]:
    try:
        return _REGISTRY[module]
    except KeyError as exc:
        raise AnalyzerRegistryError(f"No analyzer registered for module {module!r}") from exc


def create_analyzer(module: str) -> Analyzer:
    return get_analyzer_class(module)()


def create_analyzers() -> dict[str, Analyzer]:
    """Fresh analyzer instances keyed in canonical module order."""
    return {module: create_analyzer(module) for module in registered_modules()}


def reset_registry_for_tests() -> None:
    """Only for tests that exercise registration rules."""
    _REGISTRY.clear()


RegistryHook = Callable[[type[Analyzer]], type[Analyzer]]
