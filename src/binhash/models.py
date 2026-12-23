"""Structured output for static binary triage."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class EntropyWindow:
    offset: int
    size: int
    shannon_bits_per_byte: float


@dataclass(frozen=True)
class EntropyRegion:
    offset: int
    size: int
    peak_entropy: float
    mean_entropy: float
    window_count: int


@dataclass(frozen=True)
class SignatureHit:
    name: str
    offset: int
    size: int
    detail: str


@dataclass(frozen=True)
class PackerIndicator:
    name: str
    offset: int | None
    detail: str


@dataclass(frozen=True)
class AnalysisReport:
    sha256: str
    file_size: int
    detected_format: str
    crypto_signatures: tuple[SignatureHit, ...]
    entropy_windows: tuple[EntropyWindow, ...]
    total_entropy_windows: int
    high_entropy_threshold: float
    high_entropy_fraction: float
    packer_indicators: tuple[PackerIndicator, ...]
    high_entropy_regions: tuple[EntropyRegion, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
