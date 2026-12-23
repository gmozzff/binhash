"""Dependency-free signatures, entropy, and conservative packer triage."""

from __future__ import annotations

import hashlib
import math
import struct

from .models import AnalysisReport, EntropyRegion, EntropyWindow, PackerIndicator, SignatureHit

AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)
AES_INV_SBOX = bytes.fromhex(
    "52096ad53036a538bf40a39e81f3d7fb7ce339829b2fff87348e4344c4dee9cb"
    "547b9432a6c2233dee4c950b42fac34e082ea16628d924b2765ba2496d8bd125"
    "72f8f66486689816d4a45ccc5d65b6926c704850fdedb9da5e154657a78d9d84"
    "90d8ab008cbcd30af7e45805b8b34506d02c1e8fca3f0f02c1afbd0301138a6b"
    "3a9111414f67dcea97f2cfcef0b4e67396ac7422e7ad3585e2f937e81c75df6e"
    "47f11a711d29c5896fb7620eaa18be1bfc563e4bc6d279209adbc0fe78cd5af4"
    "1fdda8338807c731b11210592780ec5f60517fa919b54a0d2de57a9f93c99cef"
    "a0e03b4dae2af5b0c8ebbb3c83539961172b047eba77d626e169146355210c7d"
)
MD5_IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
MD5_BE = struct.pack(">4I", *MD5_IV)
MD5_LE = struct.pack("<4I", *MD5_IV)
SHA256_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
SHA256_BE = struct.pack(">8I", *SHA256_IV)
SHA256_LE = struct.pack("<8I", *SHA256_IV)
SHA512_IV = (
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179,
)
SHA512_BE = struct.pack(">8Q", *SHA512_IV)
SHA512_LE = struct.pack("<8Q", *SHA512_IV)
CRC32_TABLE_PREFIX = bytes.fromhex(
    "00000000960707772c610eeeba510999"
    "19c46d078ff46a7035a563e9a395649e"
    "3288db0e4b8adc791ee9d5e088d9d297"
    "2b4cb609bd7cb17e072db8e7911dbf90"
)
BASE64_STD_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
BASE64_URL_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

CRYPTO_SIGNATURES = (
    ("AES S-box", AES_SBOX, "The standard 256-byte AES substitution table."),
    ("AES inverse S-box", AES_INV_SBOX, "The standard 256-byte AES inverse substitution table."),
    ("MD5 IV (big-endian words)", MD5_BE, "Initial MD5 state words stored as big-endian bytes."),
    ("MD5 IV (little-endian words)", MD5_LE, "Initial MD5 state words stored as little-endian bytes."),
    ("SHA-256 IV (big-endian words)", SHA256_BE, "Initial state words commonly stored as big-endian bytes."),
    ("SHA-256 IV (little-endian words)", SHA256_LE, "Initial state words commonly stored as little-endian bytes."),
    ("SHA-512 IV (big-endian words)", SHA512_BE, "Initial SHA-512 64-bit state words in big-endian order."),
    ("SHA-512 IV (little-endian words)", SHA512_LE, "Initial SHA-512 64-bit state words in little-endian order."),
    ("CRC32 lookup-table prefix", CRC32_TABLE_PREFIX, "First values from the reflected IEEE CRC-32 table."),
    ("ChaCha20 constants", b"expand 32-byte k", "ChaCha20/Salsa20 256-bit key constant string."),
    ("Salsa20 128-bit constants", b"expand 16-byte k", "Salsa20/ChaCha20 128-bit key constant string."),
    ("RC4 identity permutation", bytes(range(256)), "Possible RC4 KSA initialization array."),
    ("Base64 standard alphabet", BASE64_STD_ALPHABET, "Standard RFC 4648 Base64 encoding alphabet."),
    ("Base64 URL-safe alphabet", BASE64_URL_ALPHABET, "URL-safe RFC 4648 Base64 encoding alphabet."),
)

PACKER_MARKERS = (
    ("UPX marker", b"UPX!"),
    ("MPRESS marker", b"MPRESS1"),
    ("ASPack section marker", b".aspack"),
    ("Themida marker", b"Themida"),
    ("FSG marker", b"FSG!"),
)


def identify_format(data: bytes) -> str:
    if data.startswith(b"\x7fELF"):
        if len(data) < 6:
            return "ELF (truncated identification)"
        if data[4] not in (1, 2):
            return "ELF (invalid class)"
        bits = 32 if data[4] == 1 else 64
        endian = {1: "little-endian", 2: "big-endian"}.get(data[5], "unknown byte order")
        return f"ELF{bits} {endian}"
    if data.startswith(b"MZ"):
        if len(data) < 64:
            return "MZ (truncated DOS header)"
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        if pe_offset > len(data) or len(data) - pe_offset < 24:
            return "MZ (invalid or truncated PE header)"
        if data[pe_offset : pe_offset + 4] != b"PE\0\0":
            return "MZ (PE signature not found)"
        optional_offset = pe_offset + 24
        if len(data) - optional_offset < 2:
            return "PE (truncated optional header)"
        magic = int.from_bytes(data[optional_offset : optional_offset + 2], "little")
        if magic == 0x10B:
            return "PE32"
        if magic == 0x20B:
            return "PE32+"
        return f"PE (unknown optional-header magic 0x{magic:x})"
    return "raw/unknown"


def _signature_hits(data: bytes) -> tuple[SignatureHit, ...]:
    hits: list[SignatureHit] = []
    for name, pattern, detail in CRYPTO_SIGNATURES:
        offset = 0
        while True:
            found = data.find(pattern, offset)
            if found < 0:
                break
            hits.append(SignatureHit(name, found, len(pattern), detail))
            offset = found + 1
    return tuple(sorted(hits, key=lambda hit: (hit.offset, hit.name)))


def _entropy(counts: list[int], size: int) -> float:
    if size <= 0:
        return 0.0
    value = 0.0
    for count in counts:
        if count:
            probability = count / size
            value -= probability * math.log2(probability)
    return value


def _entropy_windows(
    data: bytes,
    window_size: int,
    step_size: int,
    max_windows: int,
) -> tuple[tuple[EntropyWindow, ...], int]:
    if not data:
        return (), 0
    size = min(window_size, len(data))
    final_start = len(data) - size
    regular_count = final_start // step_size + 1
    regular_last = (regular_count - 1) * step_size
    total = regular_count + (regular_last != final_start)

    if total <= max_windows:
        indexes = range(total)
    elif max_windows == 1:
        indexes = (total - 1,)
    else:
        indexes = tuple(round(index * (total - 1) / (max_windows - 1)) for index in range(max_windows))

    def start_for(index: int) -> int:
        if index == regular_count:
            return final_start
        return index * step_size

    starts = [start_for(index) for index in indexes]
    counts = [0] * 256
    first = starts[0]
    for value in data[first : first + size]:
        counts[value] += 1
    result: list[EntropyWindow] = []
    previous = first
    for start in starts:
        if start != previous:
            old_end, new_end = previous + size, start + size
            for offset in range(previous, min(start, old_end)):
                counts[data[offset]] -= 1
            for offset in range(max(old_end, start), new_end):
                counts[data[offset]] += 1
        result.append(EntropyWindow(start, size, round(_entropy(counts, size), 6)))
        previous = start
    return tuple(result), total


def _coalesce_high_entropy_regions(
    windows: tuple[EntropyWindow, ...],
    threshold: float,
) -> tuple[EntropyRegion, ...]:
    regions: list[EntropyRegion] = []
    current_start: int | None = None
    current_end = 0
    current_values: list[float] = []

    def flush() -> None:
        if current_start is None:
            return
        regions.append(
            EntropyRegion(
                offset=current_start,
                size=current_end - current_start,
                peak_entropy=round(max(current_values), 6),
                mean_entropy=round(sum(current_values) / len(current_values), 6),
                window_count=len(current_values),
            )
        )

    for window in windows:
        if window.shannon_bits_per_byte < threshold:
            flush()
            current_start = None
            current_values = []
            continue
        window_end = window.offset + window.size
        if current_start is None:
            current_start = window.offset
            current_end = window_end
            current_values = [window.shannon_bits_per_byte]
        elif window.offset <= current_end:
            current_end = max(current_end, window_end)
            current_values.append(window.shannon_bits_per_byte)
        else:
            flush()
            current_start = window.offset
            current_end = window_end
            current_values = [window.shannon_bits_per_byte]

    flush()
    return tuple(regions)


def analyze_bytes(
    data: bytes,
    window_size: int = 4096,
    step_size: int = 1024,
    max_windows: int = 4096,
    high_entropy_threshold: float = 7.2,
) -> AnalysisReport:
    if window_size < 1 or window_size > 1_048_576:
        raise ValueError("window_size must be between 1 and 1048576 bytes")
    if step_size < 1 or step_size > 1_048_576:
        raise ValueError("step_size must be between 1 and 1048576 bytes")
    if max_windows < 1 or max_windows > 100_000:
        raise ValueError("max_windows must be between 1 and 100000")
    if not 0.0 <= high_entropy_threshold <= 8.0:
        raise ValueError("high_entropy_threshold must be between 0 and 8 bits")

    windows, total_windows = _entropy_windows(data, window_size, step_size, max_windows)
    high_regions = _coalesce_high_entropy_regions(windows, high_entropy_threshold)
    high_count = sum(window.shannon_bits_per_byte >= high_entropy_threshold for window in windows)
    high_fraction = high_count / len(windows) if windows else 0.0
    indicators: list[PackerIndicator] = []
    for name, marker in PACKER_MARKERS:
        offset = data.find(marker)
        if offset >= 0:
            indicators.append(PackerIndicator(name, offset, "Marker bytes found; validate against format metadata."))
    if windows and high_fraction >= 0.5:
        indicators.append(
            PackerIndicator(
                "high-entropy content",
                None,
                (
                    f"{high_fraction * 100.0:.1f}% of sampled windows reach {high_entropy_threshold:.3f} bits/byte; "
                    "compression or encryption can look similar."
                ),
            )
        )
    return AnalysisReport(
        sha256=hashlib.sha256(data).hexdigest(),
        file_size=len(data),
        detected_format=identify_format(data),
        crypto_signatures=_signature_hits(data),
        entropy_windows=windows,
        total_entropy_windows=total_windows,
        high_entropy_threshold=high_entropy_threshold,
        high_entropy_fraction=round(high_fraction, 6),
        packer_indicators=tuple(indicators),
        high_entropy_regions=high_regions,
    )
