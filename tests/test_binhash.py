"""Unit and CLI tests using synthetic ELF/PE/raw byte fixtures."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from binhash.analyzer import AES_SBOX, CRC32_TABLE_PREFIX, SHA256_BE, analyze_bytes, identify_format
from binhash.cli import main


def _pe64_fixture() -> bytes:
    data = bytearray(128 + 24 + 2)
    data[:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")
    data[0x40:0x44] = b"PE\0\0"
    data[0x40 + 24 : 0x40 + 26] = (0x20B).to_bytes(2, "little")
    return bytes(data)


class TestAnalyzer(unittest.TestCase):
    def test_format_detection(self) -> None:
        self.assertEqual(identify_format(b"\x7fELF\x02\x01"), "ELF64 little-endian")
        self.assertEqual(identify_format(_pe64_fixture()), "PE32+")
        self.assertEqual(identify_format(b"raw-data"), "raw/unknown")
        self.assertEqual(identify_format(b"MZ"), "MZ (truncated DOS header)")

    def test_crypto_signatures(self) -> None:
        self.assertEqual(len(CRC32_TABLE_PREFIX), 64)
        payload = (
            b"prefix" + AES_SBOX + b"middle" + SHA256_BE + CRC32_TABLE_PREFIX + b"expand 32-byte k" + bytes(range(256))
        )
        report = analyze_bytes(payload, window_size=128, step_size=64, max_windows=10)
        names = {hit.name for hit in report.crypto_signatures}
        self.assertIn("AES S-box", names)
        self.assertIn("CRC32 lookup-table prefix", names)
        self.assertIn("SHA-256 IV (big-endian words)", names)
        self.assertIn("ChaCha20 constants", names)
        self.assertIn("RC4 identity permutation", names)
        self.assertEqual(next(hit.offset for hit in report.crypto_signatures if hit.name == "AES S-box"), 6)

    def test_entropy_uniform_and_high_entropy_windows(self) -> None:
        uniform = analyze_bytes(b"A" * 512, window_size=128, step_size=64, max_windows=3)
        self.assertTrue(all(window.shannon_bits_per_byte == 0 for window in uniform.entropy_windows))
        self.assertEqual(uniform.high_entropy_fraction, 0)

        high = analyze_bytes(bytes(range(256)) * 16, window_size=512, step_size=512, max_windows=2)
        self.assertEqual(high.total_entropy_windows, 8)
        self.assertEqual(len(high.entropy_windows), 2)
        self.assertTrue(all(window.shannon_bits_per_byte == 8 for window in high.entropy_windows))
        self.assertEqual(high.high_entropy_fraction, 1)
        self.assertTrue(any(item.name == "high-entropy content" for item in high.packer_indicators))

    def test_entropy_small_empty_and_bounds(self) -> None:
        small = analyze_bytes(b"\x00\x01", window_size=4096)
        self.assertEqual((len(small.entropy_windows), small.entropy_windows[0].size), (1, 2))
        empty = analyze_bytes(b"")
        self.assertEqual((empty.file_size, empty.entropy_windows, empty.total_entropy_windows), (0, (), 0))
        for kwargs in ({"window_size": 0}, {"step_size": 0}, {"max_windows": 0}, {"high_entropy_threshold": 9}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                analyze_bytes(b"some data", **kwargs)

    def test_known_packer_marker_is_reported_as_heuristic(self) -> None:
        report = analyze_bytes(b"MZ" + b"x" * 128 + b"UPX!" + b"y" * 128, window_size=64, step_size=64)
        marker = next(item for item in report.packer_indicators if item.name == "UPX marker")
        self.assertEqual(marker.offset, 130)
        self.assertIn("validate", marker.detail)


    def test_expanded_crypto_and_encoding_signatures(self) -> None:
        from binhash.analyzer import (
            AES_INV_SBOX,
            BASE64_STD_ALPHABET,
            BASE64_URL_ALPHABET,
            MD5_LE,
            SHA512_BE,
        )

        payload = (
            b"hdr"
            + AES_INV_SBOX
            + MD5_LE
            + SHA512_BE
            + b"expand 16-byte k"
            + BASE64_STD_ALPHABET
            + BASE64_URL_ALPHABET
        )
        report = analyze_bytes(payload, window_size=128, step_size=64, max_windows=10)
        names = {hit.name for hit in report.crypto_signatures}
        self.assertIn("AES inverse S-box", names)
        self.assertIn("MD5 IV (little-endian words)", names)
        self.assertIn("SHA-512 IV (big-endian words)", names)
        self.assertIn("Salsa20 128-bit constants", names)
        self.assertIn("Base64 standard alphabet", names)
        self.assertIn("Base64 URL-safe alphabet", names)

    def test_high_entropy_region_coalescing(self) -> None:
        high_block = bytes(range(256)) * 2
        low_block = b"A" * 1024
        payload = low_block + high_block + low_block + high_block
        report = analyze_bytes(payload, window_size=256, step_size=256, max_windows=64, high_entropy_threshold=7.2)
        self.assertEqual(len(report.high_entropy_regions), 2)
        first, second = report.high_entropy_regions
        self.assertEqual((first.offset, first.size, first.window_count), (1024, 512, 2))
        self.assertEqual((second.offset, second.size, second.window_count), (2560, 512, 2))
        self.assertEqual(first.peak_entropy, 8.0)

class TestCLI(unittest.TestCase):
    def test_json_output_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "raw.bin"
            destination = Path(tmp) / "report.json"
            source.write_bytes(bytes(range(256)) * 4)
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(
                    main(
                        [
                            str(source),
                            "--format",
                            "json",
                            "--window-size",
                            "512",
                            "--step-size",
                            "256",
                            "--max-windows",
                            "2",
                        ]
                    ),
                    0,
                )
            report = json.loads(stdout.getvalue())
            self.assertEqual(report["detected_format"], "raw/unknown")
            self.assertEqual(len(report["entropy_windows"]), 2)
            self.assertEqual(main([str(source), "--format", "json", "-o", str(destination)]), 0)
            self.assertEqual(json.loads(destination.read_text(encoding="utf-8"))["file_size"], source.stat().st_size)

    def test_refuses_to_overwrite_input_and_returns_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "input.bin"
            source.write_bytes(b"preserve me")
            original = source.read_bytes()
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(main([str(source), "-o", str(source)]), 1)
            self.assertEqual(source.read_bytes(), original)
            self.assertIn("must not replace", stderr.getvalue())
            with redirect_stderr(stderr):
                self.assertEqual(main([str(Path(tmp) / "missing.bin")]), 1)

    def test_module_cli_end_to_end(self) -> None:
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "fixture.bin"
            source.write_bytes(b"UPX!" + bytes(range(256)) * 16)
            environment = os.environ.copy()
            environment["PYTHONPATH"] = str(root / "src")
            result = subprocess.run(
                [sys.executable, "-m", "binhash", str(source), "--format", "json"],
                cwd=str(root),
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["packer_indicators"][0]["name"], "UPX marker")


    def test_markdown_output_and_batch_recursive_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp) / "samples"
            nested_dir = root_dir / "nested"
            nested_dir.mkdir(parents=True)
            sample_a = root_dir / "a.bin"
            sample_b = nested_dir / "b.bin"
            sample_a.write_bytes(AES_SBOX + bytes(range(256)) * 4)
            sample_b.write_bytes(b"UPX!" + b"A" * 512)

            md_stdout = io.StringIO()
            with redirect_stdout(md_stdout):
                self.assertEqual(main([str(sample_a), "--format", "markdown", "--window-size", "256"]), 0)
            md_text = md_stdout.getvalue()
            self.assertIn("## Crypto Signatures", md_text)
            self.assertIn("AES S-box", md_text)
            self.assertIn("## High-Entropy Regions", md_text)

            batch_json = io.StringIO()
            with redirect_stdout(batch_json):
                self.assertEqual(main([str(root_dir), "--recursive", "--format", "json"]), 0)
            parsed = json.loads(batch_json.getvalue())
            self.assertEqual(parsed["count"], 2)
            self.assertEqual(len(parsed["reports"]), 2)

            batch_md = io.StringIO()
            with redirect_stdout(batch_md):
                self.assertEqual(main([str(root_dir), "--recursive", "--format", "markdown"]), 0)
            self.assertIn("Batch Report (2 files)", batch_md.getvalue())

if __name__ == "__main__":
    unittest.main()
