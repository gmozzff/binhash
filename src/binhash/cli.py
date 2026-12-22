"""Command-line interface for binhash."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .analyzer import analyze_bytes
from .models import AnalysisReport


def format_text(report: AnalysisReport) -> str:
    lines = [
        "binhash %s :: %s :: %d bytes" % (__version__, report.detected_format, report.file_size),
        "SHA-256: " + report.sha256,
        "Crypto signatures: %d" % len(report.crypto_signatures),
    ]
    if report.crypto_signatures:
        for hit in report.crypto_signatures:
            lines.append("  %s  %s (%d bytes)" % (hex(hit.offset), hit.name, hit.size))
    else:
        lines.append("  none recognized")
    lines.append(
        "Entropy windows: %d sampled / %d total (threshold %.3f bits/byte, %.1f%% high)"
        % (
            len(report.entropy_windows),
            report.total_entropy_windows,
            report.high_entropy_threshold,
            report.high_entropy_fraction * 100.0,
        )
    )
    for window in report.entropy_windows:
        lines.append("  %s  %d bytes  %.6f bits/byte" % (hex(window.offset), window.size, window.shannon_bits_per_byte))
    lines.append("Packer indicators: %d (heuristic)" % len(report.packer_indicators))
    if report.packer_indicators:
        for indicator in report.packer_indicators:
            offset = "n/a" if indicator.offset is None else hex(indicator.offset)
            lines.append("  %s  %s  %s" % (offset, indicator.name, indicator.detail))
    else:
        lines.append("  none recognized")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="binhash",
        description="Static crypto-signature, sliding-entropy, and packer triage for ELF, PE, or raw files.",
    )
    parser.add_argument("input", help="Path to an ELF, PE, or raw binary file.")
    parser.add_argument("--window-size", type=int, default=4096, help="Entropy window size in bytes (1-1048576).")
    parser.add_argument("--step-size", type=int, default=1024, help="Window stride in bytes (1-1048576).")
    parser.add_argument("--max-windows", type=int, default=4096, help="Maximum evenly sampled windows (1-100000).")
    parser.add_argument(
        "--high-entropy-threshold",
        type=float,
        default=7.2,
        help="Shannon entropy threshold in bits per byte (0-8; default 7.2).",
    )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("-o", "--output", help="Write report to a file (refuses to overwrite the input).")
    parser.add_argument("-V", "--version", action="version", version="%(prog)s " + __version__)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        input_path = Path(args.input)
        data = input_path.read_bytes()
        report = analyze_bytes(
            data,
            window_size=args.window_size,
            step_size=args.step_size,
            max_windows=args.max_windows,
            high_entropy_threshold=args.high_entropy_threshold,
        )
        rendered = json.dumps(report.to_dict(), indent=2) if args.format == "json" else format_text(report)
        if args.output:
            output_path = Path(args.output)
            same_target = output_path.resolve() == input_path.resolve()
            if not same_target and output_path.exists():
                same_target = output_path.samefile(input_path)
            if same_target:
                print("binhash: error: output path must not replace the input file", file=sys.stderr)
                return 1
            output_path.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
    except (OSError, ValueError) as exc:
        print("binhash: error: %s" % exc, file=sys.stderr)
        return 1
    return 0
