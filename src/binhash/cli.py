"""Command-line interface for binhash."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .analyzer import analyze_bytes
from .models import AnalysisReport


def format_text(report: AnalysisReport) -> str:
    lines = [
        f"binhash {__version__} :: {report.detected_format} :: {report.file_size} bytes",
        "SHA-256: " + report.sha256,
        f"Crypto signatures: {len(report.crypto_signatures)}",
    ]
    if report.crypto_signatures:
        for hit in report.crypto_signatures:
            lines.append(f"  {hex(hit.offset)}  {hit.name} ({hit.size} bytes)")
    else:
        lines.append("  none recognized")
    lines.append(
        f"Entropy windows: {len(report.entropy_windows)} sampled / {report.total_entropy_windows} total "
        f"(threshold {report.high_entropy_threshold:.3f} bits/byte, {report.high_entropy_fraction * 100.0:.1f}% high)"
    )
    for window in report.entropy_windows:
        lines.append(f"  {hex(window.offset)}  {window.size} bytes  {window.shannon_bits_per_byte:.6f} bits/byte")
    lines.append(f"High-entropy regions: {len(report.high_entropy_regions)}")
    if report.high_entropy_regions:
        for region in report.high_entropy_regions:
            lines.append(
                f"  {hex(region.offset)}  {region.size} bytes  "
                f"peak={region.peak_entropy:.6f} mean={region.mean_entropy:.6f} ({region.window_count} windows)"
            )
    else:
        lines.append("  none")
    lines.append(f"Packer indicators: {len(report.packer_indicators)} (heuristic)")
    if report.packer_indicators:
        for indicator in report.packer_indicators:
            offset = "n/a" if indicator.offset is None else hex(indicator.offset)
            lines.append(f"  {offset}  {indicator.name}  {indicator.detail}")
    else:
        lines.append("  none recognized")
    return "\n".join(lines)


def format_markdown(report: AnalysisReport, title: str | None = None) -> str:
    heading = f"# binhash {__version__} Report" + (f" — `{title}`" if title else "")
    lines = [
        heading,
        "",
        f"- **Format:** {report.detected_format}",
        f"- **Size:** {report.file_size} bytes",
        f"- **SHA-256:** `{report.sha256}`",
        (
            f"- **Entropy:** {len(report.entropy_windows)} sampled / {report.total_entropy_windows} total windows "
            f"({report.high_entropy_fraction * 100.0:.1f}% >= {report.high_entropy_threshold:.3f} bits/byte)"
        ),
        "",
        "## Crypto Signatures",
        "",
    ]
    if report.crypto_signatures:
        lines.extend(["| Offset | Signature | Size | Detail |", "| :--- | :--- | ---: | :--- |"])
        for hit in report.crypto_signatures:
            lines.append(f"| `{hex(hit.offset)}` | {hit.name} | {hit.size} | {hit.detail} |")
    else:
        lines.append("_None recognized._")
    lines.extend(["", "## High-Entropy Regions", ""])
    if report.high_entropy_regions:
        lines.extend(["| Offset | Size | Peak | Mean | Windows |", "| :--- | ---: | ---: | ---: | ---: |"])
        for region in report.high_entropy_regions:
            lines.append(
                f"| `{hex(region.offset)}` | {region.size} | {region.peak_entropy:.4f} | "
                f"{region.mean_entropy:.4f} | {region.window_count} |"
            )
    else:
        lines.append("_None._")
    lines.extend(["", "## Packer Indicators (Heuristic)", ""])
    if report.packer_indicators:
        for indicator in report.packer_indicators:
            offset = "n/a" if indicator.offset is None else f"`{hex(indicator.offset)}`"
            lines.append(f"- **{indicator.name}** ({offset}): {indicator.detail}")
    else:
        lines.append("_None recognized._")
    return "\n".join(lines)


def format_batch_text(entries: list[tuple[Path, AnalysisReport]]) -> str:
    lines = [f"binhash {__version__} :: batch scan :: {len(entries)} files"]
    for path, report in entries:
        lines.append(
            f"  {path} :: {report.detected_format} :: {report.file_size} bytes :: "
            f"crypto={len(report.crypto_signatures)} regions={len(report.high_entropy_regions)} "
            f"packer={len(report.packer_indicators)}"
        )
    return "\n".join(lines)


def format_batch_markdown(entries: list[tuple[Path, AnalysisReport]]) -> str:
    lines = [
        f"# binhash {__version__} Batch Report ({len(entries)} files)",
        "",
        "| File | Format | Size | Crypto Hits | High-Entropy Regions | Packer Indicators |",
        "| :--- | :--- | ---: | ---: | ---: | ---: |",
    ]
    for path, report in entries:
        lines.append(
            f"| `{path}` | {report.detected_format} | {report.file_size} | "
            f"{len(report.crypto_signatures)} | {len(report.high_entropy_regions)} | {len(report.packer_indicators)} |"
        )
    return "\n".join(lines)


def _collect_inputs(raw_inputs: Sequence[str], recursive: bool) -> tuple[list[Path], bool]:
    files: list[Path] = []
    batch_mode = len(raw_inputs) > 1
    for raw in raw_inputs:
        path = Path(raw)
        if not path.exists():
            raise FileNotFoundError(f"input path does not exist: {path}")
        if path.is_dir():
            batch_mode = True
            iterator = path.rglob("*") if recursive else path.iterdir()
            files.extend(sorted(item for item in iterator if item.is_file()))
        else:
            files.append(path)
    if not files:
        raise ValueError("no files found to analyze")
    return files, batch_mode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="binhash",
        description="Static crypto-signature, sliding-entropy, and packer triage for ELF, PE, or raw files.",
    )
    parser.add_argument("inputs", nargs="+", help="Path(s) to ELF, PE, raw binary files, or directories.")
    parser.add_argument("-r", "--recursive", action="store_true", help="Recursively scan directories.")
    parser.add_argument("--window-size", type=int, default=4096, help="Entropy window size in bytes (1-1048576).")
    parser.add_argument("--step-size", type=int, default=1024, help="Window stride in bytes (1-1048576).")
    parser.add_argument("--max-windows", type=int, default=4096, help="Maximum evenly sampled windows (1-100000).")
    parser.add_argument(
        "--high-entropy-threshold",
        type=float,
        default=7.2,
        help="Shannon entropy threshold in bits per byte (0-8; default 7.2).",
    )
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("-o", "--output", help="Write report to a file (refuses to overwrite any input).")
    parser.add_argument("-V", "--version", action="version", version="%(prog)s " + __version__)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        input_files, batch_mode = _collect_inputs(args.inputs, args.recursive)
        entries: list[tuple[Path, AnalysisReport]] = []
        for path in input_files:
            report = analyze_bytes(
                path.read_bytes(),
                window_size=args.window_size,
                step_size=args.step_size,
                max_windows=args.max_windows,
                high_entropy_threshold=args.high_entropy_threshold,
            )
            entries.append((path, report))

        if not batch_mode:
            single_path, single_report = entries[0]
            if args.format == "json":
                rendered = json.dumps(single_report.to_dict(), indent=2)
            elif args.format == "markdown":
                rendered = format_markdown(single_report, title=single_path.name)
            else:
                rendered = format_text(single_report)
        else:
            if args.format == "json":
                payload = {
                    "count": len(entries),
                    "reports": [{"path": str(path), **report.to_dict()} for path, report in entries],
                }
                rendered = json.dumps(payload, indent=2)
            elif args.format == "markdown":
                rendered = format_batch_markdown(entries)
            else:
                rendered = format_batch_text(entries)

        if args.output:
            output_path = Path(args.output)
            for input_path in input_files:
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
        print(f"binhash: error: {exc}", file=sys.stderr)
        return 1
    return 0
