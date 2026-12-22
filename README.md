# binhash

Dependency-free static triage for ELF, PE, and raw binary files. It fingerprints inputs, searches for common cryptographic constants, samples sliding-window Shannon entropy, and reports cautious packer indicators.

## Features

- Reads files as bytes without executing them.
- Detects ELF, PE32/PE32+, MZ, and raw/unknown input formats.
- Searches AES S-box, SHA-256 IV, CRC32 table prefix, ChaCha20 constants, and an RC4 initializer pattern.
- Computes bounded sliding-window entropy with even sampling for large window counts.
- Emits text or JSON and refuses to replace its input with a report.

## Supported inputs

Any readable file can be analyzed. Format recognition is intentionally shallow: it identifies ELF class/byte order and PE optional-header magic, then scans the complete input byte stream. It does not parse sections, disassemble code, or validate every format structure.

## Architecture

`analyzer.py` owns signature scanning, format recognition, entropy windows, and heuristics. `models.py` defines immutable output records. `cli.py` validates options and formats reports. Runtime dependencies are Python standard library only.

## Installation

Requires Python 3.9 or newer. Install from a checkout:

```sh
python -m pip install .
```

Or run from source:

```sh
python -m binhash ./firmware.bin
```

## CLI

```text
binhash INPUT [--window-size BYTES] [--step-size BYTES]
        [--max-windows COUNT] [--high-entropy-threshold BITS]
        [--format {text,json}] [-o PATH] [-V]
```

- `--window-size`: bytes per entropy window (1–1,048,576; default 4096).
- `--step-size`: distance between window starts (1–1,048,576; default 1024).
- `--max-windows`: maximum evenly sampled windows (1–100,000; default 4096).
- `--high-entropy-threshold`: Shannon entropy threshold from 0 to 8 bits/byte (default 7.2).
- `--format`: text or JSON (default text).
- `-o, --output`: write a report to a file; refuses to overwrite the input file.
- `-V, --version`: print the installed version.

The process exits `0` on success, `1` on I/O or analysis errors, and argparse's status `2` for invalid command-line arguments.

## Examples

Basic firmware triage:

```sh
binhash ./firmware.bin
```

Sample 512-byte windows every 128 bytes and export JSON:

```sh
binhash ./challenge --window-size 512 --step-size 128 --format json -o report.json
```

Raise the heuristic threshold and cap output to 128 entropy windows:

```sh
binhash ./image.bin --high-entropy-threshold 7.6 --max-windows 128
```

## Signature coverage

The scanner recognizes the complete 256-byte AES S-box, SHA-256 initial state words in both byte orders, the first 16 reflected IEEE CRC32 table values, the ChaCha20 `expand 32-byte k` bytes, and the 0–255 RC4 KSA initializer permutation. Matches are byte-pattern evidence only: they do not prove an algorithm is active or identify every implementation.

## Entropy scoring

Each window reports Shannon entropy in bits per byte, from 0 to 8. Files smaller than the requested window produce one partial window. For large files, the tool samples up to `--max-windows` positions spread from the start to the final complete window. The reported high-entropy fraction uses sampled windows and includes the threshold in the report.

## Packer indicators

Known byte markers include UPX, MPRESS, ASPack, Themida, and FSG strings. A high-entropy indicator appears when at least half of sampled windows meet the threshold. Compressed data, encrypted data, random data, and some media files can all be high entropy; these signals are triage hints, not packer identification.

## Output format

Text gives a compact summary with offsets. JSON includes SHA-256, detected format, signature hits, entropy windows, total window count, sampling threshold, high-entropy fraction, and packer indicators. File offsets are zero-based.

## Safety and limits

Only analyze files you are authorized to inspect. The tool does not execute, unpack, or modify inputs. The entire file is loaded into memory, so use it on files that fit available memory. It does not infer runtime behavior, prove encryption, or guarantee complete signature coverage.

## Testing and contribution

Run tests with:

```sh
python -m unittest discover -s tests -v
```

Install the development extra to run Ruff and the suite. Tests cover known signatures, PE/ELF/raw recognition, uniform and high-entropy windows, empty/short input, output handling, and CLI subprocess behavior. CI runs Ruff, tests, and a wheel build on Python 3.9–3.13. See [CONTRIBUTING.md](CONTRIBUTING.md) for development guidance. Security reports belong in a private GitHub Security Advisory; see [SECURITY.md](SECURITY.md).

## Roadmap and license

Next steps: parse selected ELF/PE sections for more precise offsets, add opt-in user-defined signatures, and publish performance measurements on redistributable fixtures. Released under the [MIT License](LICENSE).
