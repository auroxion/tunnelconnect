"""Command-line interface for tunnelcodec.

Cross-platform by construction: it uses only :mod:`argparse`, :mod:`pathlib`,
and standard-library I/O, and performs no shell calls, no OS-specific path
handling, and no filesystem assumptions beyond what :mod:`pathlib` already
abstracts away. Verified entry point on Windows, macOS, and Linux via the
``tunnelcodec`` console script installed by ``pip install tunnelcodec``.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from tunnelcodec import __version__, decode, decode_file, supported_formats
from tunnelcodec.exceptions import MissingDependencyError, TunnelCodecError
from tunnelcodec.formats.base import DecodedConfig

_log = logging.getLogger("tunnelcodec.cli")

_EXIT_OK = 0
_EXIT_PARTIAL_FAILURE = 1
_EXIT_USAGE_ERROR = 2


def _configure_stdout_utf8() -> None:
    """Best-effort UTF-8 stdout, so decoded fields with non-ASCII text render
    correctly on Windows consoles using a legacy code page. Silently skipped
    if stdout has been replaced with something that doesn't support it
    (e.g. redirected to a pipe under some runners).
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8")
            except Exception:
                pass


def _configure_logging(verbosity: int) -> None:
    level = logging.WARNING
    if verbosity == 1:
        level = logging.INFO
    elif verbosity >= 2:
        level = logging.DEBUG
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)


def _result_to_dict(result: DecodedConfig) -> dict[str, Any]:
    payload = dataclasses.asdict(result)
    payload["warnings"] = list(result.warnings)
    return payload


def _dump_json(payload: dict[str, Any], *, compact: bool) -> str:
    if compact:
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _read_input(path_arg: str) -> tuple[bytes, str | None]:
    """Return (raw_bytes, filename_for_detection) for a decode target.

    ``path_arg == "-"`` reads raw bytes from stdin; anything else is treated
    as a filesystem path.
    """
    if path_arg == "-":
        data = sys.stdin.buffer.read()
        return data, None
    path = Path(path_arg)
    return path.read_bytes(), path.name


def _iter_batch_files(directory: Path, *, recursive: bool, extensions: set[str] | None) -> Iterable[Path]:
    pattern = "**/*" if recursive else "*"
    for candidate in sorted(directory.glob(pattern)):
        if not candidate.is_file():
            continue
        if extensions is not None and candidate.suffix.lower() not in extensions:
            continue
        yield candidate


def _cmd_formats(_: argparse.Namespace) -> int:
    rows = [(fmt.format_id, fmt.format_label, ", ".join(fmt.extensions)) for fmt in supported_formats()]
    id_width = max(len("format id"), *(len(r[0]) for r in rows))
    label_width = max(len("label"), *(len(r[1]) for r in rows))
    print(f"{'format id'.ljust(id_width)}  {'label'.ljust(label_width)}  extensions")
    print(f"{'-' * id_width}  {'-' * label_width}  {'-' * 10}")
    for format_id, label, exts in rows:
        print(f"{format_id.ljust(id_width)}  {label.ljust(label_width)}  {exts}")
    return _EXIT_OK


def _cmd_decode(args: argparse.Namespace) -> int:
    exit_code = _EXIT_OK

    for target in args.inputs:
        try:
            data, filename = _read_input(target)
        except OSError as exc:
            print(f"error: could not read '{target}': {exc}", file=sys.stderr)
            exit_code = _EXIT_PARTIAL_FAILURE
            continue

        try:
            result = decode(
                data,
                filename=filename,
                format_id=args.format,
                try_all_on_failure=not args.no_fallback,
            )
        except MissingDependencyError as exc:
            print(
                f"error: '{target}' needs an optional dependency: {exc} "
                f"(install the TunnelConnect EHI extra: pip install 'tunnelconnect[ehi]')",
                file=sys.stderr,
            )
            exit_code = _EXIT_PARTIAL_FAILURE
            continue
        except TunnelCodecError as exc:
            print(f"error: could not decode '{target}': {exc}", file=sys.stderr)
            exit_code = _EXIT_PARTIAL_FAILURE
            continue

        payload = _result_to_dict(result)
        rendered = _dump_json(payload, compact=args.compact)

        if args.output_dir is not None:
            out_name = f"{Path(target).stem if target != '-' else 'stdin'}.{result.format_id}.json"
            out_path = args.output_dir / out_name
            out_path.write_text(rendered + "\n", encoding="utf-8")
            print(f"{target} -> {out_path} ({result.format_label})")
        else:
            print(rendered)

        for warning in result.warnings:
            print(f"warning: {target}: {warning}", file=sys.stderr)

    return exit_code


def _cmd_batch(args: argparse.Namespace) -> int:
    directory: Path = args.directory
    if not directory.is_dir():
        print(f"error: '{directory}' is not a directory.", file=sys.stderr)
        return _EXIT_USAGE_ERROR

    extensions = None
    if args.extensions:
        extensions = {f".{e.lstrip('.').lower()}" for e in args.extensions}

    files = list(_iter_batch_files(directory, recursive=args.recursive, extensions=extensions))
    if not files:
        print(f"No matching files found under '{directory}'.", file=sys.stderr)
        return _EXIT_USAGE_ERROR

    if args.output_dir is not None:
        args.output_dir.mkdir(parents=True, exist_ok=True)

    succeeded = 0
    failed = 0
    for file_path in files:
        try:
            result = decode_file(file_path, format_id=args.format, try_all_on_failure=not args.no_fallback)
        except MissingDependencyError as exc:
            print(f"skip: {file_path} needs an optional dependency: {exc}", file=sys.stderr)
            failed += 1
            continue
        except TunnelCodecError as exc:
            print(f"skip: {file_path}: {exc}", file=sys.stderr)
            failed += 1
            continue

        succeeded += 1
        payload = _result_to_dict(result)
        rendered = _dump_json(payload, compact=args.compact)

        if args.output_dir is not None:
            out_path = args.output_dir / f"{file_path.stem}.{result.format_id}.json"
            out_path.write_text(rendered + "\n", encoding="utf-8")
            print(f"ok:   {file_path} -> {out_path} ({result.format_label})")
        else:
            print(f"===== {file_path} ({result.format_label}) =====")
            print(rendered)

        for warning in result.warnings:
            print(f"warning: {file_path}: {warning}", file=sys.stderr)

    print(f"\n{succeeded} succeeded, {failed} failed, {len(files)} total.", file=sys.stderr)
    return _EXIT_OK if failed == 0 else _EXIT_PARTIAL_FAILURE


def _build_parser(prog: str = "tunnelcodec") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description=(
            "Decode proprietary VPN/SSH-tunnel client configuration files "
            "(HTTP Custom, EHI/HTTP Injector, NPV Tunnel, SSC, Dark Tunnel) "
            "into structured JSON."
        ),
    )
    parser.add_argument("--version", action="version", version=f"tunnelcodec {__version__}")
    parser.add_argument(
        "-v", "--verbose", action="count", default=0, help="increase log verbosity (-v, -vv)."
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    formats_parser = subparsers.add_parser("formats", help="list supported config formats.")
    formats_parser.set_defaults(func=_cmd_formats)

    decode_parser = subparsers.add_parser(
        "decode", help="decode one or more config files (or '-' for stdin)."
    )
    decode_parser.add_argument(
        "inputs", nargs="+", metavar="PATH", help="config file path(s); use '-' to read from stdin."
    )
    decode_parser.add_argument(
        "--format", metavar="FORMAT_ID", default=None,
        help="force a specific format instead of auto-detecting (see 'tunnelcodec formats').",
    )
    decode_parser.add_argument(
        "--output-dir", metavar="DIR", type=Path, default=None,
        help="write each result as '<name>.<format>.json' into DIR instead of printing to stdout.",
    )
    decode_parser.add_argument(
        "--compact", action="store_true", help="emit compact JSON instead of pretty-printed."
    )
    decode_parser.add_argument(
        "--no-fallback", action="store_true",
        help="do not try every decoder when the file names no format of its own.",
    )
    decode_parser.set_defaults(func=_cmd_decode)

    batch_parser = subparsers.add_parser(
        "batch", help="decode every supported config file in a directory."
    )
    batch_parser.add_argument("directory", type=Path, metavar="DIR", help="directory to scan.")
    batch_parser.add_argument(
        "-r", "--recursive", action="store_true", help="scan subdirectories as well."
    )
    batch_parser.add_argument(
        "--extensions", nargs="+", metavar="EXT", default=None,
        help="only process these extensions (e.g. --extensions hc ehi). Default: all supported.",
    )
    batch_parser.add_argument(
        "--format", metavar="FORMAT_ID", default=None,
        help="force a specific format for every matched file, instead of auto-detecting.",
    )
    batch_parser.add_argument(
        "--output-dir", metavar="DIR", type=Path, default=None,
        help="write each result as '<name>.<format>.json' into DIR instead of printing to stdout.",
    )
    batch_parser.add_argument(
        "--compact", action="store_true", help="emit compact JSON instead of pretty-printed."
    )
    batch_parser.add_argument(
        "--no-fallback", action="store_true",
        help="do not try every decoder when the file names no format of its own.",
    )
    batch_parser.set_defaults(func=_cmd_batch)

    return parser


def main(argv: Sequence[str] | None = None, *, prog: str = "tunnelcodec") -> int:
    """Run the codec command line.

    ``prog`` only changes the name in ``--help`` and usage errors, so the same
    commands read correctly when the app's own executable carries them.
    """
    _configure_stdout_utf8()
    parser = _build_parser(prog)
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)

    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\ninterrupted.", file=sys.stderr)
        return _EXIT_PARTIAL_FAILURE
    except BrokenPipeError:
        # Downstream consumer (e.g. `| head`) closed the pipe early; not an error.
        return _EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
