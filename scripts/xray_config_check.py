"""Check a config file the way the app does, without connecting.

It decodes the file with the bundled codec, builds the same core config the
connector would run, validates it structurally, and (if xray is installed) asks
xray itself to load it. Use it to see why a profile would fail before it has a
chance to fail:

    python3 scripts/xray_config_check.py "v2ray something.hc"
    python3 scripts/xray_config_check.py --write /tmp/out.json "v2ray something.hc"

Exit code 0 means the core loads the config. Anything else prints the reason.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "src"))
sys.path.insert(0, str(HERE / "src" / "tunnelcodec" / "src"))

from tunnelconnect.connectors.v2ray_core import build_core_config  # noqa: E402
from tunnelconnect.core_config import validate_config  # noqa: E402
from tunnelconnect.loader import load_from_bytes  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", help="the profile file to check")
    parser.add_argument("--index", type=int, default=0, help="which profile in the file (default 0)")
    parser.add_argument("--port", type=int, default=10808, help="local socks port to put in the config")
    parser.add_argument("--write", help="also write the generated config here")
    parser.add_argument("--xray", help="path to the xray binary (default: whatever is on PATH)")
    args = parser.parse_args(argv)

    path = Path(args.config)
    try:
        result = load_from_bytes(path.read_bytes(), filename=path.name)
    except Exception as exc:
        print(f"could not read {path.name}: {exc}")
        return 2
    print(f"decoded as {result.source_label}: {len(result.profiles)} profile(s)")
    for warning in result.warnings:
        print(f"  warning: {warning}")
    if not result.profiles:
        print("no usable profile in that file")
        return 2
    profile = result.profiles[min(args.index, len(result.profiles) - 1)]
    print(f"checking profile {args.index}: {profile.name} ({profile.kind.value})")

    if profile.kind.value == "ssh_payload":
        print("this profile connects over SSH with a payload, so there is no core config to check")
        embedded = profile.extra.get("embedded_v2ray") if isinstance(profile.extra, dict) else None
        if embedded:
            print("it also carries an embedded V2Ray config (inject mode); open the file's other profile to check that")
        return 0

    notes: list[str] = []
    config = build_core_config(profile, local_port=args.port, notes=notes)
    for note in notes:
        print(f"  changed: {note}")

    problems = validate_config(config)
    if problems:
        print("the generated config would be rejected:")
        for problem in problems:
            print(f"  {problem}")
        return 3
    print("structure: ok, every routing rule has a matcher and a real outbound")

    if args.write:
        Path(args.write).write_text(json.dumps(config, indent=2), encoding="utf-8")
        print(f"wrote {args.write}")

    binary = args.xray or os.environ.get("TUNNELCONNECT_XRAY") or shutil.which("xray") or shutil.which("v2ray")
    if not binary:
        print("no xray or v2ray on PATH, so the core itself was not asked")
        return 0

    fd, temp_name = tempfile.mkstemp(prefix="tunnelconnect-check-", suffix=".json")
    os.close(fd)
    temp = Path(temp_name)
    temp.write_text(json.dumps(config), encoding="utf-8")
    test_args = ["run", "-test", "-c"] if "xray" in os.path.basename(binary) else ["-test", "-config"]
    try:
        run = subprocess.run([binary, *test_args, str(temp)],
                             capture_output=True, text=True, timeout=60, check=False)
    finally:
        temp.unlink(missing_ok=True)
    output = f"{run.stdout or ''}{run.stderr or ''}".strip()
    if run.returncode == 0:
        print(f"{os.path.basename(binary)}: configuration OK")
        return 0
    print(f"{os.path.basename(binary)} refused it (exit {run.returncode}):")
    for line in output.splitlines():
        print(f"  {line}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
