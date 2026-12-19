#!/usr/bin/env python3
"""Build, collect, checksum and note a TunnelConnect release, in one run.

    python3 scripts/release.py                  # build in CI, collect, checksum, note
    python3 scripts/release.py --publish        # ...and create the GitHub release
    python3 scripts/release.py --skip-build     # use artefacts already in --out

A Windows installer cannot be built on Linux, so the two artefacts are built by
the "Build" workflow on the hosts that can build them, and this script drives
that run, waits for it, downloads both artefacts, writes SHA256SUMS beside them
and drafts the release notes from the commits since the last tag. Nothing is
published unless --publish is given, and the notes are written to a file either
way so they can be edited before they are.

Only the standard library is used, and the token comes from GITHUB_TOKEN or from
an existing `gh auth login`, so the script runs the same on Linux and Windows.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
API = "https://api.github.com"
WORKFLOW = "release.yml"
ARTEFACTS = ("tunnelconnect-appimage", "tunnelconnect-windows-installer")
BUILD_TIMEOUT_SECONDS = 45 * 60
POLL_SECONDS = 15


def version_from_source() -> str:
    for line in (ROOT / "src" / "tunnelconnect" / "__init__.py").read_text(encoding="utf-8").splitlines():
        if line.startswith("__version__ = "):
            return line.split('"')[1]
    raise SystemExit("no __version__ line in src/tunnelconnect/__init__.py")


def repository() -> str:
    """owner/name, from the git remote the checkout came from."""
    try:
        url = subprocess.run(["git", "remote", "get-url", "origin"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "auroxion/tunnelconnect"
    if url.endswith(".git"):
        url = url[:-4]
    if url.startswith("git@"):
        return url.split(":", 1)[1]
    return urllib.parse.urlparse(url).path.lstrip("/")


def current_branch() -> str:
    result = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=ROOT,
                            capture_output=True, text=True, check=True)
    return result.stdout.strip()


def token() -> str:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        return token
    gh = shutil.which("gh")
    if gh:
        try:
            result = subprocess.run([gh, "auth", "token"], capture_output=True, text=True, check=True)
            if result.stdout.strip():
                return result.stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            pass
    raise SystemExit("no GitHub token: set GITHUB_TOKEN, or sign in with gh auth login")


def call(method: str, url: str, token_value: str, body: dict | None = None) -> tuple[int, bytes, dict]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token_value}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "tunnelconnect-release",
        **({"Content-Type": "application/json"} if data else {}),
    })
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, response.read(), dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers or {})


class _DropAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """Follow an artefact download without the token.

    The artefact zip is answered with a redirect to a signed storage URL. That
    URL is already authorised by its signature, and it rejects a request that
    carries GitHub's Authorization header as well, so the header goes on the
    first hop only.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001 - stdlib signature
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            for store in (new.headers, new.unredirected_hdrs):
                for key in [k for k in store if k.lower() == "authorization"]:
                    del store[key]
        return new


_DOWNLOADER = urllib.request.build_opener(_DropAuthOnRedirect)


def start_build(slug: str, branch: str, token_value: str) -> int:
    """Dispatch the build workflow and return the id of the run it started."""
    started = time.time()
    status, body, _ = call("POST", f"{API}/repos/{slug}/actions/workflows/{WORKFLOW}/dispatches",
                           token_value, {"ref": branch})
    if status not in (201, 204):
        raise SystemExit(f"could not start the build ({status}): {body.decode(errors='replace')[:300]}")
    print(f"started the build on {branch}; waiting for it")
    deadline = time.time() + 120
    while time.time() < deadline:
        time.sleep(5)
        status, body, _ = call("GET", f"{API}/repos/{slug}/actions/runs?branch={urllib.parse.quote(branch)}&per_page=5",
                               token_value)
        if status != 200:
            continue
        for run in json.loads(body).get("workflow_runs", []):
            created = run.get("created_at", "")
            if run.get("head_branch") == branch and created and run.get("event") == "workflow_dispatch":
                # The dispatch does not return the run id, so the newest dispatch
                # run on this branch that started after we asked is ours.
                if time.mktime(time.strptime(created, "%Y-%m-%dT%H:%M:%SZ")) >= started - 60:
                    return int(run["id"])
    raise SystemExit("the build did not appear in the runs list; check the Actions page")


def wait_for_build(slug: str, run_id: int, token_value: str) -> None:
    deadline = time.time() + BUILD_TIMEOUT_SECONDS
    last = ""
    while time.time() < deadline:
        status, body, _ = call("GET", f"{API}/repos/{slug}/actions/runs/{run_id}", token_value)
        if status == 200:
            run = json.loads(body)
            state = f"{run.get('status')} {run.get('conclusion') or ''}".strip()
            if state != last:
                print(f"  build {run_id}: {state}")
                last = state
            if run.get("status") == "completed":
                if run.get("conclusion") != "success":
                    raise SystemExit(f"the build failed ({run.get('conclusion')}); "
                                     f"see {run.get('html_url')}")
                return
        time.sleep(POLL_SECONDS)
    raise SystemExit("the build did not finish in time; check the Actions page")


def collect(slug: str, run_id: int, token_value: str, out: Path) -> list[Path]:
    """Download the run's artefacts into out/ and return the files that landed."""
    status, body, _ = call("GET", f"{API}/repos/{slug}/actions/runs/{run_id}/artifacts", token_value)
    if status != 200:
        raise SystemExit(f"could not list the artefacts ({status})")
    artifacts = {item["name"]: item for item in json.loads(body).get("artifacts", [])}
    missing = [name for name in ARTEFACTS if name not in artifacts]
    if missing:
        raise SystemExit(f"the build produced no artefact named {', '.join(missing)}")
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name in ARTEFACTS:
        request = urllib.request.Request(
            f"{API}/repos/{slug}/actions/artifacts/{artifacts[name]['id']}/zip",
            headers={"Authorization": f"Bearer {token_value}",
                     "Accept": "application/vnd.github+json",
                     "User-Agent": "tunnelconnect-release"},
        )
        try:
            with _DOWNLOADER.open(request, timeout=300) as response:
                blob = response.read()
        except urllib.error.HTTPError as exc:
            raise SystemExit(f"could not download {name} ({exc.code})") from exc
        archive = out / f"{name}.zip"
        archive.write_bytes(blob)
        with zipfile.ZipFile(archive) as bundle:
            for member in bundle.namelist():
                if member.endswith("/"):
                    continue
                target = out / Path(member).name
                with bundle.open(member) as source, open(target, "wb") as sink:
                    shutil.copyfileobj(source, sink)
                written.append(target)
        archive.unlink()
    return written


def write_checksums(files: list[Path]) -> Path:
    """A SHA256SUMS file in sha256sum's own format, beside the artefacts."""
    lines = []
    for path in sorted(files, key=lambda p: p.name):
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {path.name}")
    target = files[0].parent / "SHA256SUMS"
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def release_notes(version: str, files: list[Path]) -> str:
    """Notes drafted from the commits since the last tag, plus what was built."""
    try:
        last = subprocess.run(["git", "describe", "--tags", "--abbrev=0"], cwd=ROOT,
                              capture_output=True, text=True, check=True).stdout.strip()
        span = f"{last}..HEAD"
    except (OSError, subprocess.CalledProcessError):
        span = "HEAD"
    try:
        log = subprocess.run(["git", "log", "--no-merges", "--format=%s", span], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        log = ""
    subjects = [line.strip() for line in log.splitlines() if line.strip()]

    lines = [f"TunnelConnect {version}", ""]
    if subjects:
        lines.append("What changed:")
        lines += [f"- {subject}" for subject in subjects]
        lines.append("")
    lines.append("Files:")
    for path in sorted(files, key=lambda p: p.name):
        size = path.stat().st_size
        lines.append(f"- {path.name} ({size:,} bytes)")
    lines += [
        "",
        "Every file above is listed in SHA256SUMS beside it. The app checks a",
        "download against that file when the release publishes one.",
        "",
    ]
    return "\n".join(lines)


def publish(slug: str, version: str, files: list[Path], notes: str, token_value: str) -> str:
    """Create the release and upload its files. Returns the release's page URL."""
    tag = f"v{version}"
    status, body, _ = call("POST", f"{API}/repos/{slug}/releases", token_value, {
        "tag_name": tag,
        "name": f"TunnelConnect {version}",
        "body": notes,
        "draft": False,
        "prerelease": "-" in version,
    })
    if status != 201:
        raise SystemExit(f"could not create the release ({status}): {body.decode(errors='replace')[:300]}")
    release = json.loads(body)
    for path in files:
        upload = (f"https://uploads.github.com/repos/{slug}/releases/{release['id']}/assets"
                  f"?name={urllib.parse.quote(path.name)}")
        request = urllib.request.Request(upload, data=path.read_bytes(), method="POST", headers={
            "Authorization": f"Bearer {token_value}",
            "Content-Type": "application/octet-stream",
            "User-Agent": "tunnelconnect-release",
        })
        with urllib.request.urlopen(request, timeout=300) as response:
            if response.status not in (200, 201):
                raise SystemExit(f"could not upload {path.name} ({response.status})")
        print(f"  uploaded {path.name}")
    return release["html_url"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", default=None, help="defaults to the version in the package")
    parser.add_argument("--out", default=None, help="where the artefacts go (default release/<version>)")
    parser.add_argument("--skip-build", action="store_true",
                        help="do not run the build; use what is already in --out")
    parser.add_argument("--run-id", type=int, default=None,
                        help="use a build that is already running or finished, instead of starting one")
    parser.add_argument("--publish", action="store_true", help="create the GitHub release")
    args = parser.parse_args(argv)

    version = args.version or version_from_source()
    out = Path(args.out) if args.out else ROOT / "release" / version
    slug = repository()

    if args.skip_build:
        files = [p for p in sorted(out.glob("TunnelConnect-*")) if p.is_file()]
        if not files:
            raise SystemExit(f"no artefacts in {out}; run without --skip-build, or build them first")
    else:
        token_value = token()
        run_id = args.run_id or start_build(slug, current_branch(), token_value)
        wait_for_build(slug, run_id, token_value)
        files = collect(slug, run_id, token_value, out)

    checksums = write_checksums(files)
    notes = release_notes(version, files)
    notes_path = out / "release-notes.md"
    notes_path.write_text(notes, encoding="utf-8")

    print()
    print(notes)
    print(f"checksums: {checksums}")
    print(f"notes:     {notes_path}")

    if args.publish:
        url = publish(slug, version, [*files, checksums], notes, token())
        print(f"released: {url}")
    else:
        print()
        print("Nothing was published. To publish this exact set:")
        names = " ".join(str(p) for p in [*files, checksums])
        print(f"  gh release create v{version} {names} --title 'TunnelConnect {version}' --notes-file {notes_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
