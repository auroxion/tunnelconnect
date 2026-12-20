"""The update check: one quiet question to GitHub each time the app starts.

The policy this module implements, in the order it matters:

- One check per start, at most. No timers, no retries, no check while the
  tunnel is coming up.
- Nothing is downloaded until the person using the app says yes, and nothing is
  ever installed by this code. The worst case is a file in the Downloads folder.
- A release that publishes a SHA256SUMS file is verified against it, and a
  download that does not match is thrown away. A release with no checksums file
  falls back to the size the API declared, which is what older releases have.
- Failure is silence. No network, a rate limit, an answer that is not JSON, a
  release with no build for this platform: the app carries on as if the check
  had never run. A background check is not something anybody should have to
  manage.
- A version declined today is not offered again today, so "not now" means not
  now rather than at every launch.

Nothing here imports Qt, so it can be tested without a window.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Callable

from tunnelconnect import __version__

#: GitHub's "latest release" endpoint: drafts never appear, and a prerelease is
#: only returned when it is the newest, which :func:`parse_release` rejects.
LATEST_URL = "https://api.github.com/repos/auroxion/tunnelconnect/releases/latest"

#: The check has to be invisible, so it gives up quickly.
CHECK_TIMEOUT_SECONDS = 6.0
DOWNLOAD_TIMEOUT_SECONDS = 60.0

#: Refuse anything bigger than this: an update artefact is ~120 MB, and a
#: redirected download should not be able to fill the disk.
MAX_DOWNLOAD_BYTES = 400 * 1024 * 1024

#: Where a downloaded asset may come from. The URL is read from an API response,
#: which is outside content; it may point at GitHub's own hosts and nowhere else.
_ALLOWED_DOWNLOAD_HOSTS = ("github.com", "api.github.com", "objects.githubusercontent.com",
                           "github-releases.githubusercontent.com")

#: The release asset that carries the checksums, when a release publishes one.
CHECKSUMS_ASSET = "SHA256SUMS"

#: The setting that remembers a "not now". There is no off switch any more:
#: the check runs on every launch and the menu asks for one on demand.
SETTING_DECLINED = "update_declined"

_Opener = Callable[..., Any]


@dataclass(frozen=True)
class Release:
    """A newer stable release, with the build this platform would download."""

    version: str
    notes: str
    page_url: str
    asset_name: str
    asset_url: str
    asset_size: int
    #: Where the release's SHA256SUMS file is, or "" when it published none.
    checksums_url: str = ""

    def summary(self) -> str:
        return f"TunnelConnect {self.version} is available."


def _version_key(text: str) -> tuple[tuple[int, int, int], bool]:
    """A version as (three numbers, is-a-prerelease), for comparing two of them."""
    cleaned = str(text or "").strip().lstrip("vV")
    core, _, _suffix = cleaned.partition("+")
    core, has_suffix, _ = core.partition("-")
    numbers: list[int] = []
    for piece in core.split(".")[:3]:
        digits = re.match(r"\d+", piece)
        numbers.append(int(digits.group()) if digits else 0)
    while len(numbers) < 3:
        numbers.append(0)
    return (numbers[0], numbers[1], numbers[2]), bool(has_suffix)


def is_newer(candidate: str, current: str) -> bool:
    """Whether ``candidate`` is a later stable version than ``current``."""
    candidate_numbers, candidate_pre = _version_key(candidate)
    current_numbers, current_pre = _version_key(current)
    if candidate_numbers != current_numbers:
        return candidate_numbers > current_numbers
    # The same numbers: a release beats a prerelease of it, nothing else moves.
    return current_pre and not candidate_pre


def pick_asset(assets: list[dict[str, Any]], platform: str) -> dict[str, Any] | None:
    """The build for this platform, or None when the release has none.

    Windows ships an installer and Linux an AppImage; there is no macOS build,
    so a Mac gets the release page and nothing else.
    """
    candidates: list[dict[str, Any]] = []
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        if isinstance(asset.get("name"), str) and isinstance(asset.get("browser_download_url"), str):
            candidates.append(asset)
    if platform.startswith("win"):
        wanted = [asset for asset in candidates if asset["name"].lower().endswith("-windows-x64-setup.exe")]
        wanted += [asset for asset in candidates
                   if "windows" in asset["name"].lower() and asset["name"].lower().endswith(".exe")]
    elif platform.startswith("linux"):
        wanted = [asset for asset in candidates if asset["name"].lower().endswith(".appimage")]
    else:
        wanted = []
    return wanted[0] if wanted else None


def _safe_download_url(url: str) -> bool:
    """Only GitHub's own hosts, over https, and nothing with a query trick."""
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    return any(host == allowed or host.endswith("." + allowed) for allowed in _ALLOWED_DOWNLOAD_HOSTS)


def parse_release(payload: Any, platform: str) -> Release | None:
    """A :class:`Release` from GitHub's JSON, or None when it is not one for us."""
    if not isinstance(payload, dict):
        return None
    if payload.get("draft") or payload.get("prerelease"):
        return None
    tag = payload.get("tag_name")
    if not isinstance(tag, str) or not tag.strip():
        return None
    version = tag.strip().lstrip("vV")
    if not re.match(r"^\d+\.\d+", version):
        return None
    assets = payload.get("assets")
    asset = pick_asset(assets if isinstance(assets, list) else [], platform)
    if asset is None or not _safe_download_url(asset["browser_download_url"]):
        return None
    checksums_url = ""
    for candidate in assets if isinstance(assets, list) else []:
        if not isinstance(candidate, dict):
            continue
        if str(candidate.get("name", "")).strip().lower() == CHECKSUMS_ASSET.lower():
            url = candidate.get("browser_download_url")
            if isinstance(url, str) and _safe_download_url(url):
                checksums_url = url
            break
    notes = payload.get("body")
    page = payload.get("html_url")
    size = asset.get("size")
    return Release(
        version=version,
        notes=notes if isinstance(notes, str) else "",
        page_url=page if isinstance(page, str) else "",
        asset_name=asset["name"],
        asset_url=asset["browser_download_url"],
        asset_size=size if isinstance(size, int) and size > 0 else 0,
        checksums_url=checksums_url,
    )


def _fetch_json(url: str, timeout: float, opener: _Opener | None) -> Any:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"TunnelConnect/{__version__}",
        },
    )
    open_url = opener or urllib.request.urlopen
    with open_url(request, timeout=timeout) as response:
        return json.loads(response.read(2 * 1024 * 1024).decode("utf-8"))


def check(
    current_version: str = __version__,
    *,
    platform: str | None = None,
    timeout: float = CHECK_TIMEOUT_SECONDS,
    opener: _Opener | None = None,
) -> Release | None:
    """The newer stable release, or None. Never raises: a failed check is silence."""
    try:
        payload = _fetch_json(LATEST_URL, timeout, opener)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None
    except Exception:
        return None
    release = parse_release(payload, platform or sys.platform)
    if release is None or not is_newer(release.version, current_version):
        return None
    return release


@dataclass(frozen=True)
class CheckOutcome:
    """What a check found, and why it found nothing when that was the answer.

    :func:`check` throws the reason away, because a background check that fails
    should be silent. A check somebody asked for has to say which of the two
    happened: no newer version, or no answer from the server at all.
    """

    release: Release | None = None
    #: "" when the server answered, otherwise what went wrong, in one line.
    reason: str = ""


def _reason_for(exc: BaseException) -> str:
    text = str(exc).strip()
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def check_outcome(
    current_version: str = __version__,
    *,
    platform: str | None = None,
    timeout: float = CHECK_TIMEOUT_SECONDS,
    opener: _Opener | None = None,
) -> CheckOutcome:
    """Like :func:`check`, but says whether the answer was "none" or "no reply"."""
    try:
        payload = _fetch_json(LATEST_URL, timeout, opener)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return CheckOutcome(None, _reason_for(exc))
    except Exception as exc:  # a check may never take the window down
        return CheckOutcome(None, _reason_for(exc))
    release = parse_release(payload, platform or sys.platform)
    if release is None or not is_newer(release.version, current_version):
        return CheckOutcome()
    return CheckOutcome(release)


def declined_today(declined: Any, release: Release, today: date | None = None) -> bool:
    """Whether this version was already declined today."""
    if not isinstance(declined, dict):
        return False
    return (
        declined.get("version") == release.version
        and declined.get("date") == (today or date.today()).isoformat()
    )


def remember_declined(release: Release, today: date | None = None) -> dict[str, str]:
    return {"version": release.version, "date": (today or date.today()).isoformat()}


_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def parse_checksums(text: str) -> dict[str, str]:
    """Digests from a SHA256SUMS file, keyed by file name in lower case.

    The format is sha256sum's: a 64-character digest, whitespace, then the file
    name, with an optional "*" in front of the name for binary mode. Anything
    that is not that shape is ignored, so a file with a comment or a signature
    line in it still yields the digests it does carry.
    """
    digests: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest = parts[0].strip().lower()
        name = parts[1].strip().lstrip("*").strip()
        if _DIGEST_RE.match(digest) and name:
            digests[os.path.basename(name).lower()] = digest
    return digests


def fetch_checksums(url: str, timeout: float, opener: _Opener | None) -> dict[str, str]:
    """The release's published digests. Raises when it cannot be read."""
    request = urllib.request.Request(url, headers={"User-Agent": f"TunnelConnect/{__version__}"})
    open_url = opener or urllib.request.urlopen
    with open_url(request, timeout=timeout) as response:
        return parse_checksums(response.read(256 * 1024).decode("utf-8", errors="replace"))


def _sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(256 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(
    release: Release,
    directory: Path,
    *,
    timeout: float = DOWNLOAD_TIMEOUT_SECONDS,
    opener: _Opener | None = None,
) -> Path:
    """Save the release's build into ``directory`` and return where it landed.

    Raises:
        OSError: The download failed or the answer was not what it claimed.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    name = os.path.basename(release.asset_name) or "TunnelConnect-update"
    target = directory / name
    request = urllib.request.Request(
        release.asset_url, headers={"User-Agent": f"TunnelConnect/{__version__}"}
    )
    open_url = opener or urllib.request.urlopen
    written = 0
    with open_url(request, timeout=timeout) as response, open(target, "wb") as handle:
        while True:
            chunk = response.read(256 * 1024)
            if not chunk:
                break
            written += len(chunk)
            if written > MAX_DOWNLOAD_BYTES:
                handle.close()
                target.unlink(missing_ok=True)
                raise OSError("the download is larger than this app will accept")
            handle.write(chunk)
    if written == 0:
        target.unlink(missing_ok=True)
        raise OSError("the download was empty")
    if release.asset_size and written != release.asset_size:
        target.unlink(missing_ok=True)
        raise OSError("the download did not match the size the release declared")
    if release.checksums_url:
        # A published checksum is the real check; the size above only says the
        # transfer finished. When the release names this file, the file must
        # match it or it is thrown away rather than opened.
        try:
            digests = fetch_checksums(release.checksums_url, timeout, open_url)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            target.unlink(missing_ok=True)
            raise OSError("the release's checksums could not be read") from exc
        expected = digests.get(name.lower())
        if expected is None:
            target.unlink(missing_ok=True)
            raise OSError("the release publishes checksums but none for this file")
        if _sha256_of(target) != expected:
            target.unlink(missing_ok=True)
            raise OSError("the download did not match the checksum the release published")
    return target


def downloads_directory() -> Path:
    """Where a downloaded build goes: the user's Downloads folder, or home."""
    home = Path.home()
    for name in ("Downloads", "downloads"):
        candidate = home / name
        if candidate.is_dir():
            return candidate
    return home
