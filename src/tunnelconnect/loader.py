"""Turns raw bytes or pasted text -- from a file, or from the clipboard --
into a list of :class:`~tunnelconnect.profile.ConnectionProfile`.

Two input paths converge here:

- A file opened via the file picker: try tunnelcodec's encrypted-format
  decoding first (covers .hc/.ehi/.npvt/.ssc/.dark and friends); if that
  format isn't recognized, fall back to treating the bytes as UTF-8 text
  (covers a .json V2Ray export or a .txt file of share links).
- Text pasted from the clipboard: almost always a share link or JSON, but
  it's also valid input to tunnelcodec itself (a ``darktunnel://`` share
  string, or a bare SSC hex blob), so the same two-stage attempt applies.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from tunnelcodec.exceptions import TunnelCodecError

import tunnelcodec
from tunnelconnect import storage
from tunnelconnect.exceptions import PassphraseRejected, PassphraseRequired, ProfileError
from tunnelconnect.profile import ConnectionProfile, build_profiles, build_profiles_from_text


@dataclass
class LoadResult:
    """What came out of loading a config, for the UI to report and use.

    Attributes:
        profiles: The usable connection profiles found.
        source_label: Short human-readable description of where they came
            from (format label, or "pasted text" / "imported JSON").
        warnings: Non-fatal notes to surface in the log panel.
    """

    profiles: list[ConnectionProfile]
    source_label: str
    warnings: tuple[str, ...] = ()


def _too_deep() -> ProfileError:
    """What a file nested past the parser's limit is told: not a config."""
    return ProfileError(
        "This file is nested too deeply to be a config. Nothing in it was imported."
    )


def load_from_bytes(
    data: bytes, *, filename: str | None = None, passphrase: str | None = None
) -> LoadResult:
    """Load profiles from file bytes, trying encrypted-config decoding first.

    Args:
        data: The file's bytes.
        filename: The name it arrived under, for extension-based detection.
        passphrase: The passphrase for a locked container. Without one, a
            locked file raises :class:`PassphraseRequired` so the caller can
            ask for it and call again; with a wrong one it raises
            :class:`PassphraseRejected`.

    Raises:
        PassphraseRequired: The config is locked and no passphrase was given.
        PassphraseRejected: The passphrase did not open the config.
        ProfileError: Neither tunnelcodec nor the plain-text importer could
            make sense of the input.
    """
    if not data:
        raise ProfileError("The file is empty.")

    decode_error: Exception | None = None
    try:
        if passphrase is None:
            decoded = tunnelcodec.decode(data, filename=filename)
        else:
            decoded = tunnelcodec.decode_with_passphrase(data, passphrase, filename=filename)
    except tunnelcodec.PassphraseRequired as exc:
        # Not a dead end: the file is fine, it is just locked.
        raise PassphraseRequired(str(exc)) from exc
    except tunnelcodec.WrongPassphrase as exc:
        raise PassphraseRejected(str(exc)) from exc
    except TunnelCodecError as exc:
        decode_error = exc
    else:
        profiles = build_profiles(decoded)
        notes = list(decoded.warnings)
        for profile in profiles:
            unmapped = (profile.extra or {}).get("unmapped_fields") or {}
            if unmapped:
                # Say what the file asked for that the connector cannot act on,
                # so nothing in a decoded config is quietly lost.
                notes.append("Kept but not used by the connector: " + ", ".join(sorted(unmapped)) + ".")
        return LoadResult(
            profiles=profiles, source_label=decoded.format_label, warnings=tuple(notes)
        )

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ProfileError(
            f"Could not decrypt this as a known tunnel config ({decode_error}), "
            "and it isn't valid UTF-8 text either."
        ) from decode_error

    # A bundle the profile manager exported carries its own marker; it is the
    # app's own shape, not a share link, and it round-trips what it holds.
    try:
        bundle = json.loads(text)
    except (ValueError, RecursionError):
        bundle = None
    if isinstance(bundle, dict):
        restored = storage.profiles_from_bundle(bundle)
        if restored:
            return LoadResult(profiles=restored, source_label="TunnelConnect profile bundle")

    try:
        profiles = build_profiles_from_text(text)
    except ProfileError as text_error:
        raise ProfileError(
            f"Could not decrypt this as a known tunnel config ({decode_error}), "
            f"and it isn't a recognizable share link or JSON either ({text_error})."
        ) from text_error
    except RecursionError:
        raise _too_deep() from None

    return LoadResult(profiles=profiles, source_label="imported text/JSON")


def load_from_text(text: str) -> LoadResult:
    """Load profiles from pasted clipboard text.

    Tries tunnelcodec first (covers pasted ``darktunnel://`` links and
    similar text-native formats), then falls back to share-link/JSON
    parsing.

    Raises:
        ProfileError: Nothing recognizable was found in the text.
    """
    stripped = text.strip()
    if not stripped:
        raise ProfileError("The clipboard is empty (or contains no text).")

    try:
        decoded = tunnelcodec.decode(stripped.encode("utf-8"))
    except TunnelCodecError:
        pass
    else:
        profiles = build_profiles(decoded)
        return LoadResult(profiles=profiles, source_label=decoded.format_label, warnings=decoded.warnings)

    try:
        profiles = build_profiles_from_text(stripped)
    except RecursionError:
        raise _too_deep() from None
    return LoadResult(profiles=profiles, source_label="pasted text")
