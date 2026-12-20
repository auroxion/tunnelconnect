# Packaging

Two artefacts come out of one tree, both from `.github/workflows/release.yml`.
That workflow only builds; a release is made by hand with
`scripts/release.py`, which runs it, collects both artefacts, writes `SHA256SUMS`
and drafts the notes. It has no tag trigger and publishes nothing itself:

| Artefact | Shape | Runs on a machine with |
| --- | --- | --- |
| `TunnelConnect-<version>-windows-x64-setup.exe` | installer (Inno Setup) around the folder `TunnelConnect.exe`, `TunnelConnectHelper.exe`, `_internal/`, `cores/` | no Python, no Qt, no cores installed |
| `TunnelConnect-<version>-x86_64.AppImage` | one file | no Python, no Qt, no cores installed |

Both carry the Python interpreter, PySide6 and its Qt plugins, the Python
packages from `uv.lock`, and the two core binaries. Nothing is fetched at first
run.

## What is inside, and where it comes from

- **Python packages**: `uv sync --frozen --group build`, so the versions are the
  ones in `uv.lock` and the interpreter is the lockfile floor, 3.10.
- **Cores**: `packaging/cores.json` pins xray and sing-box by release, archive
  hash and per-file hash. `scripts/fetch-cores.py` downloads, verifies and lays
  them out in `vendor/cores/<platform>/` with a `MANIFEST.txt` recording each
  file's source URL. `--check-only` re-verifies without fetching.
- **Qt plugins**: collected by PyInstaller from the PySide6 wheel.
- **`wintun.dll`**: ships inside the Xray Windows archive and is placed beside
  `sing-box.exe`, which is where sing-box looks for it.
- **Licences**: `packaging/licenses/` holds the texts that belong to this tree
  (the full GPL-3.0, Chromium's notice, and `SOURCES.md` with the written offer
  and the source of each component). `cores.json` lists, per platform, the
  licence file each archive carries and its hash, so `fetch-cores.py` extracts
  and verifies those from the same archive as the binary. The build assembles
  all of them into a `licenses/` folder beside the executable, the AppImage puts
  them in `usr/share/licenses/tunnelconnect/`, and the installer installs them
  with the app. The About screen opens the same folder, so the texts are
  readable without leaving the app.

The cores are copied next to the executable as `cores/`, and
`tunnelconnect.bundled` puts that folder first on `PATH` at start, in the window
and in the privileged helper (which starts with a fresh environment). A host
that already has a different `sing-box` keeps it; this build uses its own.

## Build locally

    # Linux, AppImage
    scripts/build-appimage.sh

    # Windows, portable folder + zip (PowerShell, from the repo root)
    powershell -ExecutionPolicy Bypass -File scripts\build-windows.ps1

Both are the same steps CI runs: `uv sync --frozen --group build --no-editable`,
fetch cores, PyInstaller with `packaging/pyinstaller/tunnelconnect.spec`, then
`--selftest` on the result and the wrapper (AppImage or zip).

`TunnelConnect --selftest` prints the interpreter, Qt version and the exact core
binaries the build would use, and exits non-zero if either is missing. CI runs
it on every artefact, so a bundle that forgot a core fails the build instead of
failing on the user's machine.

## What stays on the host

A portable app cannot carry these, and the connect failure line names whichever
is missing:

- Linux: `nft` (nftables), `ip` (iproute2), `pkexec` (polkit) for the elevated
  helper, and a `systemd-resolved` or `/etc/resolv.conf` the resolver move can
  write to.
- Windows: administrator rights for the helper (UAC prompts once, at start).

## Polkit / pkexec on Linux

The elevated helper is started through `pkexec` (polkit), which prompts for the
password of an administrator account once per session, at the first connect.

There is no polkit rule to install. An earlier revision of this repository
shipped one, and it was wrong: a rule sees only the path of the program being
elevated, and this app starts the helper either from the `.AppImage` file, whose
path the user controls, or from the system Python with the helper module as an
argument. A rule that allowed either path would let any local user run a program
of their own choosing as root, with no password. The rule has been removed
rather than narrowed, because there is no path it could safely name.

If pkexec answers "authorisation was not granted", the account you are using is
not one polkit will elevate. Use an account in the `wheel` group (or the
distribution's equivalent).

## Signing

Not done yet: the Windows executables are unsigned, so SmartScreen will warn on
first run. Adding a certificate means a secret in the repository, which the
build deliberately does not need today.
