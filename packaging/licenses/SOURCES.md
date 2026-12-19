# Where the bundled third-party code comes from

A release carries four pieces of software that are not ours. Each keeps its own
licence, and each licence text is beside this file in the release (in the app's
`licenses/` folder, and readable from the About box).

| Component | File in a release | Licence | Where it comes from |
| --- | --- | --- | --- |
| xray | `xray`, `xray.exe` | Mozilla Public License 2.0 | <https://github.com/XTLS/Xray-core> |
| sing-box | `sing-box`, `sing-box.exe` | GNU GPL 3.0 or later, plus a name clause | <https://github.com/SagerNet/sing-box> |
| Wintun | `wintun.dll` (Windows only) | Prebuilt Binaries License | <https://www.wintun.net/> |
| Cronet | `libcronet.so`, `libcronet.dll` | BSD 3-Clause (Chromium) | <https://chromium.googlesource.com/chromium/src/> |

The exact versions, the archive each came from, and the SHA-256 of every file
are pinned in `packaging/cores.json`, and each release's `SHA256SUMS` covers the
artefacts themselves.

## Source for the GPL and MPL parts

sing-box is licensed under the GNU GPL, version 3 or later. Its Corresponding
Source is the upstream release this build pins, at the tag named in
`packaging/cores.json`:

    https://github.com/SagerNet/sing-box/tree/v1.14.9

The binaries in a release are the upstream release binaries, unmodified. Nothing
in this repository patches, rebuilds or relinks them.

xray is licensed under the Mozilla Public License 2.0, which asks for the source
of the MPL-covered files to be available. It is the same upstream release,
unmodified:

    https://github.com/XTLS/Xray-core/tree/v26.11.9

## Written offer

For any release of TunnelConnect that carries sing-box or xray, the
Corresponding Source of those components is available from the URLs above, and
on request for at least three years from the date of that release, on a durable
medium, for no more than the cost of physically performing the distribution.
Requests go to the address on the repository's page.

## Wintun

`wintun.dll` is redistributed unmodified, together with the sing-box build that
uses it through the Wintun API, which is what its licence permits. It is not
offered separately, and its notice is not altered.
