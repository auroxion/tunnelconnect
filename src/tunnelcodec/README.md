# tunnelcodec

Decoder library and command line for the configuration files that proprietary
tunnel clients export. It reads the file, not the client: no app, no account and
no network access is involved.

## What it reads

| Format | Inputs |
| --- | --- |
| HTTP Custom | `.hc` and compatible binary profiles |
| HTTP Injector / EHI | `.ehi`, plain and locked |
| NPV Tunnel | `.npvt`, and the `.npvs` / `.npv4` export containers |
| HA Tunnel Plus | `.hat`, `.ha` |
| SlipNet | `.slip`, `slipnet://` links |
| SSC | binary and hexadecimal `.ssc` profiles |
| Dark Tunnel | `.dark`, `.darkcloud`, `darktunnel://` links |
| TLS Tunnel | `.tls` |
| Soar | `soar://` links |

A format this build cannot open says why: a file saved with a password, an
envelope whose key set is not in this build, or a container that is not what its
extension claims. Nothing is guessed at, and a decoder is never widened to cover
a file it does not actually understand.

## Python

```python
from tunnelcodec import decode_file

decoded = decode_file("profile.hc")
print(decoded.format_id)
print(decoded.data)
```

`decode_file` raises `tunnelcodec.exceptions.DecodingError` when a file is not
readable, with the format named and the reason in the message.

## Command line

```bash
tunnelcodec decode profile.hc            # the decoded config as JSON
tunnelcodec decode profile.hc --compact  # one line, for scripts
tunnelcodec formats                      # what this build can read
tunnelcodec batch ./configs -r           # every config in a directory
```

## Requirements

Python 3.10 or newer, `pycryptodome` and `msgpack`. A locked `.ehi` also needs
`argon2-cffi`:

```bash
pip install "tunnelcodec[ehi]"
```

## Licence

tunnelcodec is licensed under the GNU General Public License, version 3 or
later. It is bundled inside TunnelConnect, whose own code is Apache-2.0; the
combined work is GPL-3.0-or-later.
