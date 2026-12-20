# tunnelcodec

Decoder library and command line for the configuration files that proprietary
tunnel clients export. It reads the file, not the client: no app, no account and
no network access is involved.

## What it reads

| Format | Inputs |
| --- | --- |
| HTTP Custom | `.hc` and compatible binary profiles |
| HTTP Injector / EHI | `.ehi`, plain and locked |
| NPV Tunnel | `.npvt` and `.npvs` export containers, open or passphrase-protected; app-key locked ones only where this build carries the matching key tables |
| HA Tunnel Plus | `.hat`, `.ha` |
| SlipNet | `.slip`, `slipnet://` links |
| SSC | binary and hexadecimal `.ssc` profiles |
| Dark Tunnel | `.dark`, `.darkcloud`, `darktunnel://` links |
| TLS Tunnel | `.tls` |
| Soar | `soar://` links |

A format this build cannot open says why: a file saved with a password, an
envelope whose key set is not in this build, or a container that is not what its
extension claims. The legacy `.npv4` one-liners are the one exception: they are
recognised as NPV Tunnel and refused as not opened, rather than read. Nothing is
guessed at, and a decoder is never widened to cover a file it does not actually
understand.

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

tunnelcodec is part of TunnelConnect and is licensed under the Apache License,
Version 2.0, the same terms as the rest of the project. The package boundary is
kept so it can be published on its own later; that would not change its terms.
