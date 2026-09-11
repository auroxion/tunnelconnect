# <img src="packaging/icons/dev.tunnelconnect.transparent.svg" width="32" height="32" alt="TunnelConnect icon"> TunnelConnect

TunnelConnect is a Linux desktop client for importing tunnel configuration files and connecting through SSH payloads, local SOCKS/HTTP relays, or a V2Ray-family core. It is built with GTK4 and libadwaita.

The project bundles the local [`tunnelcodec`](src/tunnelcodec) library in the application distribution. 


## Requirements

TunnelConnect currently targets Linux and requires:

- Python 3.9 or newer
- GTK 4
- libadwaita 1
- PyGObject 3.46 or newer
- Paramiko 3.4 or newer
- `pycryptodome` and `msgpack` (installed automatically with the Python package)

The following are optional, depending on the connection type:

- `xray` or `v2ray` on `PATH` for VMess, VLESS, and Trojan profiles when running outside the AppImage
- `sing-box` and `/dev/net/tun` for full-device Linux VPN routing when running outside the AppImage
- `ayatana-appindicator` for tray support on desktop environments that provide it
- `argon2-cffi` for EHI profiles

## Installation

### From a wheel or source checkout

Install the system GTK dependencies with your distribution's package manager, then install the application in a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install .
.venv/bin/tunnelconnect
```

To enable EHI support:

```bash
.venv/bin/python -m pip install ".[ehi]"
```

The installed wheel contains both `tunnelconnect` and `tunnelcodec`.

### Arch Linux package

The repository includes an AUR package definition in [`packaging/aur`](packaging/aur). It packages the bundled codec and declares its runtime libraries directly, so `python-tunnelcodec` is not required.

```bash
makepkg -si -D packaging/aur
```

Install `xray` or `v2ray` separately when using VMess, VLESS, or Trojan profiles.

### AppImage

Build an AppImage from a checkout with:

```bash
./scripts/build-appimage.sh
```

The AppImage build bundles the Python application, codec, Paramiko SSH support,
EHI support, both `xray` and `v2ray` runtimes, and the GTK4/libadwaita native
libraries and typelibs found on the build host. It requires a Linux build host
with GTK4, libadwaita, `linuxdeploy`, `curl`, and `unzip` installed. The build
host's GTK/libadwaita versions are the ones shipped in the resulting image.

TunnelConnect uses full-device TUN routing by default. The bundled `sing-box`
runtime creates a Linux TUN interface and routes system traffic through the
active tunnel. This requires `/dev/net/tun` and the appropriate network
privileges, and is currently Linux-only. The application also creates a local
SOCKS5 endpoint for health checks and diagnostics; desktop proxy settings are
not used as a substitute for TUN routing.

## Usage

Launch the graphical application with:

```bash
tunnelconnect
```

Use **Import file** to select a supported configuration, or paste a configuration or share link into the application. Select a discovered profile, choose the desired local proxy mode, and connect.

TunnelConnect recognizes these codec formats:

| Format | Typical inputs |
| --- | --- |
| HTTP Custom | `.hc` and compatible binary profiles |
| EHI / HTTP Injector | `.ehi` profiles when EHI support is installed |
| NPVT | NPV Tunnel profiles such as `.npvt` |
| SSC | SSC binary or hexadecimal profiles |
| Dark Tunnel | Dark Tunnel files and supported `darktunnel://` links |
| Text imports | V2Ray JSON exports and VMess/VLESS/Trojan links |

Decoded profiles are normalized into connection profiles. A decoded configuration may contain more than one usable profile; review the selected host, port, protocol, and transport before connecting.

## Connection backends

- **SSH payload:** opens the configured SSH connection and starts the requested payload through Paramiko. Password, none, private-key, and SSH-agent authentication are supported when the decoded profile provides those fields.
- **SOCKS/HTTP relay:** connects to an existing local or remote proxy endpoint.
- **VMess/VLESS/Trojan:** generates a temporary core configuration and starts `xray` when available, falling back to `v2ray`.

The AppImage bundles `xray`, `v2ray`, and `sing-box`. Source and wheel installs
must provide the required runtime binaries on `PATH`.

## Development

Create a development environment and install the project with its development tools:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev,ehi]"
```

Run the available checks:

```bash
.venv/bin/python -m pytest
.venv/bin/ruff check src
.venv/bin/python -m build --wheel
```

## Security and limitations

- Configuration formats supported by `tunnelcodec` are reverse-engineered formats.
- A successful decode does not guarantee that a profile is safe or reachable.
- Review imported values before connecting and do not import untrusted files unless you understand the risks.
- TunnelConnect does not provide anonymity, bypass network policy, or guarantee protocol compatibility with every server.
- SSH profiles support ProxyJump-style chained transports, local TCP forwarding, remote/BIND TCP forwarding, and SOCKS5 UDP ASSOCIATE through an upstream SOCKS proxy.
- SSH itself has no native UDP forwarding channel. SSH UDP forwarding requires an explicitly configured remote helper command that accepts length-prefixed datagrams and returns length-prefixed datagrams; the helper is supplied through the profile's `udp_helper_command` metadata.
- External runtime behavior, server availability, DNS, TLS, and desktop proxy support remain environment-dependent.

## License

TunnelConnect is released under the [Apache License 2.0](LICENSE), while [TunnelCodec](src/tunnelcodec/src/tunnelcodec) has a different licence which is GNU-GPL 3.0.

## Contributing

Bug reports and focused pull requests are welcome.
Include the Linux distribution, desktop environment, Python version, connection type, relevant application logs, and a minimal reproducible configuration with secrets removed. 
> Never submit private keys, passwords, tokens, or complete live tunnel profiles.