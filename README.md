# <img src="packaging/icons/dev.tunnelconnect.transparent.svg" width="32" height="32" alt="TunnelConnect icon"> TunnelConnect

TunnelConnect is a desktop client for importing tunnel configuration files and connecting through SSH payloads, local SOCKS/HTTP relays, or a V2Ray-family core. The window is built with Qt (PySide6) and runs on Linux and Windows.

The project bundles the local [`tunnelcodec`](src/tunnelcodec) library in the application distribution. 


## Requirements

TunnelConnect requires:

- Python 3.10 or newer (msgpack 1.2.3, which clears its advisories, requires 3.10)
- PySide6 6.5 or newer (installed with the package)
- Paramiko 5.0 or newer. Paramiko 5 dropped DSA keys, the SHA-1 key exchanges and `ssh-rsa` signatures, so an
  SSH endpoint that offers only those cannot be reached; the connector says so instead of failing obscurely.
- `cryptography` 50 or newer. It arrives through Paramiko and is pinned here as well, so a resolver cannot fall
  back to a build with a known advisory.
- `pycryptodome` and `msgpack` 1.2.3 or newer (installed automatically with the Python package)
- `xray` or `v2ray` on `PATH` for VMess, VLESS, and Trojan profiles when running from a source checkout
- `sing-box` on `PATH` for full-device TUN routing when running from a source checkout
- Linux full-device routing: `/dev/net/tun`, `nftables`, and the privileges the helper asks for at connect
- Windows full-device routing: Wintun, which ships beside the bundled `sing-box`
- `argon2-cffi` to open a locked `.ehi`; plain `.ehi` files need nothing extra. The release builds install it

## Installation

### From a wheel or source checkout

Install into a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install .
.venv/bin/tunnelconnect
```

With [uv](https://docs.astral.sh/uv/), `uv.lock` pins the exact set the audit cleared:

```bash
uv sync          # installs the locked, audited versions
uv audit         # re-checks them for known advisories
```

To open locked `.ehi` files from a source checkout:

```bash
.venv/bin/python -m pip install ".[ehi]"
```

Plain `.ehi` files open without it. The release builds carry it, so both kinds open there.

The installed wheel contains both `tunnelconnect` and `tunnelcodec`.

### Windows

Download `TunnelConnect-<version>-windows-x64-setup.exe` from the releases page
and run it. It installs the app, its cores and Wintun; nothing else is needed.
Windows asks for administrator rights once, at launch, for the elevated helper.

### AppImage

Build an AppImage from a checkout with:

```bash
./scripts/build-appimage.sh
```

The image is built on Ubuntu 22.04, the oldest release it runs on; newer ones are
fine. It also carries the X11 libraries Qt's xcb plugin links, so a desktop that
has none of them installed still starts it.

TunnelConnect uses full-device TUN routing by default, on Linux and on Windows.
The bundled `sing-box` runtime creates the tunnel device and routes system
traffic through the active tunnel:

- **Linux** needs `/dev/net/tun` and the network privileges the helper asks for
  at connect, and `nftables` for the kill switch.
- **Windows** uses Wintun, and the app asks for elevation at launch for the
  elevated helper. There is no nftables table there: while the tunnel is up the
  core's strict routing keeps traffic inside it and DNS is set on the tunnel
  adapter, and when the tunnel goes down the adapter goes with the core, so the
  machine returns to its normal connection instead of holding a route to a dead
  device. The app then reconnects by itself.

The application also creates a local SOCKS5 endpoint for health checks and
diagnostics; desktop proxy settings are not used as a substitute for TUN routing.

### What full-device mode does

On Linux, connecting installs an nftables kill switch **before** the interface
exists, then starts `sing-box` and only reports "Connected" once the TUN device
and the default route through it are both verified.

- **Kill switch.** `table inet tunnelconnect` denies all outbound traffic except
  loopback, the tunnel device, the connector's own server, DHCP, the system's
  own resolvers and the private LAN ranges. It is fail-closed: if it cannot be
  installed, the connection is refused instead of running unprotected.
- **LAN.** `10/8`, `172.16/12` and `192.168/16` are routed directly, so printers,
  NAS boxes and the router keep working while connected.
- **DNS.** Every port-53 packet that reaches the tunnel is answered by
  `sing-box`, which queries `https://1.1.1.1/dns-query` **through the tunnel**.
  No query leaves over the physical link.
- **IPv6.** The tunnel carries IPv4 only; IPv6 that is not tunnelled is dropped
  rather than allowed to leak, and IPv6 addresses are never handed out.
- **UDP.** UDP is tunnelled when the connector can carry it (V2Ray-family and
  relay profiles). SSH profiles carry UDP only when their config supplies a
  remote UDP helper command; otherwise UDP is rejected so applications fall back
  to TCP immediately instead of waiting on a dead association.

On Windows the same order applies - the adapter is up and the route through it
is verified before the tunnel is called ready - but the protection is different,
because Windows has no nftables. While the tunnel runs, the core's strict routing
keeps traffic inside it and refuses what it cannot route; DNS is set on the
tunnel adapter; and the adapter is created by the core and destroyed with it, so
a drop or a kill leaves no route pointing at a device that is gone. The machine
goes back to its normal connection and the app reconnects by itself, with the
same backoff, rather than staying offline.

On Linux, disconnecting stops the TUN first, confirms the device is gone, and
only then removes the kill switch and stops the connector. If the device cannot
be confirmed gone the rules stay in place on purpose.

The elevated helper is started through `pkexec` (polkit), which asks for the
password of an administrator account once per session, at the first connect.

TunnelConnect ships no polkit rule, on purpose. A rule can only match the path
of the program being elevated, and both paths this app uses are ones a rule
cannot safely name: from an AppImage the helper is the `.AppImage` file itself,
whose location the user chooses, and from a wheel or source install it is the
system Python with the helper module as an argument. A rule that allowed either
would let any local user run a program of their own as root.

If pkexec answers "authorisation was not granted", the account you are using is
not one polkit will elevate. Connect from an account in the `wheel` group (or
the distribution's equivalent). See `packaging/README.md` for the details.

If the application is killed with `SIGKILL` on Linux, `sing-box` still dies with
it, but the nftables table can outlive it and block networking until the next
start (which takes it over). To clear it by hand:

```bash
sudo nft delete table inet tunnelconnect
sudo rm -f /run/tunnelconnect/killswitch
```

The kill switch is not the only thing a crash can leave behind. The resolver is
written outside the app's own directory, so a crash can leave the machine with
DNS pointing somewhere it cannot reach. The app puts it back the next time it
starts. To do it without the window, or to undo everything the app has ever
changed on the machine:

```bash
tunnelconnect --recover                # put back what a crash left behind
tunnelconnect --uninstall --dry-run    # list every system change it would remove
tunnelconnect --uninstall              # remove them, and nothing of yours
```

`--recover` hands DNS back and removes the kill-switch table if it is ours. It
is idempotent: running it twice does nothing the second time. `--uninstall` also
removes the record of all of this and any boot job an earlier build installed;
your profiles and settings are left where they are.

Both need root for the two steps that touch the machine's own files - the
resolver and the firewall table - so run them with `sudo`. Without it they
report both as left to the elevated helper.

There is no boot-time job, on purpose: an AppImage is meant to be movable, and a
systemd unit naming a path you may have moved is worse than no unit. Nothing is
left behind that breaks a machine at boot. What a crash can leave is the kill
switch, and only until the next connect.

## Usage

Launch the graphical application with:

```bash
tunnelconnect
```

Use **Import file** to select a supported configuration, or paste a configuration or share link into the application. Select a discovered profile and connect.

A config can also be opened from outside the app: `tunnelconnect profile.tls` imports it. On Windows the installer registers the types the codec opens in every shape it has been shown (`.tls`, `.hc`, `.npvt`, `.dark`, `.darktunnel`, `.darkcloud`, `.slip`) as the default handler, so a double-click imports the file; the types it opens only in some shapes, or carries without a real file to prove them (`.npvs`, `.hat`, `.ha`, `.ehi`, `.nm`, `.soar`), are offered in **Open with** and never taken from another app; and `.npv4` and `.ssc`, which it cannot open, are not registered at all. Opening one while the window is hidden brings the window back instead of starting a second copy. Windows 10 and later keep a choice you made yourself over any of this; where another app owns a type, pick TunnelConnect once with **Open with** -> **Choose another app** -> **Always**.

The AppImage ships a desktop entry and a shared-mime-info definition for the same types, and it never claims them: nothing calls `xdg-mime default`, and TunnelConnect is not made the default handler for anything. The desktop offers it in **Open with** only once the image is integrated (for example with AppImageLauncher), or after extracting the image and running `update-mime-database` over its `usr/share/mime`. Where neither has happened, `tunnelconnect profile.tls` opens the file the same way.

### From a terminal

The same executable that opens the window also carries the codec's own command line, so a build can be asked what a config file holds without a Python install:

```bash
tunnelconnect decode profile.hc            # print the decoded config as JSON
tunnelconnect decode profile.hc --compact  # one line, for scripts
tunnelconnect formats                      # list what this build can read
tunnelconnect batch ./configs -r           # decode every config in a directory
```

`TunnelConnect.exe` on Windows and the AppImage on Linux work the same way: `TunnelConnect.exe decode profile.hc`, `./TunnelConnect-1.2.1-x86_64.AppImage formats`. A bare `tunnelconnect`, a config path, or any app option still opens the window, so double-clicking a file and `tunnelconnect profile.tls` behave exactly as before. On Windows the release executable is built without a console of its own: started from cmd or PowerShell it attaches to that window to print, and the shell does not wait for it, so use `start /wait` when a script needs the exit code.

TunnelConnect recognizes these codec formats:

| Format              | Typical inputs                                        |
| ------------------- | ----------------------------------------------------- |
| HTTP Custom         | `.hc` and compatible binary profiles                  |
| EHI / HTTP Injector | `.ehi` profiles, plain and locked                    |
| NPVT                | NPV Tunnel profiles such as `.npvt`                   |
| NPVS                | NPV Tunnel export containers (`.npvs`, `.npv4`)       |
| HAT                 | HA Tunnel Plus profiles such as `.hat`                |
| SLIP                | SlipNet profiles and links (`.slip`, `slipnet://`)    |
| Dark Tunnel         | Dark Tunnel files and supported `darktunnel://` links |
| TLS Tunnel          | TLS Tunnel exports such as `.tls`                     |
| Text imports        | V2Ray JSON exports and VMess/VLESS/Trojan links       |

An NPVS container can be locked. A passphrase-protected one asks for its passphrase when you import it, and a passphrase that does not open it says so instead of reading as a damaged file. One locked with an app-key table this build does not carry cannot be opened outside NPV Tunnel, and the legacy `.npv4` one-liners are recognised but not opened. Some older exports also carry a V2Ray profile without the protocol number that says which protocol it is; those decode but produce no profile, and the log says why.

These need a caveat, because the list above is about what the codec recognises, not about what has been proven against a real file from the app:
- HTTP Injector `.ehi` is implemented for plain and password-protected exports, but no real HTTP Injector export has opened yet. The ones found so far come from version 4.5.8, whose outer layer this build does not carry, and the working paths are checked against files this project builds itself.
- SSC is not in the list: the codec carries a decoder, but nothing has ever been decoded with it, so it is not claimed as supported.
- HA Tunnel Plus files in the app's newer v5 profile shape decrypt and then import nothing, because the v5 payload encoding is not known. Only `.hat` files holding an Xray or V2Ray configuration import today.
- HTTP Custom reads its binary envelopes and the two text shapes it has been shown: a header with a `[payload]` section, and an INI with `[connection]`, `[payload]` and `[ssh]`. A `.hc` that carries a payload but no server or login imports no profile, and says so.
- NetMod (`.nm`) is carried by the codec, but no real file from that app has been opened here, so it is offered in **Open with** and not claimed as supported. Soar (`soar://`) is decoded by the codec, but this app does not import it, so it is not registered at all.

Decoded profiles are normalized into connection profiles. A decoded configuration may contain more than one usable profile; review the selected host, port, protocol, and transport before connecting.

## Connection backends

- **SSH payload:** opens the configured SSH connection and starts the requested payload through Paramiko. Password, none, private-key, and SSH-agent authentication are supported when the decoded profile provides those fields.
- **SOCKS/HTTP relay:** connects to an existing local or remote proxy endpoint.
- **VMess/VLESS/Trojan:** generates a temporary core configuration and starts `xray` when available, falling back to `v2ray`.

The AppImage and the Windows installer bundle `xray`, `v2ray`, `sing-box` and
Wintun, so a packaged install needs nothing on `PATH`. Source and wheel installs
must provide the required runtime binaries themselves.

### DNS while connected

A resolver left on the LAN cannot work while the tunnel is up: those queries are
addressed to a private range, sing-box routes private ranges out of the physical
link, and they are dropped there - by the kill switch on Linux, by the core's
strict routing on Windows. While the tunnel is up the system resolver therefore
points at public resolvers (1.1.1.1, 9.9.9.9) that travel through the tunnel, and
sing-box answers port 53 from its own DNS module over DoH through the connector.
The core is also told to dial its server by address, so it never needs DNS of its
own.

The switch is made once, after the route is up and before the tunnel is called
ready. On Linux it is undone on disconnect and after a crash:

* systemd-resolved: DNS and the default DNS route are set on the tunnel link with
  `resolvectl`, and `resolvectl revert` hands it back. Nothing on disk is touched.
* plain `/etc/resolv.conf`: the file (or the symlink to it) is backed up under
  `/var/lib/tunnelconnect` and restored byte for byte. A crash leaves a state
  file there, and the next start restores before doing anything else.

On Windows the servers are set on the tunnel adapter itself with
`SetInterfaceDnsSettings`, and there is nothing to undo: the adapter is destroyed
with the core that created it.

If the resolver cannot be moved, the connect fails with that reason instead of
reporting a tunnel whose names do not resolve.

To check a profile offline, without connecting:

```bash
python3 scripts/xray_config_check.py "my profile.hc"          # add --write to keep the config
```

## Development

Create a development environment and install the project with its development tools:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev,ehi]"
```

Run the available checks:

```bash
.venv/bin/ruff check src
.venv/bin/python -m build --wheel
```

To move the release version, which is written in the app package and the codec
package, set both at once:

```bash
python3 scripts/bump-version.py 1.2.0
```

Everything else reads from those: the wheel metadata, the AppImage and installer
names, the Windows version resource and the About dialog.

## Making a release

A release is made by hand, with one command:

```bash
python3 scripts/release.py            # build, collect, draft the notes
python3 scripts/release.py --publish  # ...and create the GitHub release
```

It starts the build workflow on the current branch, waits for it, downloads both
artefacts into `release/<version>/` and drafts `release-notes.md` from the commits
since the last tag. It needs a GitHub token, from `GITHUB_TOKEN` or an existing
`gh auth login`. Nothing is published without `--publish`, and the notes are a
file you can edit first. `--skip-build` collects artefacts you already have, and
`--run-id` collects a build that is already running or finished.

## Security and limitations

- Configuration formats supported by `tunnelcodec` are reverse-engineered formats.
- A successful decode does not guarantee that a profile is safe or reachable.
- Review imported values before connecting and do not import untrusted files unless you understand the risks.
- TunnelConnect does not provide anonymity, bypass network policy, or guarantee protocol compatibility with every server.
- SSH profiles support ProxyJump-style chained transports, local TCP forwarding, remote/BIND TCP forwarding, and SOCKS5 UDP ASSOCIATE through an upstream SOCKS proxy.
- SSH itself has no native UDP forwarding channel. SSH UDP forwarding requires an explicitly configured remote helper command that accepts length-prefixed datagrams and returns length-prefixed datagrams; the helper is supplied through the profile's `udp_helper_command` metadata.
- External runtime behavior, server availability, DNS, TLS, and desktop proxy support remain environment-dependent.

## Credits

Two ideas here came from [SNI-Tunnel](https://github.com/belalhushelmy2-cmyk/SNI-Tunnel)
by Belal H Helmy, and are credited to him rather than to us:

- **DoH bootstrap for the server's name.** When the machine's resolver cannot
  answer for the server a profile names, the address is found over DoH on 443 and
  the name itself is left exactly as the config wrote it. See
  `tunnelconnect/doh_bootstrap.py`.
- **Certificate pinning for a decoy name.** A profile can ask for a permitted
  name the server's certificate does not cover; the certificate it trusts is then
  recorded for that profile as `pinnedPeerCertSha256`, or named with
  `verifyPeerCertByName`, instead of turning the certificate check off. See
  `pinnedPeerCertSha256` in `tunnelconnect/connectors/v2ray_core.py`.

The code is ours; the ideas are his.

## License

TunnelConnect is released under the [Apache License 2.0](LICENSE). That one
licence covers the whole project, including the bundled
[TunnelCodec](src/tunnelcodec/src/tunnelcodec) library, which is part of the
core and is not a separate work with its own terms.

## Contributing

Bug reports and focused pull requests are welcome.
Include the platform (Linux distribution and desktop environment, or Windows version), Python version, connection type, relevant application logs, and a minimal reproducible configuration with secrets removed. 
> Never submit private keys, passwords, tokens, or complete live tunnel profiles.
