"""Manual profile creation: a mode-selection window plus pure profile builders.

The builder functions at the top are deliberately GTK-free so they can be
unit-tested without a display; the widget code below only collects strings
and delegates. Two input styles are supported, mirroring the import path:

- Form mode: one page per connection kind (SSH payload injection, VMess,
  VLESS, Trojan, SOCKS5, HTTP proxy) with only the fields that kind needs.
- JSON mode: a raw editor for people who prefer vmess://-style links,
  outbound JSON, or a full V2Ray/Xray client config -- parsed by the same
  :func:`tunnelconnect.profile.build_profiles_from_text` used for imports.
"""

from __future__ import annotations

import json
from typing import Any, ClassVar

from tunnelconnect.profile import ConnectionKind, ConnectionProfile, build_profiles_from_text

MODE_SSH = "ssh"
MODE_VMESS = "vmess"
MODE_VLESS = "vless"
MODE_TROJAN = "trojan"
MODE_SOCKS = "socks"
MODE_HTTP = "http"
MODE_V2RAY_JSON = "v2ray_json"

#: (id, label) pairs shown in the mode list, in display order.
MODES: tuple[tuple[str, str], ...] = (
    (MODE_SSH, "SSH / payload injection"),
    (MODE_VMESS, "VMess"),
    (MODE_VLESS, "VLESS"),
    (MODE_TROJAN, "Trojan"),
    (MODE_SOCKS, "SOCKS5 proxy"),
    (MODE_HTTP, "HTTP proxy"),
    (MODE_V2RAY_JSON, "V2Ray JSON / share links"),
)

_TRANSPORTS = ("tcp", "ws", "grpc")
_VMESS_CIPHERS = ("auto", "aes-128-gcm", "chacha20-poly1305", "none")

_SOURCE_FORMAT = "manual"


class CreatorError(Exception):
    """Raised when the entered values cannot form a usable profile."""


def _clean(value: str | None) -> str:
    return (value or "").strip()


def _port(value: str | None, field: str) -> int:
    text = _clean(value)
    if not text.isdigit():
        raise CreatorError(f"{field} must be a number between 1 and 65535")
    port = int(text)
    if not 1 <= port <= 65535:
        raise CreatorError(f"{field} must be a number between 1 and 65535")
    return port


def _split_via(value: str | None) -> tuple[str, int]:
    """Parse the optional "connect via host:port" field. Empty means direct."""
    text = _clean(value)
    if not text:
        return "", 0
    host, _, port_text = text.rpartition(":")
    if not host or not port_text.isdigit():
        raise CreatorError('"Connect via" must look like host:port (e.g. front.example:80)')
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise CreatorError('"Connect via" port must be between 1 and 65535')
    return host, port


def build_ssh_profile(
    *,
    name: str = "",
    ssh_host: str = "",
    ssh_port: str = "",
    username: str = "",
    password: str | None = None,
    connect_via: str = "",
    payload: str = "",
    private_key: str = "",
) -> ConnectionProfile:
    """SSH connection, optionally through a payload-injection front host."""
    host = _clean(ssh_host)
    if not host:
        raise CreatorError("SSH server host is required")
    port = _port(ssh_port or "22", "SSH server port")
    via_host, via_port = _split_via(connect_via)
    if bool(via_host) != bool(via_port):
        raise CreatorError('"Connect via" needs both a host and a port')
    return ConnectionProfile(
        name=_clean(name) or f"{host}:{port} (ssh)",
        kind=ConnectionKind.SSH_PAYLOAD,
        source_format=_SOURCE_FORMAT,
        connect_host=via_host or host,
        connect_port=via_port or port,
        payload=_clean(payload),
        username=_clean(username) or "guest",
        password=_clean(password) or None,
        private_key=_clean(private_key),
        ssh_host=host,
        ssh_port=port,
        raw={},
        extra={"created": "manual"},
    )


def build_proxy_family_profile(
    kind: str,
    *,
    name: str = "",
    host: str = "",
    port: str = "",
    credential: str = "",
    password: str = "",
    alter_id: str = "0",
    security: str = "auto",
    network: str = "tcp",
    path: str = "",
    host_header: str = "",
    tls: bool = False,
    sni: str = "",
) -> ConnectionProfile:
    """VMess/VLESS/Trojan/SOCKS/HTTP profiles from shared form fields."""
    kind_map = {
        MODE_VMESS: ConnectionKind.VMESS,
        MODE_VLESS: ConnectionKind.VLESS,
        MODE_TROJAN: ConnectionKind.TROJAN,
        MODE_SOCKS: ConnectionKind.SOCKS_PROXY,
        MODE_HTTP: ConnectionKind.HTTP_PROXY,
    }
    connection_kind = kind_map[kind]
    address = _clean(host)
    if not address:
        raise CreatorError("Server host is required")
    port_number = _port(port, "Server port")

    if connection_kind in {ConnectionKind.SOCKS_PROXY, ConnectionKind.HTTP_PROXY}:
        return ConnectionProfile(
            name=_clean(name) or f"{address}:{port_number} ({kind})",
            kind=connection_kind,
            source_format=_SOURCE_FORMAT,
            connect_host=address,
            connect_port=port_number,
            proxy_username=_clean(credential),
            proxy_password=_clean(password),
            raw={},
            extra={"created": "manual"},
        )

    identity = _clean(credential)
    if connection_kind in {ConnectionKind.VMESS, ConnectionKind.VLESS} and not identity:
        label = "UUID" if connection_kind is ConnectionKind.VLESS else "User ID"
        raise CreatorError(f"{label} is required")
    if connection_kind is ConnectionKind.TROJAN and not identity:
        raise CreatorError("Password is required")

    profile = ConnectionProfile(
        name=_clean(name) or f"{address}:{port_number} ({kind})",
        kind=connection_kind,
        source_format=_SOURCE_FORMAT,
        connect_host=address,
        connect_port=port_number,
        network=_clean(network) or "tcp",
        path=_clean(path),
        host_header=_clean(host_header),
        tls=bool(tls),
        sni=_clean(sni),
        raw={},
        extra={"created": "manual"},
    )
    if connection_kind is ConnectionKind.TROJAN:
        profile.password_trojan = identity
    else:
        profile.uuid = identity
    if connection_kind is ConnectionKind.VMESS:
        profile.alter_id = _port(alter_id or "0", "AlterId")
        profile.security = _clean(security) or "auto"
    elif connection_kind is ConnectionKind.VLESS:
        profile.security = "none"
    return profile


def build_profile_for_mode(mode: str, fields: dict[str, Any]) -> ConnectionProfile:
    """Dispatch a mode's collected form ``fields`` to the right builder.

    Form keys are ``<mode>-prefixed`` (``ssh_host``, ``vless_port``, ...) so
    every mode's widgets can coexist on one page; ``name`` is shared.
    """
    if mode == MODE_SSH:
        return build_ssh_profile(
            name=fields.get("name", ""),
            ssh_host=fields.get("ssh_host", ""),
            ssh_port=fields.get("ssh_port", ""),
            username=fields.get("ssh_username", ""),
            password=fields.get("ssh_password", ""),
            connect_via=fields.get("ssh_via", ""),
            payload=fields.get("ssh_payload", ""),
        )
    if mode in {MODE_VMESS, MODE_VLESS, MODE_TROJAN, MODE_SOCKS, MODE_HTTP}:
        prefix = mode
        return build_proxy_family_profile(
            mode,
            name=fields.get("name", ""),
            host=fields.get(f"{prefix}_host", ""),
            port=fields.get(f"{prefix}_port", ""),
            credential=fields.get(f"{prefix}_credential", ""),
            password=fields.get(f"{prefix}_password", ""),
            alter_id=fields.get(f"{prefix}_alter_id", "0"),
            security=fields.get(f"{prefix}_security", "auto"),
            network=fields.get(f"{prefix}_network", "tcp"),
            path=fields.get(f"{prefix}_path", ""),
            host_header=fields.get(f"{prefix}_host_header", ""),
            tls=bool(fields.get(f"{prefix}_tls", False)),
            sni=fields.get(f"{prefix}_sni", ""),
        )
    raise CreatorError(f"Unknown connection mode: {mode}")


def parse_v2ray_json(text: str) -> list[ConnectionProfile]:
    """Parse the JSON editor's content into profiles.

    Delegates to the import-path parser so anything loadable from a file or
    the clipboard also works here; the only difference is the error type.
    """
    from tunnelconnect.exceptions import ProfileError

    if not _clean(text):
        raise CreatorError("The JSON editor is empty")
    try:
        return build_profiles_from_text(_clean(text))
    except ProfileError as exc:
        raise CreatorError(str(exc)) from exc


# ---------------------------------------------------------------------------
# GTK layer: the mode-selection window with forms and a JSON editor page.
# ---------------------------------------------------------------------------


def _build_creator_window_class() -> type:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, GObject, Gtk

    class ConfigCreatorWindow(Adw.Window):
        """Modal "new config" sheet. Emits ``created`` on success; the
        resulting profiles are available via :meth:`take_profiles`."""

        __gsignals__: ClassVar[dict[str, object]] = {
            "created": (GObject.SignalFlags.RUN_FIRST, None, ()),
        }

        def __init__(self, transient_for: Gtk.Window | None = None) -> None:
            super().__init__(transient_for=transient_for)
            self.set_title("New Config")
            self.set_default_size(560, 540)
            self.set_modal(True)

            self._profiles: list[ConnectionProfile] = []
            self._mode_checks: dict[str, Gtk.CheckButton] = {}
            self._groups: dict[str, Adw.PreferencesGroup] = {}
            self._rows: dict[str, Any] = {}

            toolbar = Adw.ToolbarView()
            header = Adw.HeaderBar()
            header.set_title_widget(Adw.WindowTitle(title="New Config"))

            cancel = Gtk.Button(label="Cancel")
            cancel.connect("clicked", lambda *_args: self.destroy())
            header.pack_start(cancel)

            save = Gtk.Button(label="Save Config")
            save.add_css_class("suggested-action")
            save.connect("clicked", self._on_save)
            header.pack_end(save)
            toolbar.add_top_bar(header)

            self._stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
            self._stack.add_named(self._build_mode_page(), "modes")
            self._stack.add_named(self._build_json_page(), "json")
            toolbar.set_content(self._stack)

            self._toast_overlay = Adw.ToastOverlay(child=toolbar)
            self.set_content(self._toast_overlay)
            self._sync_mode()

        # -- widget helpers --------------------------------------------------

        def _entry_row(self, title: str, key: str, *, password: bool = False) -> Adw.EntryRow:
            row = Adw.PasswordEntryRow(title=title) if password else Adw.EntryRow(title=title)
            self._rows[key] = row
            return row

        def _switch_row(self, title: str, key: str, default: bool = False) -> Adw.ActionRow:
            row = Adw.ActionRow(title=title)
            switch = Gtk.Switch(active=default, valign=Gtk.Align.CENTER)
            row.add_suffix(switch)
            row.set_activatable_widget(switch)
            self._rows[key] = switch
            return row

        def _combo_row(self, title: str, key: str, options: tuple[str, ...]) -> Adw.ComboRow:
            row = Adw.ComboRow(title=title, model=Gtk.StringList.new(list(options)))
            self._rows[key] = row
            return row

        def _group(self, title: str, key: str, *rows: Gtk.Widget) -> Adw.PreferencesGroup:
            group = Adw.PreferencesGroup(title=title)
            for row in rows:
                group.add(row)
            self._groups[key] = group
            return group

        # -- pages -----------------------------------------------------------

        def _build_mode_page(self) -> Gtk.Widget:
            scrolled = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
            page = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL,
                spacing=12,
                margin_top=12,
                margin_bottom=24,
                margin_start=12,
                margin_end=12,
            )

            type_group = Adw.PreferencesGroup(
                title="Connection type", description="Pick what this config connects through."
            )
            lead: Gtk.CheckButton | None = None
            for mode_id, label in MODES:
                row = Adw.ActionRow(title=label)
                check = Gtk.CheckButton(valign=Gtk.Align.CENTER)
                if lead is None:
                    check.set_active(True)
                    lead = check
                else:
                    check.set_group(lead)
                check.connect("toggled", self._on_mode_toggled)
                self._mode_checks[mode_id] = check
                row.add_suffix(check)
                row.set_activatable_widget(check)
                type_group.add(row)
            page.append(type_group)

            name_row = self._entry_row("Profile name (optional)", "name")
            common = Adw.PreferencesGroup(title="Name")
            common.add(name_row)
            page.append(common)

            page.append(
                self._group(
                    "SSH server",
                    MODE_SSH,
                    self._entry_row("SSH host", "ssh_host"),
                    self._entry_row("SSH port", "ssh_port"),
                    self._entry_row("Username", "ssh_username"),
                    self._entry_row("Password (optional)", "ssh_password", password=True),
                    self._entry_row("Connect via host:port (optional)", "ssh_via"),
                    self._entry_row("Payload (optional)", "ssh_payload"),
                )
            )
            page.append(
                self._group(
                    "VMess server",
                    MODE_VMESS,
                    self._entry_row("Server host", "vmess_host"),
                    self._entry_row("Server port", "vmess_port"),
                    self._entry_row("User ID (UUID)", "vmess_credential"),
                    self._entry_row("AlterId", "vmess_alter_id"),
                    self._combo_row("Encryption", "vmess_security", _VMESS_CIPHERS),
                    self._combo_row("Transport", "vmess_network", _TRANSPORTS),
                    self._entry_row("Path / service name", "vmess_path"),
                    self._entry_row("Host header", "vmess_host_header"),
                    self._switch_row("TLS", "vmess_tls"),
                    self._entry_row("SNI (optional)", "vmess_sni"),
                )
            )
            page.append(
                self._group(
                    "VLESS server",
                    MODE_VLESS,
                    self._entry_row("Server host", "vless_host"),
                    self._entry_row("Server port", "vless_port"),
                    self._entry_row("UUID", "vless_credential"),
                    self._combo_row("Transport", "vless_network", _TRANSPORTS),
                    self._entry_row("Path / service name", "vless_path"),
                    self._entry_row("Host header", "vless_host_header"),
                    self._switch_row("TLS", "vless_tls", default=True),
                    self._entry_row("SNI (optional)", "vless_sni"),
                )
            )
            page.append(
                self._group(
                    "Trojan server",
                    MODE_TROJAN,
                    self._entry_row("Server host", "trojan_host"),
                    self._entry_row("Server port", "trojan_port"),
                    self._entry_row("Password", "trojan_credential", password=True),
                    self._combo_row("Transport", "trojan_network", _TRANSPORTS),
                    self._entry_row("Path / service name", "trojan_path"),
                    self._entry_row("Host header", "trojan_host_header"),
                    self._switch_row("TLS", "trojan_tls", default=True),
                    self._entry_row("SNI (optional)", "trojan_sni"),
                )
            )
            page.append(
                self._group(
                    "SOCKS5 proxy",
                    MODE_SOCKS,
                    self._entry_row("Proxy host", "socks_host"),
                    self._entry_row("Proxy port", "socks_port"),
                    self._entry_row("Username (optional)", "socks_credential"),
                    self._entry_row("Password (optional)", "socks_password", password=True),
                )
            )
            page.append(
                self._group(
                    "HTTP proxy",
                    MODE_HTTP,
                    self._entry_row("Proxy host", "http_host"),
                    self._entry_row("Proxy port", "http_port"),
                    self._entry_row("Username (optional)", "http_credential"),
                    self._entry_row("Password (optional)", "http_password", password=True),
                )
            )

            for mode_id, _label in MODES:
                if mode_id != MODE_V2RAY_JSON:
                    group = self._groups.get(mode_id)
                    if group is not None:
                        group.set_visible(False)

            scrolled.set_child(page)
            return scrolled

        def _build_json_page(self) -> Gtk.Widget:
            scrolled = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
            page = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL,
                spacing=12,
                margin_top=12,
                margin_bottom=24,
                margin_start=12,
                margin_end=12,
            )

            info = Adw.PreferencesGroup(
                title="V2Ray / Xray JSON or share links",
                description="Paste a vmess:// vless:// trojan:// link list, a single outbound "
                "JSON object, or a full client config with an outbounds array.",
            )
            template_button = Gtk.Button(label="Insert VLESS ws+TLS template")
            template_button.add_css_class("flat")
            template_button.connect("clicked", self._on_insert_template)
            info.add(template_button)
            page.append(info)

            editor_group = Adw.PreferencesGroup(title="Configuration JSON")
            frame = Gtk.Frame()
            self._json_view = Gtk.TextView(monospace=True, wrap_mode=Gtk.WrapMode.CHAR)
            self._json_view.set_top_margin(8)
            self._json_view.set_bottom_margin(8)
            self._json_view.set_left_margin(8)
            self._json_view.set_right_margin(8)
            editor_scroll = Gtk.ScrolledWindow(min_content_height=300, vexpand=True)
            editor_scroll.set_child(self._json_view)
            frame.set_child(editor_scroll)
            editor_group.add(frame)
            page.append(editor_group)

            scrolled.set_child(page)
            return scrolled

        # -- behavior ----------------------------------------------------------

        def _on_mode_toggled(self, _check: Gtk.CheckButton) -> None:
            self._sync_mode()

        def _active_mode(self) -> str:
            for mode_id, check in self._mode_checks.items():
                if check.get_active():
                    return mode_id
            return MODE_SSH

        def _sync_mode(self) -> None:
            mode = self._active_mode()
            if mode == MODE_V2RAY_JSON:
                self._stack.set_visible_child_name("json")
                return
            self._stack.set_visible_child_name("modes")
            for group_mode, group in self._groups.items():
                group.set_visible(group_mode == mode)

        def _on_insert_template(self, _button: Gtk.Button) -> None:
            template = json.dumps(
                {
                    "outbounds": [
                        {
                            "protocol": "vless",
                            "settings": {
                                "vnext": [
                                    {
                                        "address": "server.example:443",
                                        "port": 443,
                                        "users": [{"id": "your-uuid", "encryption": "none"}],
                                    }
                                ]
                            },
                            "streamSettings": {
                                "network": "ws",
                                "security": "tls",
                                "tlsSettings": {"serverName": "server.example"},
                                "wsSettings": {"path": "/path", "host": "cdn.example"},
                            },
                        }
                    ]
                },
                indent=2,
            )
            self._json_view.get_buffer().set_text(template)

        def _on_save(self, _button: Gtk.Button) -> None:
            mode = self._active_mode()
            try:
                if mode == MODE_V2RAY_JSON:
                    start, end = self._json_view.get_buffer().get_bounds()
                    text = self._json_view.get_buffer().get_text(start, end, False)
                    self._profiles = list(parse_v2ray_json(text))
                else:
                    plain_keys = [
                        key for key, row in self._rows.items() if not isinstance(row, (Adw.ComboRow, Gtk.Switch))
                    ]
                    fields = {key: self._text(key) for key in plain_keys}
                    fields.update(self._switch_and_combo_values())
                    self._profiles = [build_profile_for_mode(mode, fields)]
            except CreatorError as exc:
                self._toast(f"Could not save: {exc}")
                return
            except Exception as exc:  # malformed JSON etc. must never crash the window
                self._toast(f"Could not save: {exc}")
                return
            self.emit("created")
            self.destroy()

        def _text(self, key: str) -> str:
            widget = self._rows.get(key)
            if isinstance(widget, Adw.EntryRow):
                return widget.get_text()
            return ""

        def _switch_and_combo_values(self) -> dict[str, Any]:
            values: dict[str, Any] = {}
            for key, widget in self._rows.items():
                if isinstance(widget, Gtk.Switch):
                    values[key] = widget.get_active()
                elif isinstance(widget, Adw.ComboRow):
                    item = widget.get_selected_item()
                    values[key] = item.get_string() if item is not None else ""
            return values

        def _toast(self, message: str) -> None:
            toast = Adw.Toast(title=message, timeout=Adw.ToastTimeout.SHORT)
            self._toast_overlay.add_toast(toast)

        def take_profiles(self) -> list[ConnectionProfile]:
            profiles, self._profiles = self._profiles, []
            return profiles

    return ConfigCreatorWindow


# Build eagerly: importing this module in the app process always has GTK
# available (window.py requires the GI versions before importing us).
try:  # pragma: no cover - exercised in the app, not in unit tests
    ConfigCreatorWindow = _build_creator_window_class()
except Exception:  # pragma: no cover - keeps pure helpers importable anywhere
    ConfigCreatorWindow = None  # type: ignore[assignment]
