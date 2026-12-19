from __future__ import annotations

import importlib.resources
import json
import logging
import os
import shlex
import shutil
import socket
import threading
import time
import typing
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk  # noqa: E402

import tunnelcodec  # noqa: E402
import tunnelconnect  # noqa: E402
from tunnelconnect import killswitch, loader, system_proxy, winproc  # noqa: E402
from tunnelconnect.config_creator import ConfigCreatorWindow  # noqa: E402
from tunnelconnect.connectors import BaseConnector, ConnectorStatus, create_connector  # noqa: E402
from tunnelconnect.dependencies import check_profile_dependencies  # noqa: E402
from tunnelconnect.health import HealthResult, check_internet, check_through_tun, network_signature  # noqa: E402
from tunnelconnect.loader import LoadResult  # noqa: E402
from tunnelconnect.profile import ConnectionKind, ConnectionProfile  # noqa: E402
from tunnelconnect.storage import (  # noqa: E402
    clear_state,
    deduplicate_profiles,
    load_state,
    profile_key,
    restore_profiles,
    save_state_merged,
    state_path,
)
from tunnelconnect.tun import (  # noqa: E402
    TUN_INTERFACE,
    TunBridge,
    TunError,
    check_tun_prerequisites,
    interface_present,
    remove_stale_interface,
)

_log = logging.getLogger("tunnelconnect.window")

_WINDOW_WIDTH = 340
_WINDOW_HEIGHT = 480
_LOG_PANEL_HEIGHT = 150
_MAX_LOG_LINES = 500
_HEALTH_RETRY_SECONDS = 5.0


def _profile_supports_udp(profile: ConnectionProfile | None) -> bool:
    """Whether the connector behind the local SOCKS5 port can carry UDP.

    An SSH profile only carries UDP when the config ships a remote UDP helper
    command; without one the local SOCKS5 server refuses UDP ASSOCIATE, so the
    TUN config must reject UDP instead of forwarding it into a dead end.
    """
    if profile is None:
        return False
    if profile.kind is ConnectionKind.SSH_PAYLOAD:
        helper = profile.extra.get("udp_helper_command") if isinstance(profile.extra, dict) else None
        return bool(profile.enable_udp_forwarding and helper)
    return True


def _load_css() -> None:
    provider = Gtk.CssProvider()
    css_bytes = importlib.resources.files("tunnelconnect.resources").joinpath("style.css").read_bytes()
    try:
        provider.load_from_data(css_bytes)
    except TypeError:
        provider.load_from_data(css_bytes, len(css_bytes))  # older PyGObject signature
    display = Gdk.Display.get_default()
    if display is not None:
        Gtk.StyleContext.add_provider_for_display(display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)


class MainWindow(Adw.ApplicationWindow):
    """The whole app, in one window XD"""

    def __init__(self, application: Adw.Application) -> None:
        super().__init__(application=application)
        self.set_title("TunnelConnect")
        self.set_default_size(_WINDOW_WIDTH, _WINDOW_HEIGHT)
        self.set_resizable(False)

        self._profiles: list[ConnectionProfile] = []
        self._known_disk_keys: set[str] = set()
        self._deleted_keys: set[str] = set()
        self._connector: BaseConnector | None = None
        state = load_state()
        settings = state.get("settings", {})
        self._last_selected_index = int(settings.get("selected_index", 0) or 0)
        self._system_proxy_enabled = bool(settings.get("system_proxy_enabled", True))
        self._system_proxy_applied = False
        self._auto_reconnect = bool(settings.get("auto_reconnect", True))
        self._full_device_tun = True
        self._tun_bridge: TunBridge | None = None
        self._health_timer: threading.Thread | None = None
        self._health_stop = threading.Event()
        self._network_signature = network_signature()
        self._logs_frozen = False
        self._last_connected_detail = ""
        self._manual_disconnect = False
        self._session_id = 0
        self._connector_session = 0
        self._tun_starting_session: int | None = None

        _load_css()
        self._build_ui()
        self._set_visual_state("disconnected")
        if self._full_device_tun:
            tun_ok, tun_message = check_tun_prerequisites()
            if not tun_ok:
                self._append_log(f"warning: {tun_message}", force=True)
            kill_switch_ok, kill_switch_message = killswitch.available()
            if not kill_switch_ok:
                self._append_log(f"warning: {kill_switch_message}", force=True)
            self._reclaim_leftovers()
        self._install_actions()
        restored = restore_profiles()
        if restored:
            self._profiles = restored
            self._known_disk_keys = {profile_key(profile) for profile in restored}
            self._dropdown.set_model(Gtk.StringList.new([p.name for p in restored]))
            self._dropdown.set_selected(min(self._last_selected_index, len(restored) - 1))
            self._dropdown.set_sensitive(True)
            self._delete_profile_button.set_sensitive(True)
            self._power_button.set_sensitive(True)
            self._append_log(f"restored {len(restored)} profile(s) from config history")
        self.connect("close-request", self._on_close_request)

    def _on_close_request(self, _window: Adw.ApplicationWindow) -> bool:
        """Hide to the SNI tray when available; otherwise close normally."""
        application = self.get_application()
        if application is not None and hasattr(application, "should_hide_on_close"):
            if application.should_hide_on_close():
                self.set_visible(False)
                return True
        return False

    # -- UI construction ----------------------------------------------------

    def _build_ui(self) -> None:
        toolbar_view = Adw.ToolbarView()
        toolbar_view.add_top_bar(self._build_header_bar())
        toolbar_view.add_css_class("flat")

        # The log sheet overlays the content rather than pushing it, so the
        # window's fixed size never has to grow/shrink when it's toggled.
        overlay = Gtk.Overlay()
        content_area = self._build_content_area()
        drop_target = Gtk.DropTarget.new(Gdk.FileList, Gdk.DragAction.COPY)
        drop_target.connect("drop", self._on_files_dropped)
        content_area.add_controller(drop_target)
        overlay.set_child(content_area)
        log_sheet = self._build_log_sheet()
        log_sheet.set_valign(Gtk.Align.END)
        log_sheet.set_halign(Gtk.Align.FILL)
        overlay.add_overlay(log_sheet)
        toolbar_view.set_content(overlay)

        self._toast_overlay = Adw.ToastOverlay()
        self._toast_overlay.set_child(toolbar_view)
        self.set_content(self._toast_overlay)

    def _build_header_bar(self) -> Adw.HeaderBar:
        header = Adw.HeaderBar()
        header.set_title_widget(Adw.WindowTitle(title="TunnelConnect"))

        import_menu = Gio.Menu()
        create_section = Gio.Menu()
        create_section.append("Create New Config\u2026", "win.new-config")
        import_menu.append_section(None, create_section)
        import_section = Gio.Menu()
        import_section.append("Import Config File\u2026", "win.open-file")
        import_section.append("Paste from Clipboard", "win.paste-clipboard")
        import_menu.append_section(None, import_section)
        import_button = Gtk.MenuButton(icon_name="list-add-symbolic", tooltip_text="Import or create a config")
        import_button.set_menu_model(import_menu)
        header.pack_end(import_button)

        self._logs_toggle = Gtk.ToggleButton(icon_name="utilities-terminal-symbolic", tooltip_text="Show/hide logs")
        self._logs_toggle.connect("toggled", self._on_logs_toggled)
        header.pack_end(self._logs_toggle)

        app_menu = Gio.Menu()
        app_menu.append("Copy log to clipboard", "win.copy-logs")
        app_menu.append("Use as System Proxy", "win.toggle-system-proxy")
        app_menu.append("Reconnect automatically", "win.toggle-auto-reconnect")
        app_menu.append("Edit saved config JSON...", "win.edit-config")
        app_menu.append("Reset all profiles and history", "win.reset")
        app_menu.append("About tunnelconnect", "win.about")
        menu_button = Gtk.MenuButton(icon_name="open-menu-symbolic", tooltip_text="Menu")
        menu_button.set_menu_model(app_menu)
        header.pack_start(menu_button)

        return header

    def _build_content_area(self) -> Gtk.Widget:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=20)
        box.set_valign(Gtk.Align.CENTER)
        box.set_halign(Gtk.Align.CENTER)
        box.set_vexpand(True)
        box.set_margin_top(24)
        box.set_margin_bottom(24)
        box.set_margin_start(24)
        box.set_margin_end(24)

        self._power_button = Gtk.Button()
        self._power_button.add_css_class("circular")
        self._power_button.add_css_class("power-button")
        self._power_button.add_css_class("suggested-action")
        self._power_button.set_sensitive(False)
        self._power_button.set_size_request(132, 132)
        self._power_button.set_hexpand(False)
        self._power_button.set_vexpand(False)
        self._power_button.set_halign(Gtk.Align.CENTER)
        self._power_button.set_valign(Gtk.Align.CENTER)
        self._power_icon = Gtk.Image.new_from_icon_name("system-shutdown-symbolic")
        self._power_icon._tunnelconnect_icon_name = "system-shutdown-symbolic"
        self._power_icon.set_pixel_size(48)
        self._power_button.set_child(self._power_icon)
        self._power_button.set_tooltip_text("Connect")
        self._power_button.connect("clicked", self._on_power_clicked)
        box.append(self._power_button)

        profile_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        profile_row.set_halign(Gtk.Align.CENTER)
        self._dropdown = Gtk.DropDown(model=Gtk.StringList.new(["No config loaded"]))
        self._dropdown.add_css_class("profile-dropdown")
        self._dropdown.set_selected(0)
        self._dropdown.set_sensitive(False)
        self._dropdown.connect("notify::selected", self._on_profile_selected)
        profile_row.append(self._dropdown)

        self._delete_profile_button = Gtk.Button(
            icon_name="window-close-symbolic",
            tooltip_text="Delete selected saved config",
        )
        self._delete_profile_button.add_css_class("flat")
        self._delete_profile_button.add_css_class("delete-profile-button")
        self._delete_profile_button.set_sensitive(False)
        self._delete_profile_button.connect("clicked", self._on_delete_selected_profile)
        profile_row.append(self._delete_profile_button)
        box.append(profile_row)

        self._status_label = Gtk.Label(label="No config loaded")
        self._status_label.add_css_class("status-label")
        self._status_label.set_wrap(True)
        self._status_label.set_justify(Gtk.Justification.CENTER)
        box.append(self._status_label)

        return box

    def _build_log_sheet(self) -> Gtk.Widget:
        self._log_buffer = Gtk.TextBuffer()
        log_view = Gtk.TextView(buffer=self._log_buffer)
        log_view.set_editable(False)
        log_view.set_cursor_visible(False)
        log_view.set_monospace(True)
        log_view.add_css_class("log-view")

        scroller = Gtk.ScrolledWindow()
        scroller.set_child(log_view)
        scroller.set_min_content_height(_LOG_PANEL_HEIGHT)
        scroller.set_max_content_height(_LOG_PANEL_HEIGHT)
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self._log_scroller = scroller

        sheet = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        sheet.add_css_class("log-sheet")
        sheet.append(scroller)

        self._log_revealer = Gtk.Revealer()
        self._log_revealer.set_transition_type(Gtk.RevealerTransitionType.SLIDE_UP)
        self._log_revealer.set_reveal_child(False)
        self._log_revealer.set_child(sheet)
        return self._log_revealer

    def _install_actions(self) -> None:
        def add(name: str, handler, stateful_default: GLib.Variant | None = None) -> Gio.SimpleAction:
            if stateful_default is not None:
                action = Gio.SimpleAction.new_stateful(name, None, stateful_default)
            else:
                action = Gio.SimpleAction.new(name, None)
            action.connect("activate", handler)
            self.add_action(action)
            return action

        add("open-file", self._on_open_file)
        add("paste-clipboard", self._on_paste_clipboard)
        add("new-config", self._on_new_config)
        add("copy-logs", self._on_copy_logs)
        add("edit-config", self._on_edit_config)
        add("about", self._on_about)
        add("reset", self._on_reset)
        self._system_proxy_action = add(
            "toggle-system-proxy", self._on_toggle_system_proxy, GLib.Variant.new_boolean(self._system_proxy_enabled)
        )
        self._auto_reconnect_action = add(
            "toggle-auto-reconnect", self._on_toggle_auto_reconnect, GLib.Variant.new_boolean(self._auto_reconnect)
        )

    # -- Logging / toasts -----------------------------------------------------

    def _append_log(self, message: str, *, force: bool = False) -> bool:
        if self._logs_frozen and not force:
            return False
        timestamp = time.strftime("%H:%M:%S")
        if message.startswith("error") or "failed" in message.lower() or "could not" in message.lower():
            level = "ERROR"
        elif "warning" in message.lower() or "retry" in message.lower():
            level = "WARN"
        else:
            level = "INFO"
        end_iter = self._log_buffer.get_end_iter()
        self._log_buffer.insert(end_iter, f"{timestamp} [{level}] {message}\n")
        if self._log_buffer.get_line_count() > _MAX_LOG_LINES:
            start = self._log_buffer.get_start_iter()
            cut_to = self._log_buffer.get_iter_at_line(self._log_buffer.get_line_count() - _MAX_LOG_LINES)[1]
            self._log_buffer.delete(start, cut_to)
        adjustment = self._log_scroller.get_vadjustment()
        adjustment.set_value(adjustment.get_upper())
        return False

    def _threadsafe_log(self, message: str) -> None:
        GLib.idle_add(self._append_log, message)

    def _toast(self, message: str) -> None:
        self._toast_overlay.add_toast(Adw.Toast.new(message))

    def _on_logs_toggled(self, button: Gtk.ToggleButton) -> None:
        self._log_revealer.set_reveal_child(button.get_active())

    def _on_copy_logs(self, _action: Gio.SimpleAction, _param: None) -> None:
        start = self._log_buffer.get_start_iter()
        end = self._log_buffer.get_end_iter()
        self.get_clipboard().set(self._log_buffer.get_text(start, end, False))
        self._toast("Logs copied")

    # -- Import: file / clipboard --------------------------------------------

    def _on_open_file(self, _action: Gio.SimpleAction, _param: None) -> None:
        dialog = Gtk.FileDialog()
        dialog.set_title("Open Config")

        config_filter = Gtk.FileFilter()
        config_filter.set_name("Tunnel configs")
        for fmt in tunnelcodec.supported_formats():
            for ext in fmt.extensions:
                config_filter.add_pattern(f"*{ext}")
        config_filter.add_pattern("*.json")
        config_filter.add_pattern("*.txt")

        all_filter = Gtk.FileFilter()
        all_filter.set_name("All files")
        all_filter.add_pattern("*")

        filter_store = Gio.ListStore.new(Gtk.FileFilter)
        filter_store.append(config_filter)
        filter_store.append(all_filter)
        dialog.set_filters(filter_store)
        dialog.set_default_filter(config_filter)

        dialog.open_multiple(self, None, self._on_file_dialog_ready)

    def _on_file_dialog_ready(self, dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
        try:
            files = dialog.open_multiple_finish(result)
        except GLib.Error as exc:
            if "dismissed" not in exc.message.lower():
                self._append_log(f"open failed: {exc.message}")
            return
        if files is None or files.get_n_items() == 0:
            return
        paths: list[tuple[str, str | None]] = []
        for index in range(files.get_n_items()):
            gfile = files.get_item(index)
            path = gfile.get_path()
            if path:
                paths.append((path, gfile.get_basename()))
        if not paths:
            self._append_log("error: selected items have no local paths")
            return
        self._append_log(f"opening {len(paths)} config file(s) ...")
        threading.Thread(target=self._load_files_worker, args=(paths,), daemon=True).start()

    def _on_files_dropped(self, _target: Gtk.DropTarget, value: Gdk.FileList, _x: float, _y: float) -> bool:
        paths: list[tuple[str, str | None]] = []
        for gfile in value.get_files():
            path = gfile.get_path()
            if path:
                paths.append((path, gfile.get_basename()))
        if not paths:
            self._toast("Dropped files must be local")
            return False
        self._append_log(f"opening {len(paths)} dropped config file(s) ...")
        threading.Thread(target=self._load_files_worker, args=(paths,), daemon=True).start()
        return True

    def _load_file_worker(self, path: str, filename: str | None) -> None:
        try:
            data = Path(path).read_bytes()
            result = loader.load_from_bytes(data, filename=filename)
        except Exception as exc:
            GLib.idle_add(self._on_load_failed, str(exc))
            return
        GLib.idle_add(self._on_load_succeeded, result)

    def _load_files_worker(self, paths: list[tuple[str, str | None]]) -> None:
        results: list[LoadResult] = []
        errors: list[str] = []
        for path, filename in paths:
            try:
                results.append(loader.load_from_bytes(Path(path).read_bytes(), filename=filename))
            except Exception as exc:
                errors.append(f"{filename or path}: {exc}")
        GLib.idle_add(self._on_multiple_loads_finished, results, errors)

    def _on_multiple_loads_finished(self, results: list[LoadResult], errors: list[str]) -> bool:
        for error in errors:
            self._append_log(f"error: {error}")
        loaded_profiles = [profile for result in results for profile in result.profiles]
        if not loaded_profiles:
            self._toast("No usable profiles found")
            return False
        duplicate_count = self._merge_profiles(loaded_profiles)
        self._append_log(f"loaded {len(loaded_profiles)} profile(s) from {len(results)} file(s)")
        if duplicate_count:
            self._append_log(f"skipped {duplicate_count} duplicate profile(s)")
        for result in results:
            for warning in result.warnings:
                self._append_log(f"warning: {warning}")
        self._toast(f"Loaded {len(self._profiles)} profile(s)")
        return False

    def _on_paste_clipboard(self, _action: Gio.SimpleAction, _param: None) -> None:
        clipboard = self.get_clipboard()
        clipboard.read_text_async(None, self._on_clipboard_text_ready)

    def _on_edit_config(self, _action: Gio.SimpleAction, _param: None) -> None:
        if self._connector_is_active():
            self._toast("Disconnect before editing the saved config")
            return
        self._save_state()
        path = state_path()
        dialog = Adw.MessageDialog(
            transient_for=self,
            heading="Edit saved config JSON?",
            body=(
                f"This opens {path} in an external editor. Invalid or incomplete edits may remove profiles. "
                "The file contains connection settings and may include credentials."
            ),
        )
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("edit", "Open editor")
        dialog.set_response_appearance("edit", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", self._on_edit_config_response, path)
        dialog.present()

    def _on_edit_config_response(self, _dialog: Adw.MessageDialog, response: str, path: Path) -> None:
        if response != "edit":
            return
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR")
        if editor:
            try:
                command = shlex.split(editor)
            except ValueError:
                self._toast("VISUAL or EDITOR is not a valid command")
                return
        else:
            xdg_open = shutil.which("xdg-open")
            command = [xdg_open] if xdg_open else []
        if not command:
            self._toast("Set EDITOR or VISUAL to edit the config")
            return
        self._append_log(f"opening saved config in {command[0]}")
        threading.Thread(target=self._edit_config_worker, args=(command, path), daemon=True).start()

    def _edit_config_worker(self, command: list[str], path: Path) -> None:
        try:
            process = winproc.popen([*command, str(path)])
            process.wait()
            json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError) as exc:
            GLib.idle_add(self._on_edit_config_failed, str(exc))
            return
        GLib.idle_add(self._reload_edited_config)

    def _on_edit_config_failed(self, message: str) -> bool:
        self._append_log(f"error: edited config was not reloaded: {message}", force=True)
        self._toast("Edited config is invalid or could not be opened")
        return False

    def _reload_edited_config(self) -> bool:
        restored = restore_profiles()
        self._profiles = restored
        self._dropdown.set_model(Gtk.StringList.new([profile.name for profile in restored]))
        self._dropdown.set_selected(min(self._last_selected_index, len(restored) - 1) if restored else 0)
        self._dropdown.set_sensitive(bool(restored))
        self._delete_profile_button.set_sensitive(bool(restored))
        self._power_button.set_sensitive(bool(restored))
        self._set_visual_state("disconnected")
        self._append_log(f"reloaded {len(restored)} profile(s) from edited config", force=True)
        self._toast(f"Reloaded {len(restored)} profile(s)")
        return False

    def _on_clipboard_text_ready(self, clipboard: Gdk.Clipboard, result: Gio.AsyncResult) -> None:
        try:
            text = clipboard.read_text_finish(result)
        except GLib.Error as exc:
            self._append_log(f"clipboard read failed: {exc.message}")
            return
        if not text or not text.strip():
            self._toast("Clipboard is empty")
            return
        threading.Thread(target=self._load_text_worker, args=(text,), daemon=True).start()

    def _load_text_worker(self, text: str) -> None:
        try:
            result = loader.load_from_text(text)
        except Exception as exc:
            GLib.idle_add(self._on_load_failed, str(exc))
            return
        GLib.idle_add(self._on_load_succeeded, result)

    def _on_new_config(self, _action: Gio.SimpleAction, _param: None) -> None:
        """Open the create-a-config sheet and merge whatever it produces."""
        if ConfigCreatorWindow is None:  # pragma: no cover - GTK always present in the app
            self._toast("Config creation is unavailable in this build")
            return
        creator = ConfigCreatorWindow(transient_for=self)
        creator.connect("created", self._on_config_created)
        creator.present()

    def _on_config_created(self, creator: typing.Any) -> None:
        profiles = creator.take_profiles()
        if not profiles:
            return
        duplicate_count = self._merge_profiles(profiles)
        names = ", ".join(profile.name for profile in profiles)
        self._append_log(f"created config: {names}", force=True)
        if duplicate_count:
            self._append_log(f"skipped {duplicate_count} duplicate profile(s)")
        self._toast(f"Created {len(profiles)} profile(s)")

    def _on_load_failed(self, message: str) -> bool:
        self._append_log(f"error: {message}")
        self._toast("Could not load that config")
        return False

    def _on_load_succeeded(self, result: LoadResult) -> bool:
        duplicate_count = self._merge_profiles(result.profiles)

        self._append_log(f"loaded {len(self._profiles)} profile(s) from {result.source_label}")
        if duplicate_count:
            self._append_log(f"skipped {duplicate_count} duplicate profile(s)")
        for warning in result.warnings:
            self._append_log(f"warning: {warning}")
        self._toast(f"Loaded {len(self._profiles)} profile(s)")
        self._update_status_for_selection()
        return False

    def _merge_profiles(self, profiles: list[ConnectionProfile]) -> int:
        previous_profiles = self._profiles
        merged, _duplicate_count = deduplicate_profiles(previous_profiles + profiles)
        self._profiles = merged
        if profiles:
            for index, profile in enumerate(merged):
                if any(profile == loaded for loaded in profiles):
                    self._last_selected_index = index
                    break
        self._set_profiles(merged, selected_index=self._last_selected_index)
        return len(previous_profiles) + len(profiles) - len(merged)

    def _set_profiles(self, profiles: list[ConnectionProfile], *, selected_index: int = 0) -> None:
        self._profiles = profiles
        self._dropdown.set_model(Gtk.StringList.new([p.name for p in profiles]))
        self._dropdown.set_selected(min(selected_index, len(profiles) - 1) if profiles else 0)
        self._dropdown.set_sensitive(bool(profiles))
        self._delete_profile_button.set_sensitive(bool(profiles))
        self._power_button.set_sensitive(bool(profiles))
        self._save_state()
        merged = self._profiles
        if merged is not profiles:
            # The merge in _save_state adopted external changes (edits made
            # in another instance or to state.json directly) -- reflect the
            # merged list in the UI without recursing into another save.
            self._dropdown.set_model(Gtk.StringList.new([p.name for p in merged]))
            self._dropdown.set_selected(min(selected_index, len(merged) - 1) if merged else 0)
            self._dropdown.set_sensitive(bool(merged))
            self._delete_profile_button.set_sensitive(bool(merged))
            self._power_button.set_sensitive(bool(merged))

    def _on_delete_selected_profile(self, _button: Gtk.Button) -> None:
        profile = self._selected_profile()
        if profile is None:
            return
        if self._connector_is_active():
            self._toast("Disconnect before deleting a saved config")
            return
        dialog = Adw.MessageDialog(
            transient_for=self,
            heading="Delete saved config?",
            body=f'Remove "{profile.name}" from saved configs? This cannot be undone.',
        )
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("delete", "Delete")
        dialog.set_response_appearance("delete", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        dialog.connect("response", self._on_delete_profile_response, profile)
        dialog.present()

    def _on_delete_profile_response(
        self, _dialog: Adw.MessageDialog, response: str, profile: ConnectionProfile
    ) -> None:
        if response != "delete":
            return
        try:
            deleted_index = self._profiles.index(profile)
        except ValueError:
            return
        # Tombstone before saving so the merge layer never resurrects it.
        self._deleted_keys.add(profile_key(profile))
        remaining = self._profiles[:deleted_index] + self._profiles[deleted_index + 1 :]
        self._set_profiles(remaining, selected_index=max(0, deleted_index - 1))
        self._append_log(f"deleted saved config: {profile.name}", force=True)
        self._toast("Saved config deleted")

    def _append_profile_debug(self, profile: ConnectionProfile) -> None:
        """Write useful connector diagnostics without exposing credentials."""
        self._append_log(
            "profile debug: "
            f"kind={profile.kind.value} source={profile.source_format} "
            f"endpoint={profile.connect_host}:{profile.connect_port} "
            f"transport={profile.network or 'tcp'} tls={profile.tls} "
            f"sni={profile.sni or '-'} path={profile.path or '-'} "
            f"payload_bytes={len(profile.payload.encode('utf-8'))} raw_fields={len(profile.raw)}"
        )

    def _on_profile_selected(self, *_args: object) -> None:
        self._last_selected_index = self._dropdown.get_selected()
        self._save_state()
        self._update_status_for_selection()

    def _connector_is_active(self) -> bool:
        return self._connector is not None and self._connector.status in (
            ConnectorStatus.CONNECTED,
            ConnectorStatus.CONNECTING,
        )

    def _update_status_for_selection(self) -> None:
        if self._connector_is_active():
            return  # don't clobber an active connection's status text
        profile = self._selected_profile()
        self._status_label.set_label("Ready" if profile else "No config loaded")

    def _selected_profile(self) -> ConnectionProfile | None:
        index = self._dropdown.get_selected()
        if index == Gtk.INVALID_LIST_POSITION or index >= len(self._profiles):
            return None
        return self._profiles[index]

    # -- Connect / disconnect -------------------------------------------------

    def _on_power_clicked(self, _button: Gtk.Button) -> None:
        if self._connector_is_active():
            self._begin_disconnect()
        else:
            self._begin_connect()

    def _begin_connect(self) -> None:
        profile = self._selected_profile()
        if profile is None:
            self._toast("Choose a profile first")
            return

        self._manual_disconnect = False
        self._session_id += 1
        session_id = self._session_id
        if self._full_device_tun:
            tun_ok, tun_message = check_tun_prerequisites()
            if not tun_ok:
                self._set_visual_state("error", tun_message)
                self._toast(tun_message)
                return
            kill_switch_ok, kill_switch_message = killswitch.available()
            if not kill_switch_ok:
                self._set_visual_state("error", kill_switch_message)
                self._toast(kill_switch_message)
                return
        dependency_ok, dependency_message = check_profile_dependencies(profile)
        self._append_log(f"preflight: {dependency_message}")
        if not dependency_ok:
            self._set_visual_state("error", dependency_message)
            self._toast(dependency_message)
            return
        self._append_log(f"connecting: {profile.name} ({profile.kind.value}) ...")
        self._append_profile_debug(profile)
        if self._full_device_tun:
            # Fail closed: the deny rules go in before anything else starts, so
            # there is no window where the machine is online without them.
            kill_switch_ok, kill_switch_detail = self._install_kill_switch(profile)
            if not kill_switch_ok:
                self._append_log(f"error: {kill_switch_detail}", force=True)
                self._set_visual_state("error", kill_switch_detail)
                self._toast(kill_switch_detail)
                return
        self._set_visual_state("connecting")
        connector = create_connector(
            profile,
            local_port=0,
            on_log=self._threadsafe_log,
            on_status=lambda status, detail: self._threadsafe_status(session_id, status, detail),
            auto_retry=True,
        )
        self._connector_session = session_id
        self._connector = connector
        connector.start()

    def _begin_disconnect(self) -> None:
        connector = self._connector
        if connector is None:
            return
        self._manual_disconnect = True
        self._session_id += 1
        self._tun_starting_session = None
        self._health_stop.set()
        self._logs_frozen = False
        self._append_log("disconnecting ...", force=True)
        self._status_label.set_label("Disconnecting\u2026")

        def worker() -> None:
            # The interface comes down first: stopping the connector under a live
            # TUN leaves every packet pointed at a dead proxy-out.
            self._teardown_tunnel()
            connector.stop()
            GLib.idle_add(self._on_disconnected)

        threading.Thread(target=worker, daemon=True).start()

    def _on_disconnected(self) -> bool:
        self._connector = None
        # The TUN and its rules were already torn down, in order, by the worker.
        self._set_visual_state("disconnected")
        self._append_log("disconnected", force=True)
        self._clear_app_system_proxy()
        return False

    def _threadsafe_status(self, session_id: int, status: ConnectorStatus, detail: str) -> None:
        GLib.idle_add(self._on_status_changed, session_id, status, detail)

    def _on_status_changed(self, session_id: int, status: ConnectorStatus, detail: str) -> bool:
        if session_id != self._session_id:
            return False
        if status is ConnectorStatus.CONNECTED:
            self._last_connected_detail = detail
            self._logs_frozen = False
            self._append_log(f"connector ready — local proxy at {detail}" if detail else "connector ready")
            if self._full_device_tun:
                self._set_visual_state("connecting", "Starting full-device TUN…")
                self._start_tun_bridge(detail, session_id)
            else:
                self._set_visual_state("connected", detail)
                if self._system_proxy_enabled:
                    self._apply_system_proxy_from_detail(detail)
                self._start_health_monitor(detail, session_id)
        elif status is ConnectorStatus.CONNECTING:
            self._set_visual_state("connecting")
        elif status is ConnectorStatus.ERROR:
            self._health_stop.set()
            self._tun_starting_session = None
            self._set_visual_state("error", detail)
            self._append_log(f"structured error [connector]: {detail}", force=True)
            self._toast(f"Connection failed: {detail}" if detail else "Connection failed")
            threading.Thread(
                target=self._teardown_tunnel, daemon=True, name="tunnelconnect-error-teardown"
            ).start()
            if self._auto_reconnect and not self._manual_disconnect:
                self._append_log("connection dropped; automatic reconnect scheduled", force=True)
                GLib.timeout_add_seconds(5, self._reconnect_after_drop)
        else:
            self._set_visual_state("disconnected")
        return False

    def _reconnect_after_drop(self) -> bool:
        if self._manual_disconnect or self._connector_is_active():
            return False
        self._begin_connect()
        return False

    def _start_health_monitor(self, detail: str, session_id: int) -> None:
        if session_id != self._session_id:
            return
        if self._full_device_tun:
            # Probe what the user's applications actually use: the TUN device,
            # its route and the tunnel's DNS -- not the connector's SOCKS port,
            # which stays healthy while sing-box is dead.
            def probe() -> HealthResult:
                return check_through_tun()

        else:
            if not detail or ":" not in detail:
                return
            host, _, port_text = detail.rpartition(":")
            if not port_text.isdigit():
                return
            port = int(port_text)

            def probe() -> HealthResult:
                return check_internet(host, port)

        self._health_stop.set()
        self._health_stop = threading.Event()
        stop_event = self._health_stop
        expected_network = network_signature()

        def worker() -> None:
            while not stop_event.is_set():
                if network_signature() != expected_network:
                    GLib.idle_add(self._on_network_changed, session_id)
                    return
                result = probe()
                if result.ok:
                    GLib.idle_add(self._on_health_green, session_id, result.latency_ms or 0.0, result.detail)
                    return
                GLib.idle_add(self._append_log, f"health check [{result.category}]: {result.detail}")
                stop_event.wait(_HEALTH_RETRY_SECONDS)

        self._health_timer = threading.Thread(target=worker, daemon=True, name="tunnel-health")
        self._health_timer.start()

    def _on_health_green(self, session_id: int, latency_ms: float, detail: str) -> bool:
        if session_id != self._session_id:
            return False
        self._status_label.set_label(f"Connected · {latency_ms:.0f} ms · healthy")
        self._append_log(f"internet check green — {detail}; latency {latency_ms:.0f} ms", force=True)
        self._logs_frozen = True
        return False

    def _on_network_changed(self, session_id: int) -> bool:
        if session_id != self._session_id:
            return False
        self._logs_frozen = False
        self._append_log("network change detected; reconnecting", force=True)
        self._manual_disconnect = False
        self._session_id += 1
        if self._connector is not None:
            threading.Thread(target=self._stop_for_reconnect, daemon=True).start()
        return False

    def _stop_for_reconnect(self) -> None:
        # Order matters here too: a reconnect that starts while the old TUN is
        # still up is swallowed by a proxy-out that no longer exists.
        self._teardown_tunnel()
        if self._connector is not None:
            self._connector.stop()
        GLib.idle_add(self._begin_connect)

    _STATE_ICONS: typing.ClassVar[dict[str, str]] = {
        "connected": "network-vpn-symbolic",
        "connecting": "content-loading-symbolic",
        "error": "system-shutdown-symbolic",
    }

    def _set_visual_state(self, state: str, detail: str = "") -> None:
        for css_class in ("suggested-action", "destructive-action", "connecting"):
            self._power_button.remove_css_class(css_class)
        for css_class in ("status-connected", "status-connecting", "status-error"):
            self._status_label.remove_css_class(css_class)
        for css_class in ("status-circle-connected", "status-circle-error", "status-circle-ready"):
            self._power_button.remove_css_class(css_class)

        if state == "connected":
            self._status_label.add_css_class("status-connected")
            self._power_button.add_css_class("status-circle-connected")
            self._power_button.set_sensitive(True)
            self._set_power_icon(self._STATE_ICONS["connected"], "Disconnect")
            self._status_label.set_label(f"Connected \u2014 {detail}" if detail else "Connected")
        elif state == "connecting":
            self._status_label.add_css_class("status-connecting")
            self._power_button.add_css_class("status-circle-ready")
            self._power_button.add_css_class("connecting")
            self._power_button.set_sensitive(True)
            self._set_power_icon(self._STATE_ICONS["connecting"], "Cancel connection")
            self._status_label.set_label("Connecting\u2026")
        elif state == "error":
            self._status_label.add_css_class("status-error")
            self._power_button.add_css_class("status-circle-error")
            self._power_button.set_sensitive(True)
            self._set_power_icon(self._STATE_ICONS["error"], "Retry connection")
            self._status_label.set_label(f"Error: {detail}" if detail else "Connection error")
        else:
            self._power_button.add_css_class("status-circle-ready")
            self._power_button.set_sensitive(bool(self._profiles))
            self._set_power_icon("system-shutdown-symbolic", "Connect")
            self._update_status_for_selection()

    def _set_power_icon(self, icon_name: str, tooltip: str) -> None:
        """Swap the disc glyph and tooltip without recreating the button."""
        icon = self._power_icon
        if icon is None:
            return
        current_name = getattr(icon, "_tunnelconnect_icon_name", None)
        if current_name == icon_name:
            icon._tunnelconnect_icon_name = icon_name
        else:
            icon.set_from_icon_name(icon_name)
            icon._tunnelconnect_icon_name = icon_name
        self._power_button.set_tooltip_text(tooltip)

    # -- System proxy toggle ---------------------------------------------------

    def _on_toggle_system_proxy(self, action: Gio.SimpleAction, _param: None) -> None:
        current = action.get_state().get_boolean()
        new_value = not current
        action.set_state(GLib.Variant.new_boolean(new_value))
        self._system_proxy_enabled = new_value
        self._save_state()

        if new_value:
            if self._connector is not None and self._connector.status is ConnectorStatus.CONNECTED:
                self._apply_system_proxy_from_detail(self._last_connected_detail)
            else:
                self._append_log("system proxy will be applied once connected")
        else:
            self._system_proxy_applied = False
            ok, message = system_proxy.clear_system_proxy()
            self._append_log(f"system proxy cleared: {message}" if ok else f"could not clear system proxy: {message}")

    def _clear_app_system_proxy(self) -> None:
        """Clear the desktop proxy only if this app applied it, never clobbering user settings."""
        if not self._system_proxy_applied:
            return
        self._system_proxy_applied = False
        ok, message = system_proxy.clear_system_proxy()
        self._append_log(f"system proxy cleared: {message}" if ok else f"could not clear system proxy: {message}")

    def _apply_system_proxy_from_detail(self, detail: str) -> None:
        if not detail or ":" not in detail:
            return
        host, _, port_str = detail.rpartition(":")
        if not port_str.isdigit():
            return
        ok, message = system_proxy.apply_system_proxy(host, int(port_str))
        self._system_proxy_applied = ok
        self._append_log(f"system proxy applied: {message}" if ok else f"could not set system proxy: {message}")
        verified, verification = system_proxy.verify_system_proxy(host, int(port_str))
        self._append_log(
            f"system proxy verification passed: {verification}"
            if verified
            else f"system proxy verification failed: {verification}"
        )

    def _on_toggle_auto_reconnect(self, action: Gio.SimpleAction, _param: None) -> None:
        self._auto_reconnect = not action.get_state().get_boolean()
        action.set_state(GLib.Variant.new_boolean(self._auto_reconnect))
        self._save_state()

    def _start_tun_bridge(self, detail: str, session_id: int) -> None:
        if session_id != self._session_id or self._tun_bridge is not None:
            return
        self._tun_starting_session = session_id
        host, separator, port_text = detail.rpartition(":")
        if not separator or not port_text.isdigit():
            self._tun_starting_session = None
            GLib.idle_add(
                self._on_tun_failed,
                session_id,
                "full-device TUN could not find the local SOCKS endpoint",
            )
            return

        # Read the profile on the main thread; the worker below must not touch GTK.
        upstream_supports_udp = _profile_supports_udp(self._selected_profile())

        def worker() -> None:
            bridge = TunBridge(
                upstream_host=host,
                upstream_port=int(port_text),
                on_log=self._threadsafe_log,
                upstream_supports_udp=upstream_supports_udp,
            )
            try:
                bridge.start()
            except TunError as exc:
                GLib.idle_add(self._on_tun_failed, session_id, str(exc))
                bridge.stop()
                return
            if session_id != self._session_id:
                bridge.stop()
                return
            self._tun_bridge = bridge
            self._threadsafe_log(f"TUN verified before reporting connected: {bridge.status_detail()}")
            GLib.idle_add(self._on_tun_started, session_id, detail)

        threading.Thread(target=worker, daemon=True, name="tunnelconnect-tun").start()

    def _on_tun_started(self, session_id: int, detail: str) -> bool:
        if session_id != self._session_id:
            return False
        self._tun_starting_session = None
        self._set_visual_state("connected", detail)
        self._append_log("full-device TUN is active", force=True)
        self._toast("Full-device TUN active")
        self._start_health_monitor(detail, session_id)
        return False

    def _on_tun_failed(self, session_id: int, message: str) -> bool:
        if session_id != self._session_id:
            return False
        self._tun_starting_session = None
        self._manual_disconnect = True
        self._session_id += 1
        connector = self._connector
        self._connector = None

        def worker() -> None:
            # Nothing was established, so the rules come down with the device.
            self._teardown_tunnel()
            if connector is not None:
                connector.stop()

        threading.Thread(target=worker, daemon=True, name="tunnelconnect-tun-failure-stop").start()
        self._set_visual_state("error", message)
        self._append_log(f"error: full-device TUN failed: {message}", force=True)
        self._toast("Full-device TUN could not start")
        return False

    def _teardown_tunnel(self) -> None:
        """Bring the tunnel down in the only safe order: interface, then rules.

        Blocking, so every caller runs it on a worker thread (or at quit). If the
        interface cannot be confirmed gone, the kill switch stays in place: a
        machine that cannot prove its traffic is inside the tunnel must not send
        it outside. Nothing here removes rules that this app did not install.
        """
        bridge = self._tun_bridge
        self._tun_bridge = None
        if bridge is not None:
            try:
                bridge.stop()
            except Exception as exc:
                self._threadsafe_log(f"TUN teardown error: {exc}")
        if not self._full_device_tun:
            return
        if interface_present(TUN_INTERFACE):
            self._threadsafe_log(
                f"{TUN_INTERFACE} is still present after teardown; leaving the kill switch in place so "
                "nothing leaks (retry Disconnect, or run: nft delete table inet tunnelconnect)"
            )
            return
        ok, message = killswitch.remove()
        self._threadsafe_log(f"kill switch removed: {message}" if ok else f"kill switch removal failed: {message}")

    def _install_kill_switch(self, profile: ConnectionProfile) -> tuple[bool, str]:
        """Put the deny rules in place before the interface exists."""
        try:
            infos = socket.getaddrinfo(profile.connect_host, profile.connect_port, type=socket.SOCK_STREAM)
        except OSError as exc:
            return False, f"could not resolve {profile.connect_host} for the kill switch: {exc}"
        addresses = sorted({str(info[4][0]) for info in infos})
        if not addresses:
            return False, f"could not resolve {profile.connect_host} for the kill switch"
        endpoints = [(address, profile.connect_port) for address in addresses]
        try:
            note = killswitch.install(interface=TUN_INTERFACE, endpoints=endpoints)
        except killswitch.KillSwitchError as exc:
            return False, str(exc)
        self._append_log(note, force=True)
        self._append_log(
            f"kill switch keeps the connector endpoint reachable: {', '.join(addresses)}:{profile.connect_port}"
        )
        return True, note

    def _reclaim_leftovers(self) -> None:
        """Clear what a crashed run left behind: an nft table or a TUN device."""
        ok, message = killswitch.reclaim_leftover()
        if message:
            self._append_log(f"kill switch: {message}", force=not ok)
        removed, detail = remove_stale_interface()
        if removed:
            self._append_log(detail, force=True)
        elif detail:
            self._append_log(f"tun: {detail}", force=True)

    def _save_state(self) -> None:
        """Persist profiles via a merge with what's currently on disk.

        External additions survive; profiles deleted elsewhere are dropped;
        UI deletions are tombstoned so a concurrent saver cannot resurrect
        them. The merged list is adopted as the new in-memory truth.
        """
        merged = save_state_merged(
            settings={
                "system_proxy_enabled": self._system_proxy_enabled,
                "auto_reconnect": self._auto_reconnect,
                "selected_index": self._last_selected_index,
            },
            profiles=self._profiles,
            deleted_keys=self._deleted_keys,
            known_keys=self._known_disk_keys,
        )
        self._deleted_keys.clear()
        self._known_disk_keys = {profile_key(profile) for profile in merged}
        self._profiles = merged

    def _on_reset(self, _action: Gio.SimpleAction, _param: None) -> None:
        self._manual_disconnect = True
        self._session_id += 1
        self._tun_starting_session = None
        self._health_stop.set()
        self._teardown_tunnel()
        connector = self._connector
        self._connector = None
        if connector is not None:
            threading.Thread(target=connector.stop, daemon=True).start()
        self._clear_app_system_proxy()
        clear_state()
        self._known_disk_keys.clear()
        self._deleted_keys.clear()
        self._set_profiles([])
        self._append_log("reset complete: profiles, history, and active connection removed", force=True)
        self._toast("All profiles and history deleted")

    def shutdown(self) -> None:
        """Stop active work and restore desktop proxy state before exit."""
        self._manual_disconnect = True
        self._session_id += 1
        self._tun_starting_session = None
        self._health_stop.set()
        self._teardown_tunnel()
        connector = self._connector
        if connector is not None:
            connector.stop(timeout=2.0)
        self._clear_app_system_proxy()
        self._save_state()

    # -- About ------------------------------------------------------------------

    def _on_about(self, _action: Gio.SimpleAction, _param: None) -> None:
        common_kwargs = dict(
            application_name="TunnelConnect",
            application_icon="network-vpn-symbolic",
            version=tunnelconnect.__version__,
            developer_name="AUROXION",
            comments="Decrypts and connects to HTTP Custom, EHI, NPVT, SSC, Dark Tunnel, "
            "VMess, VLESS, and Trojan configs using tunnelcodec.",
            website="https://github.com/auroxion/tunnelconnect",
        )
        # The project is Apache-2.0, which GTK's licence enum does not have, so
        # the About window says CUSTOM and names it. Some GTK4/PyGObject
        # versions do not expose the enum at all: a missing one must not crash
        # the About menu.
        license_enum = getattr(Gtk.License, "CUSTOM", None)
        if license_enum is not None:
            common_kwargs["license_type"] = license_enum
        common_kwargs["license"] = "Apache-2.0. The bundled cores keep their own licences; see the app's licenses folder."
        if hasattr(Adw, "AboutDialog"):
            about = Adw.AboutDialog(**common_kwargs)
            about.present(self)
        else:  # libadwaita < 1.5 fallback
            about = Adw.AboutWindow(transient_for=self, **common_kwargs)
            about.present()
