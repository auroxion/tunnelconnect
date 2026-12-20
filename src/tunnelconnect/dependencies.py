"""Preflight checks for external connector dependencies."""

from __future__ import annotations

from tunnelconnect import bundled
from tunnelconnect.profile import ConnectionKind, ConnectionProfile


def check_profile_dependencies(profile: ConnectionProfile) -> tuple[bool, str]:
    if profile.kind in {ConnectionKind.VMESS, ConnectionKind.VLESS, ConnectionKind.TROJAN}:
        binary = bundled.core_binary("xray")
        if binary is None and not bundled.frozen():
            binary = bundled.core_binary("v2ray")
        if binary is None:
            return False, "missing dependency: " + bundled.missing_core_detail(
                "xray", "install xray or v2ray-core and put it on PATH")
        return True, f"dependency ok: {binary}"
    if profile.kind is ConnectionKind.SSH_PAYLOAD:
        try:
            import paramiko  # noqa: F401
        except ImportError:
            return False, "missing dependency: install paramiko"
        return True, "dependency ok: paramiko"
    return True, "dependency check passed"
