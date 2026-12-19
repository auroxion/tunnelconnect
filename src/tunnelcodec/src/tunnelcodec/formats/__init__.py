"""Registry of all supported tunnel-config format decoders."""

from __future__ import annotations

from tunnelcodec.formats import (
    dark_tunnel,
    ehi,
    hat,
    http_custom,
    netmod,
    npvs,
    npvt,
    slipnet,
    soar,
    ssc,
    tls,
)
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

#: Ordered so that formats with reliable content-based ``sniff()`` checks
#: (npvt, ssc, dark_tunnel) are tried before formats that only support
#: extension-based detection (http_custom, ehi). Order matters for the
#: decode-attempt fallback used when a file's extension is unknown.
REGISTRY: tuple[FormatDecoder, ...] = (
    npvt.FORMAT,
    ssc.FORMAT,
    dark_tunnel.FORMAT,
    tls.FORMAT,
    netmod.FORMAT,
    http_custom.FORMAT,
    ehi.FORMAT,
    # New formats are appended: an existing decoder never moves in the order,
    # so a file that decodes today is tried the same way tomorrow.
    npvs.FORMAT,
    hat.FORMAT,
    slipnet.FORMAT,
    soar.FORMAT,
)

BY_ID: dict[str, FormatDecoder] = {fmt.format_id: fmt for fmt in REGISTRY}

EXTENSION_MAP: dict[str, FormatDecoder] = {
    ext: fmt for fmt in REGISTRY for ext in fmt.extensions
}

__all__ = ["BY_ID", "EXTENSION_MAP", "REGISTRY", "DecodedConfig", "FormatDecoder"]
