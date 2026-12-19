"""Decoder for NPV Tunnel (.npvt) subscription configuration files.

NPV Tunnel encrypts each config block with a per-block keystream produced by
a 16-byte white-box substitution-permutation cipher (a fixed set of
precomputed lookup tables standing in for a keyed block cipher), used in
counter mode. The lookup tables are protocol constants intrinsic to the
client app; they are bundled as a compressed JSON data file
(``npvt_tables.json.gz``) rather than embedded in source, and are not user
secrets.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import gzip
import importlib.resources
import json
from typing import Any

from tunnelcodec.exceptions import DecodingError
from tunnelcodec.formats.base import DecodedConfig, FormatDecoder

_BLOCK_PERMUTATION = (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)
_ROUNDS = 2

#: The app also exports a single profile as a link rather than a file. The
#: scheme names the variant and the rest is standard base64 over the same JSON
#: object the file would hold: an SSH endpoint, its payload, and the optional
#: proxy and DNS settings. These carry no white-box layer at all.
_LINK_SCHEMES = ("npvt-ssh://", "npvt://")


@functools.lru_cache(maxsize=1)
def _load_tables() -> tuple[Any, Any, Any, Any]:
    resource = importlib.resources.files("tunnelcodec.formats").joinpath("npvt_tables.json.gz")
    with resource.open("rb") as fh:
        payload = json.loads(gzip.decompress(fh.read()))
    return payload["p2"], payload["p3"], payload["p4"], payload["p5"]


def _whitebox_encrypt_block(block: bytes, p2: Any, p3: Any, p4: Any, p5: Any) -> bytes:
    state = list(block)
    for round_index in range(_ROUNDS):
        state = [state[_BLOCK_PERMUTATION[i]] for i in range(16)]
        if round_index == _ROUNDS - 1:
            break

        mid_state = [0] * 16
        for col in range(4):
            t = [p3[round_index][col * 4 + i][state[col * 4 + i]] for i in range(4)]
            for row in range(4):
                idx = col * 24 + row * 6
                sh_hi, sh_lo = 28 - (row * 8), 24 - (row * 8)
                x1_hi = p2[round_index][idx][(t[0] >> sh_hi) & 0xF][(t[1] >> sh_hi) & 0xF]
                x2_hi = p2[round_index][idx + 1][(t[2] >> sh_hi) & 0xF][(t[3] >> sh_hi) & 0xF]
                hi_val = p2[round_index][idx + 4][x1_hi][x2_hi]
                x1_lo = p2[round_index][idx + 2][(t[0] >> sh_lo) & 0xF][(t[1] >> sh_lo) & 0xF]
                x2_lo = p2[round_index][idx + 3][(t[2] >> sh_lo) & 0xF][(t[3] >> sh_lo) & 0xF]
                lo_val = p2[round_index][idx + 5][x1_lo][x2_lo]
                mid_state[col * 4 + row] = ((hi_val << 4) | lo_val) & 0xFF

        new_state = [0] * 16
        for col in range(4):
            t = [p5[round_index][col * 4 + i][mid_state[col * 4 + i]] for i in range(4)]
            for row in range(4):
                idx = col * 24 + row * 6
                sh_hi, sh_lo = 28 - (row * 8), 24 - (row * 8)
                x1_hi = p2[round_index][idx][(t[0] >> sh_hi) & 0xF][(t[1] >> sh_hi) & 0xF]
                x2_hi = p2[round_index][idx + 1][(t[2] >> sh_hi) & 0xF][(t[3] >> sh_hi) & 0xF]
                hi_val = p2[round_index][idx + 4][x1_hi][x2_hi]
                x1_lo = p2[round_index][idx + 2][(t[0] >> sh_lo) & 0xF][(t[1] >> sh_lo) & 0xF]
                x2_lo = p2[round_index][idx + 3][(t[2] >> sh_lo) & 0xF][(t[3] >> sh_lo) & 0xF]
                lo_val = p2[round_index][idx + 5][x1_lo][x2_lo]
                new_state[col * 4 + row] = ((hi_val << 4) | lo_val) & 0xFF
        state = new_state

    for i in range(16):
        state[i] = p4[i][state[i]]
    return bytes(state)


def _decrypt_block_stream(b64_payload: str, p2: Any, p3: Any, p4: Any, p5: Any) -> str:
    raw_bytes = list(base64.b64decode(b64_payload))
    if len(raw_bytes) < 16:
        raise DecodingError("Payload is shorter than the 16-byte IV.", format_name="npvt")

    counter = bytearray(raw_bytes[:16])
    ciphertext = raw_bytes[16:]
    plaintext = bytearray()
    keystream: bytes | None = None

    for i, byte in enumerate(ciphertext):
        block_offset = i % 16
        if block_offset == 0:
            keystream = _whitebox_encrypt_block(bytes(counter), p2, p3, p4, p5)
            for k in range(15, -1, -1):
                counter[k] = (counter[k] + 1) & 0xFF
                if counter[k] != 0:
                    break
        assert keystream is not None
        plaintext.append(byte ^ keystream[block_offset])

    return plaintext.decode("utf-8")


class NpvTunnelFormat(FormatDecoder):
    """Decoder for NPV Tunnel (.npvt) subscription files."""

    format_id = "npvt"
    format_label = "NPV Tunnel"
    extensions = (".npvt",)

    def sniff(self, data: bytes) -> bool:
        head = data.lstrip()
        return head.startswith((b"NPVTSUB1", b"NPVT1", b"npvt-ssh://", b"npvt://"))

    def _decode_link(self, text: str, scheme: str) -> DecodedConfig:
        encoded = text[len(scheme) :].strip()
        if remainder := len(encoded) % 4:
            encoded += "=" * (4 - remainder)
        try:
            payload = base64.b64decode(encoded)
            parsed = json.loads(payload.decode("utf-8"))
        except Exception as exc:
            raise DecodingError(
                f"This is an {scheme} link, but its base64 payload is not the JSON object one carries.",
                format_name=self.format_id,
            ) from exc
        if not isinstance(parsed, dict):
            raise DecodingError(
                f"This is an {scheme} link, but its payload is not a JSON object.",
                format_name=self.format_id,
            )
        return DecodedConfig(
            format_id=self.format_id,
            format_label=self.format_label,
            data={**parsed, "link_scheme": scheme.rstrip(":/")},
        )

    def decode(self, data: bytes) -> DecodedConfig:
        text = data.decode("utf-8", errors="ignore").strip()
        for scheme in _LINK_SCHEMES:
            if text.lower().startswith(scheme):
                return self._decode_link(text, scheme)
        if text.startswith("NPVTSUB1"):
            text = text[len("NPVTSUB1") :].strip()
        elif text.startswith("NPVT1"):
            text = text[len("NPVT1") :].strip()

        if not text:
            raise DecodingError("Empty payload after stripping the NPVT header.", format_name=self.format_id)

        payloads = text.split(",")
        if len(payloads) < 2:
            raise DecodingError(
                "Expected a comma-separated payload with at least 2 fields.", format_name=self.format_id
            )

        p2, p3, p4, p5 = _load_tables()
        try:
            decrypted_text = _decrypt_block_stream(payloads[1], p2, p3, p4, p5)
        except DecodingError:
            raise
        except Exception as exc:
            raise DecodingError(f"White-box decryption failed: {exc}", format_name=self.format_id) from exc

        with contextlib.suppress(Exception):
            parsed = json.loads(decrypted_text)
            if isinstance(parsed, list) and parsed:
                parsed = parsed[0]
            if isinstance(parsed, dict):
                return DecodedConfig(format_id=self.format_id, format_label=self.format_label, data=parsed)

        return DecodedConfig(
            format_id=self.format_id,
            format_label=self.format_label,
            data={"raw": decrypted_text},
            warnings=("Decrypted payload was not a JSON object; returned as raw text.",),
        )


FORMAT = NpvTunnelFormat()
