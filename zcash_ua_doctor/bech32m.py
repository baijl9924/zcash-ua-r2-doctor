"""Pure-Python BIP-350 Bech32 and Bech32m codec (no 90-char cap for ZIP-316)."""

from __future__ import annotations

from enum import Enum
from typing import Optional

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
CHARSET_MAP = {c: i for i, c in enumerate(CHARSET)}
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3


class Encoding(Enum):
    BECH32 = 1
    BECH32M = 2


class Bech32Error(ValueError):
    """Raised on malformed Bech32/Bech32m input with a stable error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _polymod(values: list[int]) -> int:
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _verify_checksum(hrp: str, data: list[int]) -> Optional[Encoding]:
    const = _polymod(_hrp_expand(hrp) + data)
    if const == BECH32_CONST:
        return Encoding.BECH32
    if const == BECH32M_CONST:
        return Encoding.BECH32M
    return None


def _create_checksum(hrp: str, data: list[int], spec: Encoding) -> list[int]:
    values = _hrp_expand(hrp) + data
    const = BECH32M_CONST if spec == Encoding.BECH32M else BECH32_CONST
    polymod = _polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32_encode(hrp: str, data: list[int], spec: Encoding = Encoding.BECH32M) -> str:
    if not hrp or any(ord(c) < 33 or ord(c) > 126 for c in hrp):
        raise Bech32Error("INVALID_HRP", f"Invalid HRP: {hrp!r}")
    if hrp.lower() != hrp:
        raise Bech32Error("UPPERCASE_HRP", "Encoding HRP must be lowercase")
    combined = data + _create_checksum(hrp, data, spec)
    return hrp + "1" + "".join(CHARSET[d] for d in combined)


def bech32_decode(bech: str) -> tuple[str, list[int], Encoding]:
    if not bech:
        raise Bech32Error("EMPTY_STRING", "Empty Bech32m string")
    if any(ord(x) < 33 or ord(x) > 126 for x in bech):
        raise Bech32Error("INVALID_CHAR", "String contains non-printable or non-ASCII character")
    has_lower = bech.lower() != bech
    has_upper = bech.upper() != bech
    if has_lower and has_upper:
        raise Bech32Error("MIXED_CASE", "Mixed-case Bech32m strings are forbidden by ZIP-173/ZIP-316")
    bech_lower = bech.lower()
    pos = bech_lower.rfind("1")
    if pos < 1:
        raise Bech32Error("MISSING_SEPARATOR", "Missing Bech32m separator '1' or empty HRP")
    if pos + 7 > len(bech_lower):
        raise Bech32Error("TOO_SHORT", "Checksum truncated (fewer than 6 chars after '1')")
    hrp = bech_lower[:pos]
    data_part = bech_lower[pos + 1 :]
    data: list[int] = []
    for idx, ch in enumerate(data_part):
        val = CHARSET_MAP.get(ch)
        if val is None:
            raise Bech32Error(
                "INVALID_DATA_CHAR",
                f"Invalid Bech32m character {ch!r} at data index {idx}",
            )
        data.append(val)
    spec = _verify_checksum(hrp, data)
    if spec is None:
        raise Bech32Error("BAD_CHECKSUM", "Bech32/Bech32m checksum verification failed")
    return hrp, data[:-6], spec


def convertbits(data: bytes | list[int], frombits: int, tobits: int, pad: bool = True) -> bytes:
    acc = 0
    bits = 0
    ret = bytearray()
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise Bech32Error("INVALID_BIT_GROUP", f"Value {value} out of range for {frombits}-bit group")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits:
        raise Bech32Error("EXCESS_PADDING", f"Excess padding bits ({bits} >= {frombits})")
    elif (acc << (tobits - bits)) & maxv:
        raise Bech32Error("NONZERO_PADDING", "Non-zero trailing padding bits in Bech32m data")
    return bytes(ret)
