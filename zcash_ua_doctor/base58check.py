"""Pure-Python Base58Check codec for Zcash transparent addresses."""

from __future__ import annotations

import hashlib

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ALPHABET_MAP = {c: i for i, c in enumerate(ALPHABET)}


class Base58Error(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def b58encode_check(payload: bytes) -> str:
    raw = payload + _double_sha256(payload)[:4]
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(ALPHABET[rem])
    pad = 0
    for b in raw:
        if b == 0:
            pad += 1
        else:
            break
    return "1" * pad + "".join(reversed(chars))


def b58decode_check(encoded: str) -> bytes:
    if not encoded:
        raise Base58Error("EMPTY_BASE58", "Empty Base58Check string")
    num = 0
    for ch in encoded:
        idx = ALPHABET_MAP.get(ch)
        if idx is None:
            raise Base58Error("INVALID_BASE58_CHAR", f"Invalid Base58 character {ch!r}")
        num = num * 58 + idx
    byte_len = (num.bit_length() + 7) // 8
    raw = num.to_bytes(byte_len, "big") if byte_len else b""
    pad = 0
    for ch in encoded:
        if ch == "1":
            pad += 1
        else:
            break
    full = b"\x00" * pad + raw
    if len(full) < 4:
        raise Base58Error("BASE58_TOO_SHORT", "Base58Check payload shorter than 4-byte checksum")
    payload, checksum = full[:-4], full[-4:]
    if _double_sha256(payload)[:4] != checksum:
        raise Base58Error("BASE58_BAD_CHECKSUM", "Base58Check checksum mismatch")
    return payload
