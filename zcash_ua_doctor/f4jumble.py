"""Exact ZIP-316 F4Jumble / F4Jumble^-1 construction using stdlib BLAKE2b."""

from __future__ import annotations

from hashlib import blake2b
import math
import struct

L_H = 64
MIN_L_M = 48
MAX_L_M = 4194368  # 65537 * 64


class F4JumbleError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _h_round(i: int, u: bytes, l_l: int) -> bytes:
    return blake2b(
        u,
        digest_size=l_l,
        person=b"UA_F4Jumble_H" + bytes([i, 0, 0]),
    ).digest()


def _g_round(i: int, u: bytes, l_r: int) -> bytes:
    chunks = math.ceil(l_r / L_H)
    out = bytearray()
    for j in range(chunks):
        person = b"UA_F4Jumble_G" + bytes([i]) + struct.pack("<H", j)
        out.extend(blake2b(u, digest_size=L_H, person=person).digest())
    return bytes(out[:l_r])


def f4jumble(msg: bytes) -> bytes:
    l_m = len(msg)
    if l_m < MIN_L_M or l_m > MAX_L_M:
        raise F4JumbleError(
            "F4JUMBLE_LENGTH",
            f"F4Jumble input length {l_m} outside [{MIN_L_M}, {MAX_L_M}]",
        )
    l_l = min(L_H, l_m // 2)
    l_r = l_m - l_l
    a = msg[:l_l]
    b = msg[l_l:]

    x = _xor_bytes(b, _g_round(0, a, l_r))
    y = _xor_bytes(a, _h_round(0, x, l_l))
    d = _xor_bytes(x, _g_round(1, y, l_r))
    c = _xor_bytes(y, _h_round(1, d, l_l))
    return c + d


def f4jumble_inv(msg: bytes) -> bytes:
    l_m = len(msg)
    if l_m < MIN_L_M or l_m > MAX_L_M:
        raise F4JumbleError(
            "F4JUMBLE_LENGTH",
            f"F4Jumble^-1 input length {l_m} outside [{MIN_L_M}, {MAX_L_M}]",
        )
    l_l = min(L_H, l_m // 2)
    l_r = l_m - l_l
    c = msg[:l_l]
    d = msg[l_l:]

    y = _xor_bytes(c, _h_round(1, d, l_l))
    x = _xor_bytes(d, _g_round(1, y, l_r))
    a = _xor_bytes(y, _h_round(0, x, l_l))
    b = _xor_bytes(x, _g_round(0, a, l_r))
    return a + b
