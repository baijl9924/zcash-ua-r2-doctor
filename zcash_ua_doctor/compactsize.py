"""Canonical Bitcoin/Zcash CompactSize unsigned integer codec."""

from __future__ import annotations

import struct


class CompactSizeError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def write_compact_size(n: int) -> bytes:
    if n < 0 or n > 0xFFFFFFFFFFFFFFFF:
        raise CompactSizeError("COMPACTSIZE_RANGE", f"CompactSize out of u64 range: {n}")
    if n < 253:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def parse_compact_size(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Return (value, new_offset), rejecting truncated or non-canonical encodings."""
    if offset >= len(data):
        raise CompactSizeError("COMPACTSIZE_TRUNCATED", "Unexpected end of data reading CompactSize prefix")
    first = data[offset]
    if first < 253:
        return first, offset + 1
    if first == 253:
        if offset + 3 > len(data):
            raise CompactSizeError("COMPACTSIZE_TRUNCATED", "Truncated 3-byte CompactSize")
        val = struct.unpack_from("<H", data, offset + 1)[0]
        if val < 253:
            raise CompactSizeError("COMPACTSIZE_NONCANONICAL", f"Non-canonical CompactSize encoding for {val}")
        return val, offset + 3
    if first == 254:
        if offset + 5 > len(data):
            raise CompactSizeError("COMPACTSIZE_TRUNCATED", "Truncated 5-byte CompactSize")
        val = struct.unpack_from("<I", data, offset + 1)[0]
        if val <= 0xFFFF:
            raise CompactSizeError("COMPACTSIZE_NONCANONICAL", f"Non-canonical CompactSize encoding for {val}")
        return val, offset + 5
    if offset + 9 > len(data):
        raise CompactSizeError("COMPACTSIZE_TRUNCATED", "Truncated 9-byte CompactSize")
    val = struct.unpack_from("<Q", data, offset + 1)[0]
    if val <= 0xFFFFFFFF:
        raise CompactSizeError("COMPACTSIZE_NONCANONICAL", f"Non-canonical CompactSize encoding for {val}")
    return val, offset + 9
