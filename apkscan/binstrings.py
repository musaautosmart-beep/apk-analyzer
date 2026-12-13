"""
String extraction from compiled code:

- DEX: parse the string_ids table (exact, no noise)
- ELF / other binaries: printable ASCII runs (like `strings`)
"""

import re
import struct

MAX_DEX_STRINGS = 3_000_000

_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,}")


def dex_strings(data):
    """
    Return every string in a DEX file's string table.
    Falls back to printable-run extraction if the header is unusable.
    """
    if len(data) < 0x70 or not data.startswith(b"dex\n"):
        return printable_strings(data)

    size, offset = struct.unpack_from("<II", data, 0x38)
    if size > MAX_DEX_STRINGS or offset + size * 4 > len(data):
        return printable_strings(data)

    out = []
    n = len(data)
    for i in range(size):
        pos = struct.unpack_from("<I", data, offset + i * 4)[0]
        if pos >= n:
            continue
        # skip ULEB128 utf16 length
        for _ in range(5):
            if pos >= n:
                break
            b = data[pos]
            pos += 1
            if not b & 0x80:
                break
        end = data.find(b"\x00", pos)
        if end == -1:
            end = n
        if end - pos > 65536:
            end = pos + 65536
        # MUTF-8 is close enough to UTF-8 for scanning purposes.
        out.append(data[pos:end].decode("utf-8", errors="replace"))
    return out


def printable_strings(data, limit=2_000_000):
    out = []
    for m in _PRINTABLE_RE.finditer(data):
        out.append(m.group().decode("ascii"))
        if len(out) >= limit:
            break
    return out
