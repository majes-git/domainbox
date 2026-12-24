"""Reads and writes Registry.pol (MS-GPREG).

Deliberately avoids samba.dcerpc.preg: its objects release memory too early, which
occasionally crashes the web process while reading entries (Samba 4.23.15, Python 3.14).
"""
import struct

HEADER = b"PReg\x01\x00\x00\x00"
SZ, EXPAND_SZ, DWORD = 1, 2, 4


def _wide(text):
    return text.encode("utf-16-le")


def loads(data):
    """List of (key, value name, type, data). Strings as str, DWORD as int, anything else as bytes."""
    if data[:8] != HEADER:
        raise ValueError("Not a valid Registry.pol")
    pos, entries = 8, []

    def expect(char):
        nonlocal pos
        if data[pos:pos + 2] != _wide(char):
            raise ValueError("Registry.pol is damaged")
        pos += 2

    def string():
        nonlocal pos
        end = pos
        while data[end:end + 2] != b"\0\0":
            if end >= len(data):
                raise ValueError("Registry.pol is damaged")
            end += 2
        value = data[pos:end].decode("utf-16-le")
        pos = end + 2
        return value

    def dword():
        nonlocal pos
        if pos + 4 > len(data):
            raise ValueError("Registry.pol is damaged")
        value = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        return value

    while pos < len(data):
        expect("[")
        key = string()
        expect(";")
        name = string()
        expect(";")
        kind = dword()
        expect(";")
        size = dword()
        expect(";")
        raw = data[pos:pos + size]
        pos += size
        expect("]")
        if kind in (SZ, EXPAND_SZ) and size % 2 == 0:
            raw = raw.decode("utf-16-le").rstrip("\0")
        elif kind == DWORD and size == 4:
            raw = struct.unpack("<I", raw)[0]
        entries.append((key, name, kind, raw))
    return entries


def dumps(entries):
    out = [HEADER]
    for key, name, kind, value in entries:
        if isinstance(value, str):
            value = _wide(value + "\0")
        elif isinstance(value, int):
            value = struct.pack("<I", value)
        out += [_wide("["), _wide(key + "\0"), _wide(";"), _wide(name + "\0"), _wide(";"), struct.pack("<I", kind),
                _wide(";"), struct.pack("<I", len(value)), _wide(";"), value, _wide("]")]
    return b"".join(out)
