import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "web"))
import regpol

ENTRIES = [("Software\\Tést", "Text", 1, "Grüße;[]"), ("K", "Zahl", 4, 0xFFFFFFFF), ("K", "Leer", 1, ""),
           ("K", "Binär", 3, b"\0\1;\0]\0"), ("K", "Multi", 7, "a\0b\0\0".encode("utf-16-le"))]


def test_roundtrip():
    assert regpol.loads(regpol.dumps(ENTRIES)) == ENTRIES
    assert regpol.loads(regpol.dumps([])) == []


def test_damaged_file():
    data = regpol.dumps(ENTRIES)
    for bad in (b"", b"xxxx", data[:-3], data[:40], data + b"x"):
        with pytest.raises(ValueError):
            regpol.loads(bad)
