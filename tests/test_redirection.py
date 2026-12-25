import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "web"))
import redirection

# Written by the Windows console, from the test data of Samba (without the entry for a single group)
WINDOWS = r"""[version]
version = 100

[Folder_Redirection]
{B4BFCC3A-DB2C-424C-B029-7FE99A87C641} = s-1-1-0;

[{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}_s-1-1-0]
Flags = 1211
FullPath = \\server\netlogon\%USERNAME%\Desktop
"""


@pytest.mark.parametrize("settings", [
    {"root": r"\\nas\Büro$", "folders": list(redirection.FOLDERS), "restore": True},
    {"root": r"\\nas\users\all", "folders": ["Documents"], "restore": False},
    {"root": "", "folders": [], "restore": False}])
def test_roundtrip(settings):
    assert redirection.loads(redirection.dumps(**settings)) == settings


def test_reads_windows_file():
    expected = {"root": r"\\server\netlogon", "folders": ["Desktop"], "restore": False}
    assert redirection.loads(WINDOWS.encode("utf-16")) == expected
    assert redirection.loads(WINDOWS.replace("1211", "9219").encode("utf-16")) == expected  # display only


@pytest.mark.parametrize("old, new", [
    ("version = 100", "version = 300"), ("s-1-1-0;", "s-1-5-32-544;"), ("s-1-1-0;", "s-1-1-0;s-1-5-32-544"), ("1211", "2001"),
    ("1211", "1201"), ("1211", "x"), ("{B4BF", "{B4BE"), (r"\Desktop", r"\Other"), ("1211", "1211\nExcludeFolders = x"),
    ("[version]", "")])
def test_never_misreads_other_settings(old, new):
    with pytest.raises(redirection.Unsupported):
        redirection.loads(WINDOWS.replace(old, new).encode("utf-16"))
