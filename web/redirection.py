"""Reads and writes fdeploy1.ini, the folder redirection settings of a group policy (MS-GPFR, version one).

Windows does not offer this as registry values. Only the "basic" kind of the Windows console is supported:
one share for everyone, with a folder for each user below it.
"""
import re

FILE = r"User\Documents & Settings\fdeploy1.ini"
OLD_FILE = r"User\Documents & Settings\fdeploy.ini"  # for Windows XP, ignored by Windows 11 if FILE exists
EVERYONE = "S-1-1-0"
# Known folder and the name of the directory in the share, as in the Windows console
FOLDERS = {
    "Desktop": "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",
    "Documents": "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",
    "Pictures": "{33E28130-4E1E-4676-835A-98395C3BC3BB}",
    "Music": "{4BD8D571-6D19-48D3-BE97-422220080E43}",
    "Videos": "{18989B1D-99B5-455B-841C-AB7C74E4DDFC}",
    "Downloads": "{374DE290-123F-4565-9164-39C4925E467B}",
}
MOVE_CONTENTS, EXCLUSIVE, RESTORE, CHECK_OWNER, TO_PATH = 0x1, 0x10, 0x20, 0x200, 0x1000
DISPLAY_ONLY = 0x8 | 0x8000  # ignored by Windows PCs
DEFAULT_FLAGS = TO_PATH | CHECK_OWNER | EXCLUSIVE | MOVE_CONTENTS  # default of the Windows console


class Unsupported(ValueError):
    """The file contains something that only the Windows console can edit."""


def _sections(data):
    try:
        lines = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise Unsupported("unknown encoding") from exc
    sections, current = {}, None
    for line in filter(None, map(str.strip, lines)):
        if match := re.fullmatch(r"\[(.+)\]", line):
            current = sections.setdefault(match.group(1).upper(), {})
        elif current is None or "=" not in line:
            raise Unsupported("not an INI file")
        else:
            key, value = line.split("=", 1)
            current[key.strip().upper()] = value.strip()
    return sections


def loads(data):
    """{"root": share, "folders": [names], "restore": bool}. Raises Unsupported for anything dumps() cannot write."""
    sections = _sections(data)
    if sections.pop("VERSION", {}).get("VERSION") != "100":
        raise Unsupported("unknown version")
    names = {guid: name for name, guid in FOLDERS.items()}
    folders, roots, restore = [], set(), set()
    for guid, groups in sections.pop("FOLDER_REDIRECTION", {}).items():
        name, section = names.get(guid), sections.pop(f"{guid}_{EVERYONE}", {})
        if not name or [g.strip().upper() for g in groups.split(";") if g.strip()] != [EVERYONE]:
            raise Unsupported("other folder or group")
        try:
            flags = int(section.pop("FLAGS", ""), 16) & ~DISPLAY_ONLY
        except ValueError:
            raise Unsupported("invalid flags") from None
        path, suffix = section.pop("FULLPATH", ""), rf"\%USERNAME%\{name}"
        if flags & ~RESTORE != DEFAULT_FLAGS or section or not path.upper().endswith(suffix.upper()):
            raise Unsupported("other options")
        folders.append(name)
        roots.add(path[:-len(suffix)])
        restore.add(bool(flags & RESTORE))
    if sections or len(roots) > 1 or len(restore) > 1:
        raise Unsupported("different options for each folder")
    return {"root": roots.pop() if roots else "", "folders": [n for n in FOLDERS if n in folders],
            "restore": True in restore}


def dumps(root, folders, restore):
    flags = DEFAULT_FLAGS | (RESTORE if restore else 0)
    lines = ["[version]", "version=100", "[Folder_Redirection]", *(f"{FOLDERS[n]}={EVERYONE.lower()};" for n in folders)]
    for name in folders:
        lines += [f"[{FOLDERS[name]}_{EVERYONE.lower()}]", f"Flags={flags:x}", rf"FullPath={root}\%USERNAME%\{name}"]
    return b"\xff\xfe" + "".join(f"{line}\r\n" for line in lines).encode("utf-16-le")
