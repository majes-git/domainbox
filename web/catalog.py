"""Common Windows 11 policies that can be set without an ADMX editor.

Each policy writes fixed registry values to Registry.pol. VALUE is replaced by the user's input
(numbers times `factor`). Policies that are not configured do not appear in the file at all.
"""
from dataclasses import dataclass

from flask_babel import gettext as _, lazy_gettext as _l

VALUE = object()
SZ, DWORD = 1, 4

_SYSTEM = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
_EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
_WINSYS = r"Software\Policies\Microsoft\Windows\System"
_WU = r"Software\Policies\Microsoft\Windows\WindowsUpdate"
_DESKTOP = r"Software\Policies\Microsoft\Windows\Control Panel\Desktop"
_TS = r"Software\Policies\Microsoft\Windows NT\Terminal Services"

SIGN_IN = _l("Sign-in and lock")
UPDATE = "Windows Update"
PRIVACY = _l("Privacy and interface")
RESTRICTIONS = _l("Restrictions")


@dataclass(frozen=True)
class Policy:
    id: str
    side: str  # "machine" or "user"
    category: str
    title: str
    entries: tuple  # (key, value name, type, data)
    help: str = ""
    kind: str = "toggle"  # toggle, number, text
    unit: str = ""
    low: int = 0
    high: int = 0
    factor: int = 1
    default: str = ""


POLICIES = (
    Policy("lock_after", "machine", SIGN_IN, _l("Lock the PC when idle"),
           ((_SYSTEM, "InactivityTimeoutSecs", DWORD, VALUE),),
           _l("Locks the screen after the given time without input."), "number", _l("minutes"), 1, 599, 60, default="10"),
    Policy("hide_last_user", "machine", SIGN_IN, _l("Do not show the last signed-in user"),
           ((_SYSTEM, "DontDisplayLastUserName", DWORD, 1),)),
    Policy("block_ms_accounts", "machine", SIGN_IN, _l("Block Microsoft accounts"),
           ((_SYSTEM, "NoConnectedUser", DWORD, 3),),
           _l("Users cannot add Microsoft accounts or sign in with them.")),
    Policy("wait_network", "machine", SIGN_IN, _l("Wait for the network at startup"),
           ((r"Software\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon", "SyncForegroundPolicy", DWORD, 1),),
           _l("Policies then apply on the first start instead of the second.")),
    Policy("no_fast_startup", "machine", SIGN_IN, _l("Turn off fast startup"),
           ((_WINSYS, "HiberbootEnabled", DWORD, 0),),
           _l("With fast startup, “Shut down” is not a real restart and startup scripts do not run.")),
    Policy("wu_auto", "machine", UPDATE, _l("Install updates automatically"),
           ((_WU + r"\AU", "NoAutoUpdate", DWORD, 0), (_WU + r"\AU", "AUOptions", DWORD, 4),
            (_WU + r"\AU", "ScheduledInstallDay", DWORD, 0), (_WU + r"\AU", "ScheduledInstallTime", DWORD, VALUE)),
           _l("Downloads updates daily and installs them at the given hour (0 to 23)."), "number", _l("o'clock"), 0, 23, default="3"),
    Policy("wu_no_reboot", "machine", UPDATE, _l("No automatic restart while someone is signed in"),
           ((_WU + r"\AU", "NoAutoRebootWithLoggedOnUsers", DWORD, 1),),
           _l("Only takes effect together with “Install updates automatically”.")),
    Policy("wu_defer_feature", "machine", UPDATE, _l("Defer feature updates"),
           ((_WU, "DeferFeatureUpdates", DWORD, 1), (_WU, "DeferFeatureUpdatesPeriodInDays", DWORD, VALUE)),
           _l("Postpones new Windows versions such as 25H2."), "number", _l("days"), 1, 365, default="90"),
    Policy("wu_defer_quality", "machine", UPDATE, _l("Defer quality updates"),
           ((_WU, "DeferQualityUpdates", DWORD, 1), (_WU, "DeferQualityUpdatesPeriodInDays", DWORD, VALUE)),
           _l("Postpones the monthly security updates."), "number", _l("days"), 1, 30, default="3"),
    Policy("block_usb", "machine", _l("Devices"), _l("Block all removable storage"),
           ((r"Software\Policies\Microsoft\Windows\RemovableStorageDevices", "Deny_All", DWORD, 1),),
           _l("No access to USB sticks, external drives and CDs.")),
    Policy("rdp", "machine", _l("Remote access"), _l("Allow Remote Desktop"),
           ((_TS, "fDenyTSConnections", DWORD, 0), (_TS, "UserAuthentication", DWORD, 1)),
           _l("With network level authentication. Windows Firewall must allow RDP as well.")),
    Policy("telemetry", "machine", PRIVACY, _l("Send required diagnostic data only"),
           ((r"Software\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", DWORD, 1),)),
    Policy("no_widgets", "machine", PRIVACY, _l("Turn off taskbar widgets"),
           ((r"Software\Policies\Microsoft\Dsh", "AllowNewsAndInterests", DWORD, 0),)),
    Policy("no_onedrive", "machine", PRIVACY, _l("Prevent OneDrive for file storage"),
           ((r"Software\Policies\Microsoft\Windows\OneDrive", "DisableFileSyncNGSC", DWORD, 1),)),
    Policy("screensaver", "user", SIGN_IN, _l("Password-protected screen saver"),
           ((_DESKTOP, "ScreenSaveActive", SZ, "1"), (_DESKTOP, "ScreenSaverIsSecure", SZ, "1"),
            (_DESKTOP, "ScreenSaveTimeOut", SZ, VALUE)),
           _l("Starts after the given time and then asks for the password."), "number", _l("minutes"), 1, 599, 60, default="10"),
    Policy("wallpaper", "user", "Desktop", _l("Set the desktop wallpaper"),
           ((_SYSTEM, "Wallpaper", SZ, VALUE), (_SYSTEM, "WallpaperStyle", SZ, "10")),
           _l(r"Path that all PCs can read, e.g. \\nas\images\wallpaper.jpg"), "text"),
    Policy("no_control_panel", "user", RESTRICTIONS, _l("Block Control Panel and Settings"),
           ((_EXPLORER, "NoControlPanel", DWORD, 1),)),
    Policy("no_regedit", "user", RESTRICTIONS, _l("Block the Registry Editor"),
           ((_SYSTEM, "DisableRegistryTools", DWORD, 1),)),
    Policy("no_cmd", "user", RESTRICTIONS, _l("Block the command prompt"),
           ((_WINSYS, "DisableCMD", DWORD, 2),), _l("Batch scripts still run.")),
)


def current_value(policy, values):
    """Current setting from {(key, name): data}, or None if not configured."""
    result = "1"
    for key, name, _type, expected in policy.entries:
        if (key.lower(), name.lower()) not in values:
            return None
        found = values[(key.lower(), name.lower())]
        if expected is VALUE:
            result = str(int(found) // policy.factor) if policy.kind == "number" else str(found)
        elif str(found) != str(expected):
            return None
    return result


def build(policy, raw):
    """Registry entries for an input. Raises ValueError with a readable message."""
    raw = (raw or "").strip()
    if policy.kind == "number":
        if not raw.isascii() or not raw.isdigit() or not policy.low <= int(raw) <= policy.high:
            raise ValueError(_("%(label)s: please enter a value from %(low)s to %(high)s.",
                               label=policy.title, low=policy.low, high=policy.high))
        value = int(raw) * policy.factor
    else:
        if policy.kind == "text" and (not raw or len(raw) > 500):
            raise ValueError(_("%(label)s: please enter a value.", label=policy.title))
        value = raw
    return [(key, name, kind, (str(value) if kind == SZ else value) if data is VALUE else data)
            for key, name, kind, data in policy.entries]
