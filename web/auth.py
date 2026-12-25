"""Sign-in with an AD account.

kinit obtains a Kerberos ticket at sign-in. The password is not stored, only the ticket is kept
in /run for the duration of the session. All changes use this ticket, so the AD permissions of
the signed-in account always apply.
"""
import fcntl
import json
import os
import re
import secrets
import subprocess
import time

from flask_babel import gettext as _

from directory import Directory, DirectoryError

RUN_DIR = "/run/web"
SESSION_DIR = f"{RUN_DIR}/sessions"
IDLE_SECONDS = 30 * 60
MAX_FAILURES = 5
FAILURE_WINDOW = 5 * 60
USERNAME = re.compile(r"[^\s\"/\\\[\]:;|=,+*?<>@\x00-\x1f]{1,64}")


class LoginError(Exception):
    pass


def ticket_path(sid):
    if not re.fullmatch(r"[0-9a-f]{64}", sid or ""):
        return None
    return f"{SESSION_DIR}/{sid}"


def _throttle(key, failed=None):
    """Counts failed attempts per address and per account, shared by all workers."""
    now = time.time()
    with open(f"{RUN_DIR}/failures.json", "a+", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        handle.seek(0)
        try:
            data = json.load(handle)
        except ValueError:
            data = {}
        data = {k: [t for t in v if now - t < FAILURE_WINDOW] for k, v in data.items()}
        data = {k: v for k, v in data.items() if v}
        if failed is True:
            data.setdefault(key, []).append(now)
        elif failed is False:
            data.pop(key, None)
        handle.seek(0)
        handle.truncate()
        json.dump(data, handle)
        return len(data.get(key, []))


def _cleanup():
    for entry in os.scandir(SESSION_DIR):
        try:
            if time.time() - entry.stat().st_mtime > IDLE_SECONDS:
                os.unlink(entry.path)
        except FileNotFoundError:
            pass


def login(username, password, address):
    """Returns (session ID, account name) or raises LoginError."""
    # DOMAIN\name and name@realm are both common notations
    username = username.strip().rsplit("\\", 1)[-1].split("@", 1)[0]
    if not USERNAME.fullmatch(username) or username.startswith("-") or not password or "\n" in password:
        raise LoginError(_("The user name or password is incorrect."))
    keys = (f"ip:{address}", f"user:{username.lower()}")
    if any(_throttle(key) >= MAX_FAILURES for key in keys):
        raise LoginError(_("Too many failed attempts. Please try again in 5 minutes."))

    _cleanup()
    sid = secrets.token_hex(32)
    path = ticket_path(sid)
    realm = os.environ["REALM"].upper()
    result = subprocess.run(
        ["kinit", "-c", f"FILE:{path}", f"{username}@{realm}"],
        input=password + "\n", capture_output=True, text=True, timeout=30,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    if result.returncode:
        logout(sid)
        error = result.stderr.lower()
        # If the password has expired, kinit asks for a new one and gives up without input
        if "password has expired" in error or "expired" in result.stdout.lower():
            raise LoginError(_("The password has expired or must be changed. "
                               "Please change it on a Windows PC first."))
        if "cannot contact any kdc" in error or "skew" in error:
            raise LoginError(_("The domain service is not ready yet. Please try again in a moment."))
        for key in keys:
            _throttle(key, failed=True)
        raise LoginError(_("The user name or password is incorrect."))
    try:
        allowed = Directory(path, username).is_admin()
    except DirectoryError:
        logout(sid)
        raise LoginError(_("Signing in to the directory failed.")) from None
    if not allowed:
        logout(sid)
        for key in keys:
            _throttle(key, failed=True)
        raise LoginError(_("This account is not allowed to manage the domain."))
    for key in keys:
        _throttle(key, failed=False)
    return sid, username


def second_factor_blocked(username):
    return _throttle(f"mfa:{username.lower()}") >= MAX_FAILURES


def second_factor_result(username, correct):
    """Counted separately, because every correct password resets the counter of the account."""
    _throttle(f"mfa:{username.lower()}", failed=not correct)


def open_session(sid, username):
    """Directory connection for a valid session, otherwise None."""
    path = ticket_path(sid)
    try:
        if not path or time.time() - os.stat(path).st_mtime > IDLE_SECONDS:
            return None
        directory = Directory(path, username)
        # Checked on every request: anyone removed from the admin group is out immediately
        if not directory.is_admin():
            return None
        os.utime(path)
        return directory
    except (OSError, DirectoryError):
        return None


def logout(sid):
    path = ticket_path(sid)
    if path:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
