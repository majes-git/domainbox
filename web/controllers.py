"""Several domain controllers: state for the overview, and the DC on which group policies are edited."""
import json
import os
import socket
import time
from datetime import datetime, timezone

import ldb
from flask_babel import gettext as _

from directory import Directory, DirectoryError, text

STATUS = "/run/dc-status.json"  # written by dc-sync
STALE = 60 * 60  # Samba replicates at least every 5 minutes


def moment(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc) if seconds else None


def overview():
    """All DCs with their state as seen from this one. Empty until dc-sync has run for the first time."""
    try:
        with open(STATUS, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    result = []
    for item in data["controllers"]:
        if item["own"]:
            state = "own"
        elif not item["reachable"]:
            state = "unreachable"
        elif not item["last_success"]:
            state = "pending"
        elif time.time() - item["last_success"] > STALE:
            state = "failing"
        else:
            state = "ok"
        copied = data["sysvol"] if item["own"] and not item["main"] else None
        result.append(item | {"state": state, "last_success": moment(item["last_success"]),
                              "policies": copied and {"failed": bool(copied["error"]), "last_success": moment(copied["last_success"])}})
    return result


def main_dc(directory):
    """Host name of the main DC (PDC emulator). Only its SYSVOL is copied to the others."""
    owner = directory.search("(objectClass=*)", ["fSMORoleOwner"], scope=ldb.SCOPE_BASE)[0]
    server = ldb.Dn(directory.sam, text(owner, "fSMORoleOwner")).parent()
    return text(directory.search("(objectClass=*)", ["dNSHostName"], base=server, scope=ldb.SCOPE_BASE)[0], "dNSHostName").lower()


def policy_directory(directory):
    """Connection to the main DC for group policies, or None if it cannot be reached."""
    try:
        host = main_dc(directory)
        if host == os.environ["DC_FQDN"].lower():
            return directory
        socket.create_connection((host, 445), timeout=3).close()
        return Directory(directory.ticket, directory.username, host)
    except (OSError, ldb.LdbError, DirectoryError):
        return None
