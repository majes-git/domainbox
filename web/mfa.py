"""Second factor for the web interface.

What an account has registered is stored in the directory, so that it applies on every DC. Each account
has one object below CN=DomainBox MFA,CN=System, named after its GUID, with one JSON record per value:
security keys, and hashes of the recovery codes. Only administrators may read these objects. "dc-mfa"
creates the container and sets its permissions.

An account without a security key signs in with the password only.
"""
import base64
import hashlib
import json
import re
import secrets
from datetime import datetime, timezone

import ldb
from flask_babel import gettext as _
from samba.dcerpc import security

from directory import DirectoryError

CONTAINER = "CN=DomainBox MFA,CN=System"
RECORDS = "serviceBindingInformation"
RECOVERY_CODES = 10
KEY_TYPES = ()  # record types that count as a security key


def normalize(code):
    """Recovery codes are shown in groups of four. Case, spaces and hyphens do not matter."""
    return re.sub(r"[\s-]", "", code).upper()


def digest(code):
    # A plain hash is enough: the codes are random with 80 bits, unlike a password
    return hashlib.sha256(normalize(code).encode()).hexdigest()


class SecondFactor:
    """The registered second factor of one account."""

    def __init__(self, directory, guid):
        self.sam = directory.sam
        self.container = ldb.Dn(self.sam, f"{CONTAINER},{directory.base}")
        self.dn = ldb.Dn(self.sam, f"CN={guid},{self.container}")
        # An account without an object has no second factor. That must not be confused with a container
        # that is missing or cannot be read, otherwise the password alone would be enough. Without read
        # permission, Samba may still return the entry, just without attributes.
        if not any("cn" in msg for msg in self._read(self.container, ["cn"])):
            raise DirectoryError(_("The data for two-step sign-in cannot be read. Please try again in a few minutes. "
                                   "If this DC was updated first, update the main domain controller as well."))
        self.reload()

    def _read(self, dn, attrs):
        try:
            return self.sam.search(base=dn, scope=ldb.SCOPE_BASE, attrs=attrs)
        except ldb.LdbError as exc:
            if exc.args[0] == ldb.ERR_NO_SUCH_OBJECT:
                return []
            raise

    def reload(self):
        found = self._read(self.dn, [RECORDS])
        self.exists = bool(found)
        self.records = []
        for raw in found[0].get(RECORDS, []) if found else []:
            self.records.append(json.loads(bytes(raw)) | {"raw": bytes(raw)})

    @property
    def keys(self):
        return sorted((r for r in self.records if r["type"] in KEY_TYPES), key=lambda r: r["added"])

    @property
    def recovery_codes_left(self):
        return sum(r["type"] == "recovery" for r in self.records)

    @property
    def active(self):
        return bool(self.keys)

    # --- Changes -------------------------------------------------------------
    def change(self, add=(), remove=()):
        """Adds and removes records in one step. Fails if a record to be removed is already gone."""
        added = [json.dumps(r, separators=(",", ":"), sort_keys=True).encode() for r in add]
        if not self.exists:
            # The schema lets every user read such objects by default, so the permissions must be set right away
            parent = self.sam.search(base=self.container, scope=ldb.SCOPE_BASE, attrs=["nTSecurityDescriptor"],
                                     controls=[f"sd_flags:1:{security.SECINFO_DACL}"])[0]
            self.sam.add({"dn": self.dn, "objectClass": "serviceConnectionPoint",
                          "nTSecurityDescriptor": bytes(parent["nTSecurityDescriptor"][0]), RECORDS: added})
        else:
            msg = ldb.Message(self.dn)
            if remove:
                msg["remove"] = ldb.MessageElement([r["raw"] for r in remove], ldb.FLAG_MOD_DELETE, RECORDS)
            if added:
                msg["add"] = ldb.MessageElement(added, ldb.FLAG_MOD_ADD, RECORDS)
            self.sam.modify(msg)
        self.reload()

    def add_key(self, record):
        """Registers a security key. Returns new recovery codes with the first one, otherwise None."""
        first = not self.active
        codes, records, old = self._new_codes() if first else (None, [], [])
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.change(add=[record | {"added": now}, *records], remove=old)
        return codes

    def remove_key(self, key_id):
        key = next((k for k in self.keys if k["id"] == key_id), None)
        if key is None:
            raise DirectoryError(_("This object no longer exists."))
        # Recovery codes are useless without a key, and must not become valid again with the next one
        self.change(remove=[key] if len(self.keys) > 1 else self.records)

    def _new_codes(self):
        plain = [base64.b32encode(secrets.token_bytes(10)).decode() for _i in range(RECOVERY_CODES)]
        old = [r for r in self.records if r["type"] == "recovery"]
        return (["-".join(re.findall("....", c)) for c in plain],
                [{"type": "recovery", "hash": digest(c)} for c in plain], old)

    def renew_recovery_codes(self):
        codes, records, old = self._new_codes()
        self.change(add=records, remove=old)
        return codes

    def reset(self):
        if self.exists:
            self.sam.delete(self.dn)
            self.reload()

    # --- Sign-in -------------------------------------------------------------
    def use_recovery_code(self, code):
        """Each code works once."""
        wanted = digest(code)
        record = next((r for r in self.records if r["type"] == "recovery" and secrets.compare_digest(r["hash"], wanted)), None)
        if record is None:
            return False
        try:
            self.change(remove=[record])
        except ldb.LdbError as exc:
            if exc.args[0] == ldb.ERR_NO_SUCH_ATTRIBUTE:  # used in another window at the same moment
                return False
            raise
        return True
