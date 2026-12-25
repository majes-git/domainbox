"""Access to Active Directory over LDAP with Kerberos."""
import os
import re
import uuid
from datetime import datetime, timedelta, timezone

import ldb
from flask_babel import gettext as _, lazy_gettext as _l
from samba import dsdb, param
from samba.credentials import MUST_USE_KERBEROS, SPECIFIED, Credentials
from samba.dcerpc import security
from samba.ndr import ndr_unpack
from samba.samdb import SamDB

SMB_CONF = "/etc/samba/smb.conf"
UAC_DISABLED = 0x2
UAC_NEVER_EXPIRES = 0x10000
UAC_DC = 0x2000 | 0x4000000  # writable or read-only domain controller
NAME = re.compile(r"[^\"/\\\[\]:;|=,+*?<>@#\x00-\x1f]+")
UNC = re.compile(r"\\\\[A-Za-z0-9._-]+(\\[^\\/:*?\"<>|%\x00-\x1f]+)+")  # \\server\share\folder
TICKS = 10_000_000  # AD counts in units of 100 nanoseconds

GROUP_TYPES = {
    "global": (_l("Global"), dsdb.GTYPE_SECURITY_GLOBAL_GROUP),
    "domainlocal": (_l("Domain local"), dsdb.GTYPE_SECURITY_DOMAIN_LOCAL_GROUP),
    "universal": (_l("Universal"), dsdb.GTYPE_SECURITY_UNIVERSAL_GROUP),
}


class DirectoryError(Exception):
    """Error with a (translated) message meant for the admin."""


def explain(exc):
    """Turns LDB and Samba errors into understandable messages."""
    text = str(exc.args[1]) if isinstance(exc, ldb.LdbError) and len(exc.args) > 1 else str(exc)
    low = text.lower()
    code = exc.args[0] if isinstance(exc, ldb.LdbError) else None
    if "password" in low and any(w in low for w in ("complex", "length", "short", "history", "restrict", "too young")):
        return _("The password does not meet the password policy of the domain (length, complexity or used before).")
    if code == ldb.ERR_ENTRY_ALREADY_EXISTS or "already exists" in low or "already in use" in low:
        return _("An object with this name already exists.")
    if code == ldb.ERR_INSUFFICIENT_ACCESS_RIGHTS or "access_denied" in low or "insufficient access" in low:
        return _("The signed-in account does not have permission to do this.")
    if code == ldb.ERR_NO_SUCH_OBJECT:
        return _("This object no longer exists.")
    if code == ldb.ERR_NOT_ALLOWED_ON_NON_LEAF:
        return _("This object still contains other objects and cannot be deleted.")
    return _("The server rejected the change: %(reason)s", reason=text.strip()[:300])


def text(msg, attr, default=""):
    return str(msg[attr][0]) if attr in msg else default


def number(msg, attr, default=0):
    return int(str(msg[attr][0])) if attr in msg else default


def filetime(value):
    if value <= 0 or value >= 0x7FFFFFFFFFFFFFFF:
        return None
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)


def guid_of(msg):
    return str(uuid.UUID(bytes_le=bytes(msg["objectGUID"][0])))


def check_name(value, limit):
    value = (value or "").strip()
    if not NAME.fullmatch(value) or len(value) > limit or value.endswith("."):
        raise DirectoryError(_("The name is missing or contains invalid characters (at most %(limit)s characters).", limit=limit))
    return value


def check_unc(value):
    """A path on a file server without a trailing backslash. An empty value stays empty."""
    value = (value or "").strip().rstrip("\\")
    if value and (len(value) > 200 or not UNC.fullmatch(value)):
        raise DirectoryError(_("Please enter a network path such as %(example)s.", example=r"\\nas\share"))
    return value


class Directory:
    def __init__(self, ticket, username, host=None):
        self.ticket, self.username = ticket, username
        self.lp = param.LoadParm()
        self.lp.load(SMB_CONF)
        self.creds = Credentials()
        self.creds.guess(self.lp)
        self.creds.set_kerberos_state(MUST_USE_KERBEROS)
        self.creds.set_named_ccache(f"FILE:{ticket}", SPECIFIED, self.lp)
        self.host = host or os.environ["DC_FQDN"]
        try:
            self.sam = SamDB(url=f"ldap://{self.host}", lp=self.lp, credentials=self.creds)
        except ldb.LdbError as exc:
            raise DirectoryError(explain(exc)) from exc
        self.base = str(self.sam.domain_dn())

    # --- Search ------------------------------------------------------------
    def search(self, expression, attrs, base=None, scope=ldb.SCOPE_SUBTREE, controls=None):
        controls = list(controls or [])
        if scope != ldb.SCOPE_BASE:
            controls.append("paged_results:1:1000")
        return list(self.sam.search(base=base or self.base, scope=scope, expression=expression,
                                    attrs=attrs, controls=controls))

    def by_guid(self, guid, object_filter, attrs):
        try:
            raw = uuid.UUID(guid).bytes_le
        except ValueError:
            raise DirectoryError(_("This object no longer exists.")) from None
        escaped = "".join(f"\\{b:02x}" for b in raw)
        found = self.search(f"(&(objectGUID={escaped}){object_filter})", ["*", *attrs])
        if not found:
            raise DirectoryError(_("This object no longer exists."))
        return found[0]

    def is_admin(self):
        """Direct and nested membership in the admin group."""
        name = os.environ.get("WEB_ADMIN_GROUP", "Domain Admins")
        user = self.search(f"(&(objectClass=user)(sAMAccountName={ldb.binary_encode(self.username)}))", ["sAMAccountName"])
        group = self.search(f"(&(objectClass=group)(sAMAccountName={ldb.binary_encode(name)}))", ["objectSid"])
        if not user or not group:
            return False
        tokens = self.search("(objectClass=*)", ["tokenGroups"], base=user[0].dn, scope=ldb.SCOPE_BASE)[0]
        return bytes(group[0]["objectSid"][0]) in [bytes(sid) for sid in tokens.get("tokenGroups", [])]

    # --- Shared -------------------------------------------------------------
    def summary(self, msg):
        uac = number(msg, "userAccountControl")
        return {
            "guid": guid_of(msg),
            "dn": str(msg.dn),
            "name": text(msg, "displayName") or text(msg, "name"),
            "account": text(msg, "sAMAccountName"),
            "description": text(msg, "description"),
            "parent": self.short(msg.dn.parent()),
            "parent_dn": str(msg.dn.parent()),
            "critical": text(msg, "isCriticalSystemObject") == "TRUE",
            "disabled": bool(uac & UAC_DISABLED),
            "last_logon": filetime(number(msg, "lastLogonTimestamp")),
            "created": text(msg, "whenCreated"),
            "uac": uac,
        }

    def short(self, dn):
        """OU=Office,OU=Berlin,DC=... becomes Berlin / Office."""
        dn = dn if isinstance(dn, ldb.Dn) else ldb.Dn(self.sam, dn)
        parts = [dn.get_component_value(i) for i in range(len(dn)) if dn.get_component_name(i).upper() != "DC"]
        return " / ".join(reversed(parts)) or _("Entire domain")

    def modify(self, dn, changes):
        """changes: attribute -> value or None. Empty values delete the attribute."""
        msg = ldb.Message(dn if isinstance(dn, ldb.Dn) else ldb.Dn(self.sam, str(dn)))
        for attr, value in changes.items():
            value = [] if value in (None, "") else str(value)
            msg[attr] = ldb.MessageElement(value, ldb.FLAG_MOD_REPLACE, attr)
        self.sam.modify(msg)

    def move(self, msg, parent_dn):
        if parent_dn.lower() not in {c["dn"].lower() for c in self.containers()}:
            raise DirectoryError(_("The selected organizational unit does not exist."))
        target = ldb.Dn(self.sam, parent_dn)
        if msg.dn.parent() == target:
            return
        new = ldb.Dn(self.sam, "X=Y")
        new.set_component(0, msg.dn.get_rdn_name(), msg.dn.get_rdn_value())
        new.add_base(target)
        self.sam.rename(msg.dn, new)

    def set_enabled(self, msg, enabled):
        if not enabled:
            self._protect(msg)
        uac = number(msg, "userAccountControl")
        self.modify(msg.dn, {"userAccountControl": uac & ~UAC_DISABLED if enabled else uac | UAC_DISABLED})

    def _protect(self, msg):
        if text(msg, "sAMAccountName").lower() == self.username.lower():
            raise DirectoryError(_("You cannot disable or delete your own account."))
        if text(msg, "isCriticalSystemObject") == "TRUE" or number(msg, "userAccountControl") & UAC_DC:
            raise DirectoryError(_("This system object cannot be disabled or deleted."))

    def delete(self, msg):
        self._protect(msg)
        # Computers can have child objects, e.g. BitLocker keys
        self.sam.delete(msg.dn, ["tree_delete:1"] if "computer" in [str(c) for c in msg["objectClass"]] else [])

    # --- Organizational units ------------------------------------------------
    def ous(self):
        found = self.search("(objectClass=organizationalUnit)", ["name", "description", "objectGUID", "isCriticalSystemObject"])
        result = [self.summary(m) | {"depth": len(m.dn) - len(ldb.Dn(self.sam, self.base)) - 1} for m in found]
        return sorted(result, key=lambda o: self.short(o["dn"]).lower())

    def containers(self):
        """Targets for new objects: default containers and all OUs."""
        standard = [{"dn": f"CN={n},{self.base}", "label": n} for n in ("Users", "Computers")]
        return standard + [{"dn": o["dn"], "label": self.short(o["dn"])} for o in self.ous()]

    def create_ou(self, name, parent_dn, description):
        name = check_name(name, 64)
        parents = {self.base.lower()} | {o["dn"].lower() for o in self.ous()}
        if parent_dn.lower() not in parents:
            raise DirectoryError(_("The parent organizational unit does not exist."))
        dn = ldb.Dn(self.sam, "X=Y")
        dn.set_component(0, "OU", name)
        dn.add_base(ldb.Dn(self.sam, parent_dn))
        self.sam.create_ou(dn, description=description or None)

    # --- Users ----------------------------------------------------------------
    USER_FILTER = "(&(objectCategory=person)(objectClass=user))"
    USER_FIELDS = ("givenName", "sn", "displayName", "mail", "telephoneNumber", "department", "title", "description", "profilePath")

    def users(self, query=""):
        term = ldb.binary_encode(query)
        extra = f"(|(sAMAccountName=*{term}*)(displayName=*{term}*)(mail=*{term}*))" if query else ""
        found = self.search(f"(&{self.USER_FILTER}{extra})",
                            ["objectGUID", "sAMAccountName", "displayName", "name", "mail", "description",
                             "userAccountControl", "lastLogonTimestamp", "isCriticalSystemObject", "lockoutTime"])
        # krbtgt is an internal account and must never be touched
        return sorted((self.summary(m) | {"mail": text(m, "mail"), "locked": number(m, "lockoutTime") > 0}
                       for m in found if text(m, "sAMAccountName") != "krbtgt"),
                      key=lambda u: u["name"].lower())

    def user(self, guid):
        msg = self.by_guid(guid, self.USER_FILTER,
                           ["msDS-User-Account-Control-Computed", "msDS-UserPasswordExpiryTimeComputed"])
        if text(msg, "sAMAccountName") == "krbtgt":
            raise DirectoryError(_("This system account is not managed here."))
        data = self.summary(msg)
        data["fields"] = {f: text(msg, f) for f in self.USER_FIELDS}
        data["locked"] = bool(number(msg, "msDS-User-Account-Control-Computed") & 0x10)
        data["never_expires"] = bool(data["uac"] & UAC_NEVER_EXPIRES)
        data["must_change"] = number(msg, "pwdLastSet", -1) == 0
        data["password_expires"] = filetime(number(msg, "msDS-UserPasswordExpiryTimeComputed"))
        data["groups"] = self.groups_of(msg)
        return msg, data

    def create_user(self, form):
        account = check_name(form.get("account"), 20)
        if " " in account:
            raise DirectoryError(_("The logon name must not contain spaces."))
        given, surname = form.get("givenName", "").strip(), form.get("sn", "").strip()
        parent = form.get("parent", "")
        prefix = self._relative(parent)
        self.sam.newuser(account, form.get("password", ""),
                         force_password_change_at_next_login_req=bool(form.get("must_change")),
                         userou=prefix, givenname=given or None, surname=surname or None,
                         mailaddress=form.get("mail", "").strip() or None,
                         description=form.get("description", "").strip() or None)
        return self.guid_by_account(account)

    def _relative(self, parent_dn):
        """newuser and friends expect the target container without the domain part."""
        if parent_dn.lower() not in {c["dn"].lower() for c in self.containers()}:
            raise DirectoryError(_("The selected organizational unit does not exist."))
        return parent_dn[:-len(self.base) - 1]

    def guid_by_account(self, account):
        return guid_of(self.search(f"(sAMAccountName={ldb.binary_encode(account)})", ["objectGUID"])[0])

    def update_user(self, msg, form):
        changes = {f: form.get(f, "").strip() for f in self.USER_FIELDS
                   if form.get(f, "").strip() != text(msg, f)}
        if "profilePath" in changes:
            changes["profilePath"] = self._profile_path(changes["profilePath"], text(msg, "sAMAccountName"))
        uac = number(msg, "userAccountControl")
        wanted = uac | UAC_NEVER_EXPIRES if form.get("never_expires") else uac & ~UAC_NEVER_EXPIRES
        if wanted != uac:
            changes["userAccountControl"] = wanted
        if changes:
            self.modify(msg.dn, changes)

    @staticmethod
    def _profile_path(value, account):
        # Like the Windows console, which also stores the name instead of the variable
        path = check_unc(re.sub("%username%", lambda _match: account, value, flags=re.IGNORECASE))
        if re.search(r"\.V\d$", path, re.IGNORECASE):
            raise DirectoryError(_("Leave out the ending such as .V6 in the profile path. Windows adds it by itself."))
        return path

    def set_password(self, msg, password, must_change):
        name = ldb.binary_encode(text(msg, "sAMAccountName"))
        self.sam.setpassword(f"(sAMAccountName={name})", password, force_change_at_next_login=must_change)
        self.unlock(msg)

    def unlock(self, msg):
        if number(msg, "lockoutTime"):
            self.modify(msg.dn, {"lockoutTime": 0})

    # --- Groups ----------------------------------------------------------------
    def groups(self, query=""):
        term = ldb.binary_encode(query)
        extra = f"(|(sAMAccountName=*{term}*)(description=*{term}*))" if query else ""
        found = self.search(f"(&(objectClass=group){extra})",
                            ["objectGUID", "sAMAccountName", "name", "description", "isCriticalSystemObject",
                             "groupType", "member"])
        return sorted((self.summary(m) | {"members": len(m.get("member", [])),
                                          "builtin": bool(number(m, "groupType") & 1)} for m in found),
                      key=lambda g: (g["critical"], g["account"].lower()))

    def group(self, guid):
        msg = self.by_guid(guid, "(objectClass=group)", [])
        data = self.summary(msg)
        data["members"] = []
        for dn in msg.get("member", []):
            try:
                found = self.search("(objectClass=*)", ["objectGUID", "objectClass", "sAMAccountName", "displayName", "name"],
                                    base=ldb.Dn(self.sam, dn.decode()), scope=ldb.SCOPE_BASE)[0]
            except ldb.LdbError:
                continue
            classes = [str(c) for c in found["objectClass"]]
            kind = "computer" if "computer" in classes else "group" if "group" in classes else "user"
            data["members"].append(self.summary(found) | {"kind": kind})
        data["members"].sort(key=lambda m: m["name"].lower())
        return msg, data

    def groups_of(self, msg):
        sid = ndr_unpack(security.dom_sid, bytes(msg["objectSid"][0]))
        primary = f"{str(sid).rsplit('-', 1)[0]}-{number(msg, 'primaryGroupID')}"
        member = ldb.binary_encode(str(msg.dn))
        found = self.search(f"(&(objectClass=group)(|(member={member})(objectSid={primary})))",
                            ["objectGUID", "sAMAccountName", "name", "objectSid"])
        return sorted((self.summary(m) | {"primary": str(ndr_unpack(security.dom_sid, bytes(m["objectSid"][0]))) == primary}
                       for m in found), key=lambda g: g["account"].lower())

    def create_group(self, form):
        name = check_name(form.get("name"), 64)
        kind = GROUP_TYPES.get(form.get("type"), GROUP_TYPES["global"])[1]
        self.sam.newgroup(name, groupou=self._relative(form.get("parent", "")), grouptype=kind,
                          description=form.get("description", "").strip() or None)
        return self.guid_by_account(name)

    def add_member(self, group_msg, account):
        found = self.search(f"(&(|(objectClass=user)(objectClass=group))(sAMAccountName={ldb.binary_encode(account.strip())}))", ["sAMAccountName"])
        if not found:
            raise DirectoryError(_("“%(name)s” was not found.", name=account))
        self._change_member(group_msg.dn, found[0].dn, ldb.FLAG_MOD_ADD)

    def remove_member(self, group_msg, member_guid):
        member = self.by_guid(member_guid, "(objectClass=*)", [])
        admins = f"{self.sam.get_domain_sid()}-{security.DOMAIN_RID_ADMINS}"
        own = text(member, "sAMAccountName").lower() == self.username.lower()
        if own and str(ndr_unpack(security.dom_sid, bytes(group_msg["objectSid"][0]))) == admins:
            raise DirectoryError(_("You cannot remove your own account from “Domain Admins”."))
        self._change_member(group_msg.dn, member.dn, ldb.FLAG_MOD_DELETE)

    def _change_member(self, group_dn, member_dn, flag):
        msg = ldb.Message(group_dn)
        msg["member"] = ldb.MessageElement(str(member_dn), flag, "member")
        self.sam.modify(msg)

    # --- Computers ---------------------------------------------------------------
    def computers(self, query=""):
        term = ldb.binary_encode(query)
        extra = f"(|(name=*{term}*)(description=*{term}*))" if query else ""
        found = self.search(f"(&(objectClass=computer){extra})",
                            ["objectGUID", "sAMAccountName", "name", "description", "userAccountControl",
                             "lastLogonTimestamp", "operatingSystem", "operatingSystemVersion", "isCriticalSystemObject"])
        return sorted((self._computer(m) for m in found), key=lambda c: c["name"].lower())

    def _computer(self, msg):
        return self.summary(msg) | {"name": text(msg, "name"), "os": text(msg, "operatingSystem"),
                                    "os_version": text(msg, "operatingSystemVersion"),
                                    "is_dc": bool(number(msg, "userAccountControl") & UAC_DC)}

    def computer(self, guid):
        msg = self.by_guid(guid, "(objectClass=computer)", [])
        return msg, self._computer(msg) | {"dns": text(msg, "dNSHostName"), "groups": self.groups_of(msg)}

    def create_computer(self, form):
        name = (form.get("name") or "").strip().upper()
        if not re.fullmatch(r"[A-Z0-9]([A-Z0-9-]{0,13}[A-Z0-9])?", name):
            raise DirectoryError(_("A computer name has at most 15 characters: letters, digits and hyphens."))
        self.sam.newcomputer(name, computerou=self._relative(form.get("parent", "")),
                             description=form.get("description", "").strip() or None)
        return self.guid_by_account(f"{name}$")

    # --- Password policy ------------------------------------------------------------
    def password_policy(self):
        msg = self.search("(objectClass=*)", ["minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge", "pwdProperties",
                                              "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow"],
                          scope=ldb.SCOPE_BASE)[0]
        max_age = -number(msg, "maxPwdAge")
        duration = -number(msg, "lockoutDuration")
        return {
            "length": number(msg, "minPwdLength"),
            "history": number(msg, "pwdHistoryLength"),
            "complexity": bool(number(msg, "pwdProperties") & 1),
            "max_age": 0 if max_age >= 2**63 else max_age // (86400 * TICKS),
            "threshold": number(msg, "lockoutThreshold"),
            "duration": 0 if duration >= 2**63 else duration // (60 * TICKS),
            "properties": number(msg, "pwdProperties"),
        }

    def set_password_policy(self, form):
        limits = {"length": (0, 14, _("Minimum length")), "history": (0, 24, _("History")), "max_age": (0, 999, _("Maximum age")),
                  "threshold": (0, 999, _("Lockout threshold")), "duration": (1, 1440, _("Lockout duration"))}
        values = {}
        for key, (low, high, label) in limits.items():
            try:
                values[key] = int(form.get(key, ""))
            except ValueError:
                values[key] = -1
            if not low <= values[key] <= high:
                raise DirectoryError(_("%(label)s: please enter a value from %(low)s to %(high)s.", label=label, low=low, high=high))
        properties = self.password_policy()["properties"]
        minutes = -values["duration"] * 60 * TICKS
        self.modify(self.base, {
            "minPwdLength": values["length"], "pwdHistoryLength": values["history"],
            # Minimum age 0, so that a freshly set initial password can be changed right away
            "minPwdAge": 0,
            "maxPwdAge": -values["max_age"] * 86400 * TICKS if values["max_age"] else -(2**63),
            "pwdProperties": properties | 1 if form.get("complexity") else properties & ~1,
            "lockoutThreshold": values["threshold"],
            "lockoutDuration": minutes, "lockOutObservationWindow": minutes,
        })
