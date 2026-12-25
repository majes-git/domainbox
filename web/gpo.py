"""Group policies: objects and links in AD, files in SYSVOL."""
import re
import subprocess

import ldb
from flask_babel import gettext as _
from samba import NTSTATUSError
from samba.dcerpc import security
from samba.ndr import ndr_unpack
from samba.netcmd import CommandError
from samba.netcmd.gpcommon import create_directory_hier, smb_connection
from samba.ntacls import dsacl2fsacl

import catalog
import redirection
import regpol
from directory import DirectoryError, check_unc, number, text

GUID = re.compile(r"\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}")
DEFAULT_POLICIES = {"{31B2F340-016D-11D2-945F-00C04FB984F9}", "{6AC1786C-016F-11D2-945F-00C04FB984F9}"}
LINK = re.compile(r"\[LDAP://([^;\]]+);(\d+)\]", re.IGNORECASE)
NOT_FOUND = {0xC0000034, 0xC000003A, 0xC000000F, 0xC0000033}

# Client-side extension and matching admin tool. Windows ignores the files without this entry.
REGISTRY_CSE = "{35378EAC-683F-11D2-A89A-00C04FBBCFA2}"
REGISTRY_TOOL = {"machine": "{D02B1F72-3407-48AE-BA88-E8213C6761F1}", "user": "{D02B1F73-3407-48AE-BA88-E8213C6761F1}"}
SCRIPTS_CSE = "{42B5FAAE-6536-11D2-AE5A-0000F87571E3}"
SCRIPTS_TOOL = "{40B6664F-4972-11D1-A7CA-0000F87571E3}"
REDIRECTION_CSE = "{25537BA6-77A8-11D2-9B6C-0000F8080861}"
REDIRECTION_TOOL = "{88E729D6-BDC1-11D1-BD2A-00C04FB9603F}"

REG_TYPES = {"REG_SZ": 1, "REG_EXPAND_SZ": 2, "REG_DWORD": 4}
TYPE_NAMES = {1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 7: "REG_MULTI_SZ", 11: "REG_QWORD"}


def merge_extensions(current, cse, tool, present):
    """Maintains gPC*ExtensionNames: [{CSE}{tool}...], sorted by CSE in ascending order."""
    table = {}
    for block in re.findall(r"\[([^\]]*)\]", current):
        guids = [g.group(0) for g in GUID.finditer(block.upper())]
        if guids:
            table.setdefault(guids[0], set()).update(guids[1:])
    if present:
        table.setdefault(cse, set()).add(tool)
    else:
        table.pop(cse, None)
    return "".join(f"[{key}{''.join(sorted(tools))}]" for key, tools in sorted(table.items()))


class GroupPolicies:
    def __init__(self, directory):
        self.d = directory
        self.sam = directory.sam
        self.realm = directory.lp.get("realm").lower()
        self.container = f"CN=Policies,CN=System,{directory.base}"

    # --- Objects ---------------------------------------------------------------
    def all(self):
        found = self.d.search("(objectClass=groupPolicyContainer)", ["name", "displayName", "flags", "versionNumber"], base=self.container)
        links = self.links()
        return sorted((self._data(m, links) for m in found), key=lambda g: g["name"].lower())

    def _data(self, msg, links):
        gid = text(msg, "name").upper()
        version = number(msg, "versionNumber")
        return {"id": gid, "dn": str(msg.dn), "name": text(msg, "displayName", gid), "enabled": number(msg, "flags") & 3 != 3,
                "default": gid in DEFAULT_POLICIES, "links": links.get(gid, []),
                "machine_version": version & 0xFFFF, "user_version": version >> 16}

    def get(self, gid):
        if not GUID.fullmatch(gid):
            raise DirectoryError(_("This policy does not exist."))
        try:
            msg = self.d.search("(objectClass=groupPolicyContainer)", ["name", "displayName", "flags", "versionNumber"],
                                base=f"CN={gid},{self.container}", scope=ldb.SCOPE_BASE)[0]
        except (ldb.LdbError, IndexError):
            raise DirectoryError(_("This policy does not exist.")) from None
        return self._data(msg, self.links())

    def links(self):
        result = {}
        for msg in self.d.search("(gPLink=*)", ["gPLink"]):
            for dn, options in LINK.findall(text(msg, "gPLink")):
                match = GUID.search(dn.upper())
                if match:
                    result.setdefault(match.group(0), []).append(
                        {"dn": str(msg.dn), "label": self.d.short(msg.dn), "enforced": bool(int(options) & 2),
                         "disabled": bool(int(options) & 1)})
        return result

    def _tool(self, *args):
        result = subprocess.run(
            ["samba-tool", "gpo", *args, "-H", f"ldap://{self.d.host}", "--use-kerberos=required",
             f"--use-krb5-ccache={self.d.creds.get_named_ccache(self.d.lp).get_name()}"],
            capture_output=True, text=True, timeout=60)
        if result.returncode:
            message = (result.stderr or result.stdout).strip().splitlines()
            raise DirectoryError(_("samba-tool reports: %(message)s", message=message[0] if message else "?"))
        return result.stdout

    def create(self, name):
        name = (name or "").strip()
        if not 1 <= len(name) <= 100 or name.startswith("-") or not name.isprintable():
            raise DirectoryError(_("Please enter a name with at most 100 characters."))
        if any(g["name"].lower() == name.lower() for g in self.all()):
            raise DirectoryError(_("A policy with this name already exists."))
        return GUID.search(self._tool("create", name).upper()).group(0)

    def delete(self, gpo):
        if gpo["default"]:
            raise DirectoryError(_("The default policies of the domain cannot be deleted."))
        self._tool("del", gpo["id"])

    def set_enabled(self, gpo, enabled):
        self.d.modify(gpo["dn"], {"flags": 0 if enabled else 3})

    # --- Links ------------------------------------------------------------------
    def targets(self):
        return [{"dn": self.d.base, "label": _("Entire domain")}] + [{"dn": o["dn"], "label": self.d.short(o["dn"])} for o in self.d.ous()]

    def _edit_links(self, gpo, target, change):
        target = next((t["dn"] for t in self.targets() if t["dn"].lower() == target.lower()), None)
        if not target:
            raise DirectoryError(_("The selected organizational unit does not exist."))
        msg = self.d.search("(objectClass=*)", ["gPLink"], base=target, scope=ldb.SCOPE_BASE)[0]
        links = LINK.findall(text(msg, "gPLink"))
        others = [link for link in links if gpo["id"] not in link[0].upper()]
        links = change(links, others)
        self.d.modify(target, {"gPLink": "".join(f"[LDAP://{dn};{options}]" for dn, options in links)})

    def link(self, gpo, target, enforced=False):
        # In gPLink the last entry has the highest precedence. New links go first and get the lowest,
        # just like in the Windows console
        self._edit_links(gpo, target, lambda _, others: [(gpo["dn"], 2 if enforced else 0), *others])

    def unlink(self, gpo, target):
        self._edit_links(gpo, target, lambda _, others: others)

    # --- Files in SYSVOL ----------------------------------------------------------
    def files(self, gpo):
        return PolicyFiles(self, gpo)


class PolicyFiles:
    """Files of a policy. Call commit() after changes, otherwise the PCs do not pick them up."""

    def __init__(self, policies, gpo):
        self.p, self.gpo = policies, gpo
        self.root = f"{policies.realm}\\Policies\\{gpo['id']}"
        try:
            self.conn = smb_connection(policies.d.host, "sysvol", policies.d.lp, policies.d.creds)
        except CommandError as exc:
            raise DirectoryError(_("The SYSVOL share cannot be reached.")) from exc
        sam = policies.sam
        flags = security.SECINFO_OWNER | security.SECINFO_GROUP | security.SECINFO_DACL
        msg = sam.search(base=gpo["dn"], scope=ldb.SCOPE_BASE, attrs=["nTSecurityDescriptor"], controls=[f"sd_flags:1:{flags}"])[0]
        sddl = ndr_unpack(security.descriptor, bytes(msg["nTSecurityDescriptor"][0])).as_sddl()
        self.acl = dsacl2fsacl(sddl, security.dom_sid(sam.get_domain_sid()), as_sddl=False)

    def read(self, path):
        try:
            return self.conn.loadfile(f"{self.root}\\{path}")
        except NTSTATUSError as exc:
            if exc.args[0] & 0xFFFFFFFF in NOT_FOUND:
                return None
            raise

    def write(self, path, data):
        full = f"{self.root}\\{path}"
        create_directory_hier(self.conn, full.rsplit("\\", 1)[0])
        self.conn.savefile(full, data)
        self.conn.set_acl(full, self.acl)

    def commit(self, side, cse, tool, present=True):
        """Registers the extension and increments the version in AD and GPT.INI."""
        attr = "gPCMachineExtensionNames" if side == "machine" else "gPCUserExtensionNames"
        msg = self.p.d.search("(objectClass=*)", [attr, "versionNumber"], base=self.gpo["dn"], scope=ldb.SCOPE_BASE)[0]
        version = number(msg, "versionNumber")
        machine, user = version & 0xFFFF, version >> 16
        if side == "machine":
            machine = machine % 0xFFFF + 1
        else:
            user = user % 0xFFFF + 1
        version = user << 16 | machine
        self.write("GPT.INI", f"[General]\r\nVersion={version}\r\n".encode())
        self.p.d.modify(self.gpo["dn"], {attr: merge_extensions(text(msg, attr), cse, tool, present), "versionNumber": version})

    # --- Registry.pol ---------------------------------------------------------------
    def registry(self, side):
        data = self.read(f"{side.capitalize()}\\Registry.pol")
        try:
            return regpol.loads(data) if data else []
        except (ValueError, UnicodeDecodeError) as exc:
            raise DirectoryError(_("The settings of this policy are damaged and cannot be read.")) from exc

    def _save_registry(self, side, entries):
        self.write(f"{side.capitalize()}\\Registry.pol", regpol.dumps(entries))
        self.commit(side, REGISTRY_CSE, REGISTRY_TOOL[side], bool(entries))

    def settings(self, side):
        """(catalog with current values, remaining registry entries)"""
        entries = self.registry(side)
        values = {(k.lower(), n.lower()): d for k, n, _, d in entries}
        rows, known = [], set()
        for policy in (p for p in catalog.POLICIES if p.side == side):
            value = catalog.current_value(policy, values)
            rows.append((policy, value))
            if value is not None:
                known |= {(k.lower(), n.lower()) for k, n, _, _ in policy.entries}
        extra = [{"key": k, "name": n, "type": TYPE_NAMES.get(t, str(t)), "data": d}
                 for k, n, t, d in entries if (k.lower(), n.lower()) not in known]
        return rows, extra

    def save_settings(self, side, form):
        """Applies the form. Returns whether anything changed."""
        old = self.registry(side)
        rows = self.settings(side)[0]
        entries = list(old)
        for policy, value in rows:
            wanted = form.get(f"on_{policy.id}")
            if value is None and not wanted:
                continue
            try:
                new = catalog.build(policy, form.get(f"value_{policy.id}")) if wanted else []
            except ValueError as exc:
                raise DirectoryError(str(exc)) from None
            names = {(k.lower(), n.lower()) for k, n, _, _ in policy.entries}
            entries = [e for e in entries if (e[0].lower(), e[1].lower()) not in names] + new
        if sorted(map(repr, entries)) == sorted(map(repr, old)):
            return False
        self._save_registry(side, entries)
        return True

    def set_value(self, side, form):
        key, name = form.get("key", "").strip().strip("\\"), form.get("name", "").strip()
        kind, data = REG_TYPES.get(form.get("type")), form.get("data", "").strip()
        key = re.sub(r"^(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\", "", key, flags=re.IGNORECASE)
        if not key or not name or not kind or len(key) > 255 or len(name) > 255 or not (key + name + data).isprintable():
            raise DirectoryError(_("Please enter key, value name and type."))
        if kind == 4:
            try:
                data = int(data, 0)
            except ValueError:
                data = -1
            if not 0 <= data <= 0xFFFFFFFF:
                raise DirectoryError(_("REG_DWORD needs a number from 0 to 4294967295."))
        self._save_registry(side, self._without(side, key, name) + [(key, name, kind, data)])

    def remove_value(self, side, key, name):
        self._save_registry(side, self._without(side, key, name))

    def _without(self, side, key, name):
        return [e for e in self.registry(side) if (e[0].lower(), e[1].lower()) != (key.lower(), name.lower())]

    # --- Folder redirection -----------------------------------------------------------
    def redirection(self):
        """Current settings, or None if they were made in Windows and cannot be shown here."""
        data = self.read(redirection.FILE)
        if data is None:
            return None if self.read(redirection.OLD_FILE) else {"root": "", "folders": [], "restore": False}
        try:
            return redirection.loads(data)
        except redirection.Unsupported:
            return None

    def save_redirection(self, form, folders):
        current = self.redirection()
        if current is None:
            raise DirectoryError(_("This folder redirection was set up in Windows and can only be changed there."))
        root = check_unc(form.get("root"))
        folders = [name for name in redirection.FOLDERS if name in folders]
        if folders and not root:
            raise DirectoryError(_("Please enter the share for the folders."))
        wanted = {"root": root if folders else "", "folders": folders, "restore": bool(folders and form.get("restore"))}
        if wanted != current:
            self.write(redirection.FILE, redirection.dumps(**wanted))
            self.commit("user", REDIRECTION_CSE, REDIRECTION_TOOL, bool(folders))
