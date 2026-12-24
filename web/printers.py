"""Deploys printers to Windows PCs.

All printers are listed in a JSON file inside a dedicated policy. Its startup script syncs the
printers of each PC with that list at boot. PCs print directly, not through the DC.
"""
import json
import re
import uuid
from pathlib import Path

from flask_babel import gettext as _

import catalog
from directory import DirectoryError
from gpo import SCRIPTS_CSE, SCRIPTS_TOOL

GPO_NAME = "DomainBox printers"
FOLDER = r"Machine\Scripts\Startup"
SCRIPT = Path(__file__).with_name("Deploy-Printers.ps1")
HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
IPP_URL = re.compile(r"(ipps?|https?)://[A-Za-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._~/%-]*)?")


class Printers:
    def __init__(self, policies):
        self.policies = policies
        self.gpo = next((g for g in policies.all() if g["name"] == GPO_NAME), None)
        self.files = policies.files(self.gpo) if self.gpo else None

    def all(self):
        data = self.files.read(f"{FOLDER}\\printers.json") if self.files else None
        return json.loads(data)["printers"] if data else []

    def get(self, pid):
        for printer in self.all():
            if printer["id"] == pid:
                return printer
        raise DirectoryError(_("This printer no longer exists."))

    def save(self, pid, form, targets):
        printers = self.all()
        name = form.get("name", "").strip()
        if not re.fullmatch(r"[^\\,!\"\x00-\x1f]{1,100}", name):
            raise DirectoryError(_("The printer name is missing or contains one of the characters \\ , ! \""))
        if any(p["name"].lower() == name.lower() and p["id"] != pid for p in printers):
            raise DirectoryError(_("A printer with this name already exists."))
        kind, address, driver = form.get("type"), form.get("address", "").strip(), form.get("driver", "").strip()
        if kind == "ipp":
            if not HOST.fullmatch(address) and not IPP_URL.fullmatch(address):
                raise DirectoryError(_("Please enter an IP address, a host name or an IPP address such as http://192.168.1.50:631/ipp/print."))
            driver = ""
        elif kind == "tcpip":
            if not HOST.fullmatch(address):
                raise DirectoryError(_("Please enter an IP address or a host name."))
            if not driver or len(driver) > 200:
                raise DirectoryError(_("TCP/IP printers need the exact name of the Windows driver."))
        else:
            raise DirectoryError(_("Please choose a connection type."))
        known = {o["dn"] for o in self.policies.d.ous()}
        if not set(targets) <= known:
            raise DirectoryError(_("The selected organizational unit does not exist."))
        printer = {"id": pid or str(uuid.uuid4()), "name": name, "type": kind, "address": address, "driver": driver,
                   "location": form.get("location", "").strip()[:200], "comment": form.get("comment", "").strip()[:200],
                   "targets": sorted(targets)}
        self._store([p for p in printers if p["id"] != pid] + [printer])

    def delete(self, pid):
        self.get(pid)
        self._store([p for p in self.all() if p["id"] != pid])

    def _store(self, printers):
        if not self.gpo:
            self.gpo = self.policies.get(self.policies.create(GPO_NAME))
            self.files = self.policies.files(self.gpo)
            # Without these two settings the startup script often does not run, or runs without network
            for policy in (p for p in catalog.POLICIES if p.id in ("wait_network", "no_fast_startup")):
                for key, name, _type, data in policy.entries:
                    self.files.set_value("machine", {"key": key, "name": name, "type": "REG_DWORD", "data": str(data)})
            self.policies.link(self.gpo, self.policies.d.base)
        folder = f"\\\\{self.policies.realm}\\SysVol\\{self.files.root}\\{FOLDER}"
        ini = ("\r\n[Startup]\r\n0CmdLine=powershell.exe\r\n"
               f"0Parameters=-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{folder}\\Deploy-Printers.ps1\"\r\n")
        payload = {"version": 1, "printers": sorted(printers, key=lambda p: p["name"].lower())}
        self.files.write(f"{FOLDER}\\Deploy-Printers.ps1", SCRIPT.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
        # Plain ASCII, so that Windows PowerShell 5.1 reads non-ASCII names regardless of the code page
        self.files.write(f"{FOLDER}\\printers.json", json.dumps(payload, indent=1).encode("ascii"))
        self.files.write(r"Machine\Scripts\scripts.ini", b"\xff\xfe" + ini.encode("utf-16-le"))
        self.files.commit("machine", SCRIPTS_CSE, SCRIPTS_TOOL)
