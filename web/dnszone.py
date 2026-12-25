"""DNS records of the domain.

Records are read over LDAP, where one search returns the whole zone, and changed through the DNS
management RPC interface, the way the Windows DNS console does it. Samba then takes care of
serial numbers and of reviving deleted names.
"""
import hashlib
import ipaddress
import os
import re
import struct

import ldb
from flask_babel import gettext as _
from samba import WERRORError, werror
from samba.dcerpc import dnsserver
from samba.dnsserver import AAAARecord, ARecord, CNAMERecord, TXTRecord

from directory import DirectoryError

APEX = "@"
TYPES = ("A", "AAAA", "CNAME", "TXT")  # can be changed here, everything else is only shown
ADDRESS_TYPES = ("A", "AAAA", "CNAME")
TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}
RECORD_CLASSES = {"A": ARecord, "AAAA": AAAARecord, "CNAME": CNAMERecord, "TXT": TXTRecord}
# PCs find the domain controller through the names below these
SYSTEM_BRANCHES = {"_msdcs", "_sites", "_tcp", "_udp", "domaindnszones", "forestdnszones"}
LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")
DEFAULT_TTL = 900
MAX_TTL = 7 * 86400
MAX_TEXT = 4000
TEXT_CHUNK = 255  # a TXT record consists of strings of at most this length


def _strings(data):
    """Splits a sequence of length-prefixed strings."""
    result = []
    while data:
        length, data = data[0], data[1:]
        result.append(data[:length])
        data = data[length:]
    return result


def _host(data):
    """A name as stored in the directory: total length, number of labels, labels."""
    return b".".join(_strings(data[2:2 + data[0]])[:data[1]]).lower()


def parse_record(blob):
    """Decodes a dnsRecord attribute (MS-DNSP 2.3.2.2) to (type, list of byte strings, TTL, timestamp).

    Not done with samba.dcerpc.dnsp, because that crashes the process on text that is not UTF-8,
    and every member of the domain can register such a record. Returns None for types that are not
    shown, for deleted names and for damaged records.
    """
    try:
        size, kind = struct.unpack_from("<HH", blob)
        ttl = struct.unpack_from(">I", blob, 12)[0]
        timestamp = struct.unpack_from("<I", blob, 20)[0]
        data = blob[24:24 + size]
        name = TYPE_NAMES.get(kind)
        if name == "A":
            parts = [str(ipaddress.IPv4Address(data)).encode()]
        elif name == "AAAA":
            parts = [str(ipaddress.IPv6Address(data)).encode()]
        elif name == "TXT":
            parts = _strings(data)
        elif name == "SRV":
            parts = [_host(data[6:]) + b":%d" % struct.unpack_from(">H", data, 4)]
        elif name == "MX":
            parts = [b"%d " % struct.unpack_from(">H", data) + _host(data[2:])]
        elif name == "SOA":
            parts = [_host(data[20:])]
        elif name:
            parts = [_host(data)]
        else:
            return None
    except (struct.error, IndexError, ValueError):
        return None
    return name, parts, ttl, timestamp


def _valid_host(name):
    return len(name) <= 253 and all(LABEL.fullmatch(label) for label in name.split("."))


class DnsZone:
    def __init__(self, directory):
        self.d = directory
        self.name = os.environ["REALM"].lower()
        self._records = None
        self.controllers = {c["name"].lower() for c in directory.computers() if c["is_dc"]}

    # --- Read ---------------------------------------------------------------
    def all(self, query=""):
        if self._records is None:
            self._records = self._load()
        query = query.lower()
        return [r for r in self._records if query in r["fqdn"] or query in r["value"].lower() or query == r["type"].lower()]

    def _load(self):
        base = f"DC={self.name},CN=MicrosoftDNS,DC=DomainDnsZones,{self.d.base}"
        records = []
        for node in self.d.search("(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))", ["name", "dnsRecord"], base=base,
                                  scope=ldb.SCOPE_ONELEVEL):
            name = str(node["name"][0]).lower()
            for blob in node.get("dnsRecord", []):
                record = self._record(name, parse_record(bytes(blob)))
                if record:
                    records.append(record)
        return sorted(records, key=lambda r: (r["name"] != APEX, r["name"].split(".")[::-1], r["type"], r["value"]))

    def _record(self, name, raw):
        if raw is None:
            return None
        kind, parts, ttl, timestamp = raw
        system = self._is_system(name, kind)
        identity = b"\0".join([name.encode(), kind.encode(), *parts])
        return {
            "id": hashlib.sha256(identity).hexdigest()[:32],
            "name": name,
            "fqdn": self.fqdn(name),
            "type": kind,
            "value": b"".join(parts).decode("utf-8", "backslashreplace"),
            "parts": [p.decode("utf-8", "backslashreplace") for p in parts],
            "ttl": ttl,
            "dynamic": timestamp != 0,  # registered by the PC itself
            "system": system,
            "editable": kind in TYPES and not system and all(p.isascii() for p in parts),
        }

    def _is_system(self, name, kind):
        """Records the domain needs to work. Losing one would lock out the PCs."""
        if name.rsplit(".", 1)[-1] in SYSTEM_BRANCHES or kind in ("NS", "SOA"):
            return True
        return kind in ADDRESS_TYPES and (name == APEX or name in self.controllers)

    def get(self, rid):
        for record in self.all():
            if record["id"] == rid:
                return record
        raise DirectoryError(_("This DNS record no longer exists."))

    def fqdn(self, name):
        return self.name if name == APEX else f"{name}.{self.name}"

    # --- Change ---------------------------------------------------------------
    def create(self, form):
        kind = form.get("type")
        if kind not in TYPES:
            raise DirectoryError(_("Please select a record type."))
        name = self._check_name(form.get("name", ""))
        if self._is_system(name, kind):
            raise DirectoryError(_("The domain itself uses “%(name)s”. This record cannot be created here.", name=self.fqdn(name)))
        value = self._check_value(kind, form.get("value", ""), name)
        same_name = [r for r in self.all() if r["name"] == name]
        if any(r["type"] == kind and r["value"] == value for r in same_name):
            raise DirectoryError(_("This DNS record already exists."))
        if same_name and (kind == "CNAME" or any(r["type"] == "CNAME" for r in same_name)):
            raise DirectoryError(_("An alias (CNAME) must be the only record of a name, but “%(name)s” would have several.",
                                   name=self.fqdn(name)))
        self._update(name, self._buffer(kind, value, self._check_ttl(form)), None)

    def save(self, record, form):
        self._protect(record)
        value = self._check_value(record["type"], form.get("value", ""), record["name"])
        ttl = self._check_ttl(form)
        if value == record["value"] and ttl == record["ttl"]:
            return
        if value != record["value"] and any(r["name"] == record["name"] and r["type"] == record["type"]
                                            and r["value"] == value for r in self.all()):
            raise DirectoryError(_("This DNS record already exists."))
        self._update(record["name"], self._buffer(record["type"], value, ttl), self._old_buffer(record))

    def delete(self, record):
        self._protect(record)
        self._update(record["name"], None, self._old_buffer(record))

    @staticmethod
    def _protect(record):
        if not record["editable"] and not record["system"]:
            raise DirectoryError(_("This kind of DNS record can only be changed with the Windows DNS console."))
        if not record["editable"]:
            raise DirectoryError(_("The domain needs this DNS record. It cannot be changed here."))

    def _buffer(self, kind, value, ttl):
        if kind == "TXT":
            value = [value[i:i + TEXT_CHUNK] for i in range(0, len(value), TEXT_CHUNK)]
        buffer = dnsserver.DNS_RPC_RECORD_BUF()
        buffer.rec = RECORD_CLASSES[kind](value, ttl=ttl)
        return buffer

    def _old_buffer(self, record):
        buffer = dnsserver.DNS_RPC_RECORD_BUF()
        value = record["parts"] if record["type"] == "TXT" else record["value"]
        buffer.rec = RECORD_CLASSES[record["type"]](value, ttl=record["ttl"])
        return buffer

    def _update(self, name, new, old):
        self._records = None
        host = self.d.host
        try:
            rpc = dnsserver.dnsserver(f"ncacn_ip_tcp:{host}[sign]", self.d.lp, self.d.creds)
            rpc.DnssrvUpdateRecord2(dnsserver.DNS_CLIENT_VERSION_LONGHORN, 0, host, self.name, name, new, old)
        except WERRORError as exc:
            if exc.args[0] == werror.WERR_DNS_ERROR_RECORD_ALREADY_EXISTS:
                raise DirectoryError(_("This DNS record already exists.")) from exc
            if exc.args[0] in (werror.WERR_DNS_ERROR_RECORD_DOES_NOT_EXIST, werror.WERR_DNS_ERROR_NAME_DOES_NOT_EXIST):
                raise DirectoryError(_("This DNS record no longer exists.")) from exc
            raise

    # --- Validate -------------------------------------------------------------
    def _check_name(self, value):
        """Returns the name relative to the domain. The full name is accepted as well."""
        name = value.strip().lower()
        if name in ("", APEX, self.name, f"{self.name}."):
            return APEX
        if name.endswith((f".{self.name}", f".{self.name}.")):
            name = name.rstrip(".")[:-len(self.name) - 1]
        # A wildcard is only allowed as the first part
        host = name[2:] if name.startswith("*.") else name
        if (name != "*" and not _valid_host(host)) or len(self.fqdn(name)) > 253:
            raise DirectoryError(_("The name may only contain letters, digits, hyphens, underscores and dots."))
        return name

    def _check_value(self, kind, value, name):
        value = value.strip()
        if kind == "A":
            try:
                return str(ipaddress.IPv4Address(value))
            except ValueError:
                raise DirectoryError(_("Please enter a valid IPv4 address, for example 192.168.1.20.")) from None
        if kind == "AAAA":
            try:
                address = ipaddress.IPv6Address(value)
            except ValueError:
                address = None
            if address is None or address.scope_id:
                raise DirectoryError(_("Please enter a valid IPv6 address, for example fd00::20."))
            return str(address)
        if kind == "CNAME":
            target = value.lower().rstrip(".")
            if target and "." not in target:
                target = f"{target}.{self.name}"
            if not _valid_host(target):
                raise DirectoryError(_("Please enter the name of the target host, for example nas or www.example.com."))
            if target == self.fqdn(name):
                raise DirectoryError(_("An alias cannot point to itself."))
            return target
        if not re.fullmatch(rf"[\x20-\x7e]{{1,{MAX_TEXT}}}", value):
            raise DirectoryError(_("Please enter a text without umlauts or line breaks (at most %(limit)s characters).", limit=MAX_TEXT))
        return value

    @staticmethod
    def _check_ttl(form):
        try:
            ttl = int(form.get("ttl") or DEFAULT_TTL)
        except ValueError:
            ttl = -1
        if not 0 <= ttl <= MAX_TTL:
            raise DirectoryError(_("%(label)s: please enter a value from %(low)s to %(high)s.",
                                   label=_("Lifetime (TTL)"), low=0, high=MAX_TTL))
        return ttl
