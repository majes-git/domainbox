"""DNS records of the domain and zones for reverse lookups.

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
from samba.dcerpc.dnsp import DNS_ZONE_TYPE_PRIMARY, DNS_ZONE_UPDATE_SECURE
from samba.dnsserver import AAAARecord, ARecord, CNAMERecord, MXRecord, NSRecord, PTRRecord, SRVRecord, TXTRecord

from directory import DirectoryError

APEX = "@"
TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "SRV", "TXT")
REVERSE_TYPES = ("PTR", "CNAME", "NS", "TXT")
REVERSE_SUFFIXES = (".in-addr.arpa", ".ip6.arpa")
TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}
RECORD_CLASSES = {"A": ARecord, "AAAA": AAAARecord, "CNAME": CNAMERecord, "NS": NSRecord, "PTR": PTRRecord, "TXT": TXTRecord}
# Numbers in front of the target host, in the order of a zone file
NUMBERS = {"MX": ("priority",), "SRV": ("priority", "weight", "port")}
DEFAULT_NUMBERS = {"priority": 10, "weight": 100, "port": ""}
# These would redirect or hide the name of a domain controller
REDIRECTING_TYPES = ("A", "AAAA", "CNAME", "NS")
# PCs find the domain controller through these names and everything below the branches
SYSTEM_BRANCHES = {"_msdcs", "_sites", "domaindnszones", "forestdnszones"}
SYSTEM_NAMES = {"_tcp", "_udp", "_ldap._tcp", "_gc._tcp", "_kerberos._tcp", "_kerberos._udp", "_kpasswd._tcp", "_kpasswd._udp"}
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
            parts = [b"%d %d %d " % struct.unpack_from(">HHH", data) + _host(data[6:])]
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


def _buffer(kind, value, ttl):
    """value: the text of the record in zone file order, for TXT the list of strings."""
    buffer = dnsserver.DNS_RPC_RECORD_BUF()
    if kind == "MX":
        priority, target = value.split()
        buffer.rec = MXRecord(target, int(priority), ttl=ttl)
    elif kind == "SRV":
        priority, weight, port, target = value.split()
        buffer.rec = SRVRecord(target, int(port), int(priority), int(weight), ttl=ttl)
    else:
        buffer.rec = RECORD_CLASSES[kind](value, ttl=ttl)
    return buffer


def _valid_host(name):
    return len(name) <= 253 and all(LABEL.fullmatch(label) for label in name.split("."))


def address_of(name):
    """The IP address a complete reverse lookup name stands for, otherwise None."""
    labels = name.split(".")[:-2][::-1]
    try:
        if name.endswith(".in-addr.arpa") and len(labels) == 4:
            return str(ipaddress.IPv4Address(".".join(labels)))
        if name.endswith(".ip6.arpa") and len(labels) == 32:
            return str(ipaddress.IPv6Address(bytes.fromhex("".join(labels))))
    except ValueError:
        pass
    return None


def reverse_zone_name(network):
    """192.168.1.0/24 becomes 1.168.192.in-addr.arpa."""
    try:
        net = ipaddress.ip_network(network.strip(), strict=False)
        step = 8 if net.version == 4 else 4
        if not 0 < net.prefixlen < net.max_prefixlen or net.prefixlen % step:
            raise ValueError
    except ValueError:
        raise DirectoryError(_("Please enter a network such as 192.168.1.0/24 or fd00:0:0:1::/64. "
                               "IPv4 networks must end in /8, /16 or /24.")) from None
    labels = net.network_address.reverse_pointer.split(".")
    return ".".join(labels[(net.max_prefixlen - net.prefixlen) // step:])


class DnsZone:
    """The zone of the domain or another zone, usually one for reverse lookups."""

    def __init__(self, directory, name=None):
        self.d = directory
        self.domain = os.environ["REALM"].lower()
        self.partition = f"CN=MicrosoftDNS,DC=DomainDnsZones,{directory.base}"
        self.name = (name or self.domain).lower()
        if self.name not in self.zones():
            raise DirectoryError(_("This DNS zone does not exist."))
        self.is_domain = self.name == self.domain
        self.is_reverse = self.name.endswith(REVERSE_SUFFIXES)
        self.types = REVERSE_TYPES if self.is_reverse else TYPES
        self.controllers = {c["name"].lower() for c in directory.computers() if c["is_dc"]}
        self.name_servers = {self.domain} | {f"{c}.{self.domain}" for c in self.controllers}
        self._records = None

    # --- Zones ----------------------------------------------------------------
    def zones(self):
        """The zone of the domain comes first. Names of zones being deleted start with two dots."""
        found = self.d.search("(objectClass=dnsZone)", ["name"], base=self.partition, scope=ldb.SCOPE_ONELEVEL)
        names = {str(m["name"][0]).lower() for m in found}
        return sorted((n for n in names if n != "rootdnsservers" and not n.startswith("..")), key=lambda n: (n != self.domain, n))

    def create_reverse_zone(self, network):
        """PCs may register their addresses in the new zone, as in the zone of the domain."""
        name = reverse_zone_name(network)
        if name in self.zones():
            raise DirectoryError(_("This DNS zone already exists."))
        info = dnsserver.DNS_RPC_ZONE_CREATE_INFO_LONGHORN()
        info.pszZoneName = name
        info.dwZoneType = DNS_ZONE_TYPE_PRIMARY
        info.fAging = 0
        info.fDsIntegrated = 1
        info.fLoadExisting = 1
        info.dwDpFlags = dnsserver.DNS_DP_DOMAIN_DEFAULT
        self._operation(None, "ZoneCreate", dnsserver.DNSSRV_TYPEID_ZONE_CREATE, info)
        option = dnsserver.DNS_RPC_NAME_AND_PARAM()
        option.pszNodeName = "AllowUpdate"
        option.dwParam = DNS_ZONE_UPDATE_SECURE
        self._operation(name, "ResetDwordProperty", dnsserver.DNSSRV_TYPEID_NAME_AND_PARAM, option)
        return name

    def delete_zone(self):
        if not self.is_reverse:
            raise DirectoryError(_("Only zones for reverse lookups can be deleted here."))
        self._operation(self.name, "DeleteZoneFromDs", dnsserver.DNSSRV_TYPEID_NULL, None)

    def _rpc(self):
        return dnsserver.dnsserver(f"ncacn_ip_tcp:{self.d.host}[sign]", self.d.lp, self.d.creds)

    def _operation(self, zone, name, kind, data):
        self._rpc().DnssrvOperation2(dnsserver.DNS_CLIENT_VERSION_LONGHORN, 0, self.d.host, zone, 0, name, kind, data)

    # --- Read records -----------------------------------------------------------
    def all(self, query=""):
        if self._records is None:
            self._records = self._load()
        query = query.lower()
        return [r for r in self._records if query in r["fqdn"] or query in r["label"] or query in r["value"].lower()
                or query == r["type"].lower()]

    def _load(self):
        records = []
        for node in self.d.search("(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))", ["name", "dnsRecord"],
                                  base=f"DC={self.name},{self.partition}", scope=ldb.SCOPE_ONELEVEL):
            name = str(node["name"][0]).lower()
            for blob in node.get("dnsRecord", []):
                raw = parse_record(bytes(blob))
                if raw:
                    records.append(self._record(name, *raw))
        return sorted(records, key=self._order)

    @staticmethod
    def _order(record):
        labels = record["name"].split(".")[::-1]
        if record["address"]:  # 192.168.1.9 before 192.168.1.10
            labels = [label.zfill(3) for label in labels]
        return record["name"] != APEX, labels, record["type"], record["value"]

    def _record(self, name, kind, parts, ttl, timestamp):
        value = b"".join(parts).decode("utf-8", "backslashreplace")
        system = self._is_system(name, kind, value)
        address = address_of(self.fqdn(name))
        numbers = NUMBERS.get(kind, ())
        identity = b"\0".join([name.encode(), kind.encode(), *parts])
        return {
            "id": hashlib.sha256(identity).hexdigest()[:32],
            "name": name,
            "fqdn": self.fqdn(name),
            "address": address,
            "label": address or self.fqdn(name),
            "type": kind,
            "value": value,
            # The value split into the fields of the form
            "target": value.rsplit(" ", 1)[-1] if numbers else value,
            **dict(zip(numbers, value.split(" "))),
            "parts": [p.decode("utf-8", "backslashreplace") for p in parts],
            "ttl": ttl,
            "dynamic": timestamp != 0,  # registered by the PC itself
            "system": system,
            "editable": kind in self.types and not system and all(p.isascii() for p in parts),
        }

    def _is_system(self, name, kind, value):
        """Records the domain needs to work. Losing one would lock out the PCs."""
        if kind == "SOA" or (kind == "NS" and name == APEX and value in self.name_servers):
            return True
        if not self.is_domain:
            return False
        if name in SYSTEM_NAMES or name.rsplit(".", 1)[-1] in SYSTEM_BRANCHES:
            return True
        if name == APEX:
            return kind in ("A", "AAAA", "CNAME")
        return kind in REDIRECTING_TYPES and name in self.controllers

    def get(self, rid):
        for record in self.all():
            if record["id"] == rid:
                return record
        raise DirectoryError(_("This DNS record no longer exists."))

    def fqdn(self, name):
        return self.name if name == APEX else f"{name}.{self.name}"

    # --- Change records ---------------------------------------------------------
    def create(self, form):
        kind = form.get("type")
        if kind not in self.types:
            raise DirectoryError(_("Please select a record type."))
        name = self._check_name(form.get("name", ""))
        value = self._check_value(kind, form, name)
        same_name = [r for r in self.all() if r["name"] == name]
        if same_name and (kind == "CNAME" or any(r["type"] == "CNAME" for r in same_name)) \
                and not self._is_system(name, kind, value):
            raise DirectoryError(_("An alias (CNAME) must be the only record of a name, but “%(name)s” would have several.",
                                   name=self.fqdn(name)))
        self._check_free(name, kind, value)
        self._update(name, self._new_buffer(kind, value, self._check_ttl(form)), None)

    def save(self, record, form):
        self._protect(record)
        value = self._check_value(record["type"], form, record["name"])
        ttl = self._check_ttl(form)
        if value != record["value"]:
            self._check_free(record["name"], record["type"], value)
        elif ttl == record["ttl"]:
            return
        self._update(record["name"], self._new_buffer(record["type"], value, ttl), self._old_buffer(record))

    def delete(self, record):
        self._protect(record)
        self._update(record["name"], None, self._old_buffer(record))

    def _check_free(self, name, kind, value):
        if self._is_system(name, kind, value):
            raise DirectoryError(_("The domain itself uses “%(name)s”. This record cannot be created here.", name=self.fqdn(name)))
        if any((r["name"], r["type"], r["value"]) == (name, kind, value) for r in self.all()):
            raise DirectoryError(_("This DNS record already exists."))

    @staticmethod
    def _protect(record):
        if record["system"]:
            raise DirectoryError(_("The domain needs this DNS record. It cannot be changed here."))
        if not record["editable"]:
            raise DirectoryError(_("This DNS record can only be changed with the Windows DNS console."))

    @staticmethod
    def _new_buffer(kind, value, ttl):
        if kind == "TXT":
            value = [value[i:i + TEXT_CHUNK] for i in range(0, len(value), TEXT_CHUNK)]
        return _buffer(kind, value, ttl)

    @staticmethod
    def _old_buffer(record):
        return _buffer(record["type"], record["parts"] if record["type"] == "TXT" else record["value"], record["ttl"])

    def _update(self, name, new, old):
        self._records = None
        try:
            self._rpc().DnssrvUpdateRecord2(dnsserver.DNS_CLIENT_VERSION_LONGHORN, 0, self.d.host, self.name, name, new, old)
        except WERRORError as exc:
            if exc.args[0] == werror.WERR_DNS_ERROR_RECORD_ALREADY_EXISTS:
                raise DirectoryError(_("This DNS record already exists.")) from exc
            if exc.args[0] in (werror.WERR_DNS_ERROR_RECORD_DOES_NOT_EXIST, werror.WERR_DNS_ERROR_NAME_DOES_NOT_EXIST):
                raise DirectoryError(_("This DNS record no longer exists.")) from exc
            raise

    # --- Validate -------------------------------------------------------------
    def _check_name(self, value):
        """Returns the name relative to the zone. The full name is accepted as well, for reverse
        lookups also the IP address."""
        name = value.strip().lower()
        if self.is_reverse:
            try:
                name = ipaddress.ip_address(name).reverse_pointer
            except ValueError:
                pass
            else:
                if not name.endswith(f".{self.name}"):
                    raise DirectoryError(_("This address does not belong to the zone %(zone)s.", zone=self.name))
        if name in ("", APEX, self.name, f"{self.name}."):
            return APEX
        if name.endswith((f".{self.name}", f".{self.name}.")):
            name = name.rstrip(".")[:-len(self.name) - 1]
        # A wildcard is only allowed as the first part
        host = name[2:] if name.startswith("*.") else name
        if (name != "*" and not _valid_host(host)) or len(self.fqdn(name)) > 253:
            raise DirectoryError(_("The name may only contain letters, digits, hyphens, underscores and dots."))
        return name

    def _check_value(self, kind, form, name):
        value = form.get("value", "").strip()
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
        if kind == "TXT":
            if not re.fullmatch(rf"[\x20-\x7e]{{1,{MAX_TEXT}}}", value):
                raise DirectoryError(_("Please enter a text without umlauts or line breaks (at most %(limit)s characters).", limit=MAX_TEXT))
            return value
        target = value.lower().rstrip(".")
        if target and "." not in target:
            target = f"{target}.{self.domain}"
        # An IP address is a common mistake here, and it would pass as a host name
        if not _valid_host(target) or target.rsplit(".", 1)[-1].isdigit():
            raise DirectoryError(_("Please enter the name of the target host, for example nas or www.example.com."))
        if kind == "CNAME" and target == self.fqdn(name):
            raise DirectoryError(_("An alias cannot point to itself."))
        return " ".join([*(self._check_number(form, field) for field in NUMBERS.get(kind, ())), target])

    @staticmethod
    def _check_number(form, field):
        label = {"priority": _("Priority"), "weight": _("Weight"), "port": _("Port")}[field]
        low, high = 1 if field == "port" else 0, 65535
        value = form.get(field, "").strip()
        if not re.fullmatch(r"[0-9]{1,5}", value) or not low <= int(value) <= high:
            raise DirectoryError(_("%(label)s: please enter a value from %(low)s to %(high)s.", label=label, low=low, high=high))
        return str(int(value))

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
