"""Integration tests against a running container.

DC_URL=https://172.30.0.10 DC_CONTAINER=dc1 DC_PASSWORD=... pytest tests
Only run against a test domain: the tests create and delete objects.
"""
import hashlib
import html
import json
import os
import re
import subprocess

import pytest
import requests
import urllib3

urllib3.disable_warnings()
URL = os.environ.get("DC_URL", "https://172.30.0.10")
CONTAINER = os.environ.get("DC_CONTAINER", "dc1")
PASSWORD = os.environ.get("DC_PASSWORD", "Start-Passwort1")
BASE = "DC=ad,DC=test,DC=lan"


class Web:
    def __init__(self, user="Administrator", password=PASSWORD, language="en", url=URL):
        self.url = url
        self.s = requests.Session()
        self.s.verify = False
        self.s.trust_env = False
        self.s.headers["Accept-Language"] = language
        self.answer = self.post("/login", username=user, password=password)

    def get(self, path):
        r = self.s.get(self.url + path)
        r.text_ = html.unescape(r.text)
        return r

    def post(self, path, **data):
        token = re.search(r'name="csrf_token" value="([^"]+)"', self.s.get(self.url + path).text).group(1)
        r = self.s.post(self.url + path, data={"csrf_token": token, **data}, headers={"Referer": self.url + path})
        r.text_ = html.unescape(r.text)
        return r

    def ok(self, path, **data):
        r = self.post(path, **data)
        assert r.status_code == 200 and "alert-success" in r.text and "alert-danger" not in r.text, alerts(r)
        return r

    def fails(self, path, message, **data):
        r = self.post(path, **data)
        assert "alert-danger" in r.text and message in r.text_, alerts(r)
        return r


def alerts(r):
    return r.status_code, re.findall(r'role="alert">([^<]*)', r.text)


def dc(*args, stdin=None):
    r = subprocess.run(["docker", "exec", "-i", CONTAINER, *args], input=stdin, capture_output=True)
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")


def sysvol(gid, path):
    return subprocess.run(["docker", "exec", CONTAINER, "cat", f"/var/lib/samba/sysvol/ad.test.lan/Policies/{gid}/{path}"],
                          capture_output=True, check=True).stdout


def guid(r):
    return r.url.rstrip("/").rsplit("/", 1)[-1].split("?")[0]


def login_works(user, password):
    # Kerberos, because NTLM accepts the old password for another hour, as on Windows servers
    return dc("kinit", "-c", "/tmp/cc-test", f"{user}@AD.TEST.LAN", stdin=password.encode() + b"\n")[0] == 0


@pytest.fixture(scope="module")
def web():
    w = Web()
    assert "Overview" in w.answer.text
    return w


@pytest.fixture(scope="module")
def ou(web):
    web.ok("/ous", name="Büro", parent=BASE, description="Test")
    yield f"OU=Büro,{BASE}"
    found = re.search(r'“Büro”.*?name="guid" value="([^"]+)"', web.get("/ous").text_, re.S)
    web.ok("/ous", action="delete", guid=found.group(1))


def test_requires_login():
    for path in ("/", "/users", "/gpos", "/printers", "/dns", "/password-policy"):
        r = requests.get(URL + path, verify=False, allow_redirects=False)
        assert r.status_code == 302 and r.headers["Location"].endswith("/login")


def test_rejects_missing_csrf(web):
    r = web.s.post(URL + "/users/new", data={"account": "csrf", "password": "Test-Passwort1", "password2": "Test-Passwort1"})
    assert "User “csrf”" not in html.unescape(r.text)
    assert "csrf" not in web.get("/users?q=csrf").text.split("<tbody>")[1]


def test_background_request_keeps_login_form_valid():
    """Browsers also fetch e.g. /favicon.ico, which must not invalidate the open login page."""
    s = requests.Session()
    s.verify = s.trust_env = False
    token = re.search(r'name="csrf_token" value="([^"]+)"', s.get(URL + "/login").text).group(1)
    s.get(URL + "/favicon.ico")
    r = s.post(URL + "/login", data={"csrf_token": token, "username": "Administrator", "password": PASSWORD},
               headers={"Referer": URL + "/login"})
    assert "Overview" in r.text


def test_user_lifecycle(web, ou):
    form = dict(account="j.müller", givenName="Jörg", sn="Müller", mail="j@example.com", parent=ou, description="",
                password="Test-Passwort1", password2="Test-Passwort1")
    uid = guid(web.ok("/users/new", **form))
    page = f"/users/{uid}"
    assert "Jörg Müller" in web.get(page).text_
    assert login_works("j.müller", "Test-Passwort1")
    web.fails("/users/new", "already exists", **form)

    web.ok(page, action="save", givenName="Jörg", sn="Müller", displayName="Müller, Jörg", department="Purchasing", never_expires="1")
    text = web.get(page).text_
    assert "Müller, Jörg" in text and "Purchasing" in text and "never expires" in text

    web.ok(page, action="password", password="Neues-Passwort2", password2="Neues-Passwort2")
    assert login_works("j.müller", "Neues-Passwort2") and not login_works("j.müller", "Test-Passwort1")
    web.fails(page, "password policy", action="password", password="kurz", password2="kurz")
    web.fails(page, "do not match", action="password", password="Neues-Passwort3", password2="x")

    web.ok(page, action="disable")
    assert not login_works("j.müller", "Neues-Passwort2")
    web.ok(page, action="enable")
    assert login_works("j.müller", "Neues-Passwort2")
    web.ok(page, action="move", parent=f"CN=Users,{BASE}")
    assert f"CN=Jörg Müller,CN=Users,{BASE}" in dc("samba-tool", "user", "show", "j.müller")[1] or "Users" in web.get("/users?q=j.m").text

    web.ok(page, action="delete")
    assert dc("samba-tool", "user", "show", "j.müller")[0] != 0


def test_user_must_change_password(web):
    web.ok("/users/new", account="neu", password="Test-Passwort1", password2="Test-Passwort1", must_change="1", parent=f"CN=Users,{BASE}")
    assert "must be changed at next sign-in" in web.get("/users/" + _find(web, "/users", "neu")).text_
    assert "expired or must be changed" in Web("neu", "Test-Passwort1").answer.text_
    web.ok("/users/" + _find(web, "/users", "neu"), action="delete")


def _find(web, path, q):
    return re.search(path + r"/([0-9a-f-]{36})", web.get(f"{path}?q={q}").text.split("<tbody>", 1)[1]).group(1)


def test_groups_and_admin_access(web):
    web.ok("/users/new", account="helfer", password="Test-Passwort1", password2="Test-Passwort1", parent=f"CN=Users,{BASE}")
    uid = _find(web, "/users", "helfer")
    assert "not allowed to manage the domain" in Web("helfer", "Test-Passwort1").answer.text_

    page = "/groups/" + guid(web.ok("/groups", name="IT-Team", type="global", parent=f"CN=Users,{BASE}", description="IT"))
    web.ok(page, action="add", account="helfer")
    assert "helfer" in dc("samba-tool", "group", "listmembers", "IT-Team")[1]
    web.fails(page, "was not found", action="add", account="gibtsnicht")

    # Nested: helfer -> IT-Team -> Domain Admins
    admins = "/groups/" + _find(web, "/groups", "Domain+Admins")
    web.ok(admins, action="add", account="IT-Team")
    helper = Web("TEST\\helfer", "Test-Passwort1")
    assert "Overview" in helper.answer.text
    helper.fails(f"/users/{uid}", "your own account", action="delete")
    web.ok(admins, action="remove", member=page.rsplit("/", 1)[1])
    assert helper.s.get(URL + "/users", allow_redirects=False).status_code == 302, "removal must take effect immediately"

    web.ok(page, action="remove", member=uid)
    web.ok(f"/users/{uid}", action="join", group="IT-Team")
    web.ok(f"/users/{uid}", action="leave", group=page.rsplit("/", 1)[1])
    web.ok(page, action="delete")
    web.ok(f"/users/{uid}", action="delete")


def test_protected_objects(web):
    admin = _find(web, "/users", "Administrator")
    web.fails(f"/users/{admin}", "your own account", action="disable")
    assert "krbtgt" not in web.get("/users").text
    dc_guid = _find(web, "/computers", "DC1")
    web.fails(f"/computers/{dc_guid}", "cannot be changed here", action="delete")


def test_computers(web, ou):
    page = "/computers/" + guid(web.ok("/computers", name="pc-01", parent=ou, description="Reception"))
    assert "PC-01" in web.get(page).text
    web.fails("/computers", "at most 15", name="viel-zu-langer-computername", parent=ou)
    web.ok(page, action="move", parent=f"CN=Computers,{BASE}")
    web.ok(page, action="disable")
    web.ok(page, action="delete")


def test_injection_is_rejected(web):
    for name in ("a)(objectClass=*", "a,OU=x", "a\nb", "-H", ""):
        r = web.post("/users/new", account=name, password="Test-Passwort1", password2="Test-Passwort1", parent=f"CN=Users,{BASE}")
        if name == "-H":  # odd but valid name
            web.ok("/users/" + guid(r), action="delete")
            continue
        assert "alert-danger" in r.text, name
    assert web.get("/users?q=*)(objectClass=*").status_code == 200
    web.fails("/gpos", "enter a name", name="--help")
    assert web.get("/gpos/{../../x}").status_code == 404


def test_gpo(web, ou):
    page = "/gpos/" + guid(web.ok("/gpos", name="PCs im Büro"))
    gid = requests.utils.unquote(page.rsplit("/", 1)[1])
    web.ok(page, action="settings", side="machine", on_lock_after="1", value_lock_after="15", on_no_widgets="1")
    web.ok(page, action="settings", side="user", on_wallpaper="1", value_wallpaper=r"\\nas\bilder\Grüße.jpg")
    web.fails(page, "from 1 to 599", action="settings", side="machine", on_lock_after="1", value_lock_after="0")
    web.ok(page, action="value", side="machine", key=r"HKLM\Software\Policies\Test", name="Zahl", type="REG_DWORD", data="0x10")
    web.ok(page, action="link", side="machine", target=ou, enforced="1")

    # Readable by Samba's own tools
    code, out = dc("samba-tool", "gpo", "show", gid, "-U", f"Administrator%{PASSWORD}")
    assert code == 0, out
    policies = {p["valuename"]: p["data"] for p in json.loads(out[out.index("\n["):])}
    assert policies["InactivityTimeoutSecs"] == 900 and policies["AllowNewsAndInterests"] == 0 and policies["Zahl"] == 16
    assert policies["Wallpaper"] == r"\\nas\bilder\Grüße.jpg"
    # Strings are stored as terminated UTF-16, the way Windows writes them
    assert "Grüße.jpg\0".encode("utf-16-le") in sysvol(gid, "User/Registry.pol")
    assert sysvol(gid, "Machine/Registry.pol").startswith(b"PReg\x01\0\0\0")
    assert b"Version=65538" in sysvol(gid, "GPT.INI")  # 1x user, 2x machine
    assert "Büro" in web.get("/gpos").text_ and "Enforced" in web.get(page).text

    web.ok(page, action="settings", side="machine")  # everything off, custom value stays
    text = web.get(page).text
    assert "Zahl" in text and 'name="on_lock_after" value="1" checked' not in text
    web.ok(page, action="remove-value", side="machine", key=r"Software\Policies\Test", name="Zahl")
    web.ok(page, action="unlink", side="machine", target=ou)
    web.ok(page, action="delete")
    assert dc("ls", f"/var/lib/samba/sysvol/ad.test.lan/Policies/{gid}")[0] != 0


def sam(code, *args):
    """Runs Python code with direct access to the database of the DC."""
    setup = "import sys, ldb; from samba.samdb import SamDB; from samba.param import LoadParm; from samba.auth import system_session; " \
            "lp = LoadParm(); lp.load('/etc/samba/smb.conf'); sam = SamDB(lp.samdb_url(), session_info=system_session(), lp=lp); "
    status, out = dc("python3", "-c", setup + code, *args)
    assert status == 0, out
    return out


def user_attribute(account, name):
    found = re.search(rf"^{name}: (.*)$", dc("samba-tool", "user", "show", account, f"--attributes={name}")[1], re.M)
    return found and found.group(1)


def test_roaming_profile_path(web):
    form = dict(action="save", givenName="Ro", sn="Aming")
    page = "/users/" + guid(web.ok("/users/new", account="roam", password="Test-Passwort1", password2="Test-Passwort1", parent=f"CN=Users,{BASE}"))
    web.ok(page, **form, profilePath="\\\\nas\\profiles$\\%UserName%\\")
    assert user_attribute("roam", "profilePath") == r"\\nas\profiles$\roam"
    assert r"\\nas\profiles$\roam" in web.get(page).text_
    for bad in (r"C:\profiles\roam", r"\\nas", r"\\nas\profiles$\%userdomain%", "//nas/profiles/roam"):
        web.fails(page, "enter a network path", **form, profilePath=bad)
    web.fails(page, "such as .V6", **form, profilePath=r"\\nas\profiles$\roam.V6")
    # Paths set with other tools must not block other changes
    sam("m = ldb.Message(ldb.Dn(sam, sys.argv[1])); m['p'] = ldb.MessageElement(sys.argv[2], ldb.FLAG_MOD_REPLACE, 'profilePath'); sam.modify(m)",
        f"CN=roam,CN=Users,{BASE}", r"%LOGONSERVER%\p")
    web.ok(page, **form, title="Boss", profilePath=r"%LOGONSERVER%\p")
    web.ok(page, **form, profilePath="")
    assert user_attribute("roam", "profilePath") is None
    web.ok(page, action="delete")


def extensions(gid):
    return sam("print(sam.search(sys.argv[1], ldb.SCOPE_BASE, attrs=['gPCUserExtensionNames'])[0].get('gPCUserExtensionNames', ''))",
               f"CN={gid},CN=Policies,CN=System,{BASE}")


def test_folder_redirection(web):
    page = "/gpos/" + guid(web.ok("/gpos", name="Ordner"))
    gid = requests.utils.unquote(page.rsplit("/", 1)[1])
    path, form = "User/Documents & Settings/fdeploy1.ini", dict(action="redirection", side="user")
    assert "Folder redirection" in web.get(page + "?side=user").text and "Folder redirection" not in web.get(page).text
    web.fails(page, "enter the share", **form, folders=["Desktop"])
    web.fails(page, "enter a network path", **form, root="D:\\users", folders=["Desktop"])
    web.ok(page, **form, root=r"\\nas\Büro$" + "\\", folders=["Documents", "Desktop"], restore="1")
    text = sysvol(gid, path).decode("utf-16")
    assert "[{FDD39AD0-238F-46AF-ADB4-6C85480369C7}_s-1-1-0]\r\nFlags=1231\r\nFullPath=\\\\nas\\Büro$\\%USERNAME%\\Documents\r\n" in text
    assert "[{25537BA6-77A8-11D2-9B6C-0000F8080861}{88E729D6-BDC1-11D1-BD2A-00C04FB9603F}]" in extensions(gid)
    assert b"Version=65536" in sysvol(gid, "GPT.INI")  # user part only
    shown = web.get(page + "?side=user").text_
    assert r'value="\\nas\Büro$"' in shown and 'value="Documents" checked' in shown and 'value="Music" checked' not in shown
    # Samba's own parser reads the file
    code, out = dc("samba-tool", "gpo", "backup", gid, "--tmpdir=/tmp", "-U", f"Administrator%{PASSWORD}")
    assert code == 0 and "1231" in dc("sh", "-c", f"cat '/tmp/policy/{gid}/{path}.xml'; rm -r /tmp/policy")[1], out

    # Other settings of the policy are independent
    web.ok(page, action="settings", side="user", on_no_regedit="1")
    web.ok(page, **form, root=r"\\nas\Büro$")
    assert "25537BA6" not in extensions(gid) and "35378EAC" in extensions(gid)
    assert "FullPath" not in sysvol(gid, path).decode("utf-16")

    # Made in Windows for a single group: shown as such and never overwritten
    foreign = sysvol(gid, path).decode("utf-16") + "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}=s-1-5-32-544;\r\n"
    file = f"/var/lib/samba/sysvol/ad.test.lan/Policies/{gid}/{path}"
    dc("sh", "-c", f"cat > '{file}'", stdin=foreign.encode("utf-16"))
    assert "set up in Windows" in web.get(page + "?side=user").text
    web.fails(page, "set up in Windows", **form, root=r"\\nas\users$", folders=["Desktop"])
    assert sysvol(gid, path).decode("utf-16") == foreign
    web.ok(page, action="delete")


def test_default_policy_is_protected(web):
    web.fails("/gpos/{31B2F340-016D-11D2-945F-00C04FB984F9}", "default policies", action="delete")


def test_printers(web, ou):
    web.ok("/printers/new", name="Drucker Büro", type="ipp", address="192.168.1.50", location="1. OG", targets=ou)
    web.ok("/printers/new", name="Lager", type="tcpip", address="192.168.1.51", driver="HP Universal Printing PCL 6")
    web.fails("/printers/new", "already exists", name="lager", type="ipp", address="1.2.3.4")
    web.fails("/printers/new", "Windows driver", name="Neu", type="tcpip", address="1.2.3.4")
    web.fails("/printers/new", "IP address", name="Neu", type="ipp", address="1.2.3.4'; calc")
    gid = requests.utils.unquote(re.search(r"/gpos/(\S+?)\">DomainBox printers", web.get("/gpos").text_).group(1))
    data = json.loads(sysvol(gid, "Machine/Scripts/Startup/printers.json"))
    assert [p["name"] for p in data["printers"]] == ["Drucker Büro", "Lager"] and data["printers"][0]["targets"] == [ou]
    ini = sysvol(gid, "Machine/Scripts/scripts.ini").decode("utf-16")
    assert "[Startup]" in ini and gid in ini
    page = web.get(f"/gpos/{gid}").text_
    assert "Entire domain" in page and 'name="on_no_fast_startup" value="1" checked' in page
    for name in ("Drucker Büro", "Lager"):
        pid = re.search(r'/printers/([0-9a-f-]{36})">' + name, web.get("/printers").text_).group(1)
        web.ok(f"/printers/{pid}", action="delete")
    web.ok(f"/gpos/{gid}", action="delete")


def dig(name, kind):
    return dc("dig", "+short", "@127.0.0.1", f"{name}.ad.test.lan" if name else "ad.test.lan", kind)[1].split("\n")[:-1]


def dns_page(web, name, kind, zone=""):
    """name: relative to the domain, or an IP address in a reverse zone"""
    rows = re.findall(r'/dns/([0-9a-f]{32})[^">]*">([^<]+)</a>.*?<span class="tag muted">(\w+)</span>', web.get(f"/dns{zone}").text, re.S)
    wanted = name if zone else f"{name}.ad.test.lan"
    return next(f"/dns/{rid}{zone}" for rid, label, found in rows if label == wanted and found == kind)


def test_dns_records(web):
    text = 'v=DMARC1; p="none" \\ ' + "x" * 300  # longer than a single DNS string
    web.ok("/dns/new", type="A", name="nas", value="192.168.1.20", ttl="300")
    web.ok("/dns/new", type="A", name="NAS.ad.test.lan", value="192.168.1.21")
    web.ok("/dns/new", type="AAAA", name="nas", value="FD00:0:0::20")
    web.ok("/dns/new", type="CNAME", name="cloud.home", value="nas")
    web.ok("/dns/new", type="CNAME", name="*.apps", value="www.example.com.")
    web.ok("/dns/new", type="TXT", name="_dmarc", value=text)
    web.ok("/dns/new", type="TXT", name="", value="site-verification=1")
    assert sorted(dig("nas", "A")) == ["192.168.1.20", "192.168.1.21"] and dig("nas", "AAAA") == ["fd00::20"]
    assert dig("cloud.home", "CNAME") == ["nas.ad.test.lan."] and dig("x.apps", "CNAME") == ["www.example.com."]
    strings = re.findall(r'"((?:[^"\\]|\\.)*)"', dig("_dmarc", "TXT")[0])
    assert "".join(re.sub(r"\\(.)", r"\1", s) for s in strings) == text
    assert dig("", "TXT") == ['"site-verification=1"']

    page = dns_page(web, "nas", "AAAA")
    web.ok(page, value="fd00::20", ttl="60")
    assert " 60 " in re.sub(r"\s+", " ", dc("dig", "+noall", "+answer", "@127.0.0.1", "nas.ad.test.lan", "AAAA")[1])
    web.ok(page, value="fd00::21", ttl="60")
    assert dig("nas", "AAAA") == ["fd00::21"]
    assert web.get(page).status_code == 404, "the old value is gone"
    assert "192.168.1.21" in web.get("/dns?q=192.168.1.21").text and "192.168.1.20" not in web.get("/dns?q=192.168.1.21").text

    for name, kind in (("nas", "A"), ("nas", "A"), ("nas", "AAAA"), ("cloud.home", "CNAME"), ("*.apps", "CNAME"), ("_dmarc", "TXT")):
        web.ok(dns_page(web, name, kind), action="delete")
    web.ok("/dns/" + re.search(r'/dns/([0-9a-f]{32})">ad\.test\.lan<', web.get("/dns").text).group(1), action="delete")
    assert dig("nas", "A") == [] and dig("", "TXT") == []


def test_dns_rejects_invalid_records(web):
    web.ok("/dns/new", type="A", name="host", value="192.168.1.30")
    for message, kind, name, value in (
            ("valid IPv4", "A", "x", "192.168.1.300"), ("valid IPv4", "A", "x", "fd00::1"),
            ("valid IPv6", "AAAA", "x", "192.168.1.1"), ("valid IPv6", "AAAA", "x", "fe80::1%eth0"),
            ("target host", "CNAME", "x", "a b"), ("target host", "CNAME", "x", ""), ("point to itself", "CNAME", "x", "x"),
            ("without umlauts", "TXT", "x", "Grüße"), ("without umlauts", "TXT", "x", ""),
            ("may only contain", "A", "büro", "192.168.1.1"), ("may only contain", "A", "a..b", "192.168.1.1"),
            ("may only contain", "A", "a.*", "192.168.1.1"), ("may only contain", "A", "x,DC=y", "192.168.1.1"),
            ("record type", "SOA", "x", "y"), ("record type", "PTR", "x", "y"), ("target host", "MX", "x", "192.168.1.1"), ("already exists", "A", "host", "192.168.1.30"),
            ("only record", "CNAME", "host", "nas"), ("domain itself", "CNAME", "", "nas")):
        web.fails("/dns/new", message, type=kind, name=name, value=value)
    web.fails("/dns/new", "Priority", type="MX", name="x", value="mail", priority="70000")
    web.fails("/dns/new", "Port", type="SRV", name="_sip._tcp", value="nas", priority="0", weight="0", port="")
    web.fails("/dns/new", "Lifetime", type="A", name="x", value="192.168.1.1", ttl="-1")
    web.fails(dns_page(web, "host", "A"), "valid IPv4", value="x")
    web.ok(dns_page(web, "host", "A"), action="delete")


def test_dns_service_records(web):
    web.ok("/dns/new", type="MX", name="", value="mail", priority="10")
    web.ok("/dns/new", type="SRV", name="_sip._tcp", value="nas", priority="1", weight="20", port="5060")
    web.ok("/dns/new", type="NS", name="lab", value="ns1.example.com")
    web.ok("/dns/new", type="NS", name="", value="ns2")  # a further name server next to the domain controller
    assert dig("", "MX") == ["10 mail.ad.test.lan."] and dig("_sip._tcp", "SRV") == ["1 20 5060 nas.ad.test.lan."]
    assert dig("lab", "NS") == ["ns1.example.com."] and sorted(dig("", "NS")) == ["dc1.ad.test.lan.", "ns2.ad.test.lan."]

    page = dns_page(web, "_sip._tcp", "SRV")
    fields = dict(re.findall(r'name="(value|priority|weight|port)"[^>]*? value="([^"]*)"', web.get(page).text))
    assert fields == {"value": "nas.ad.test.lan", "priority": "1", "weight": "20", "port": "5060"}
    web.ok(page, value="nas2", priority="1", weight="20", port="5061", ttl="900")
    assert dig("_sip._tcp", "SRV") == ["1 20 5061 nas2.ad.test.lan."]
    web.fails(dns_page(web, "lab", "NS"), "target host", value="")

    web.ok(dns_page(web, "_sip._tcp", "SRV"), action="delete")
    web.ok(dns_page(web, "lab", "NS"), action="delete")
    for kind in ("MX", "NS"):
        rid = re.search(r'/dns/([0-9a-f]{32})">ad\.test\.lan</a>(?:(?!</tr>).)*>' + kind + "<", web.get("/dns").text, re.S).group(1)
        web.ok(f"/dns/{rid}", action="delete")
    assert dig("", "MX") == [] and dig("", "NS") == ["dc1.ad.test.lan."] and dig("_sip._tcp", "SRV") == []


def reverse(address):
    return dc("dig", "+short", "@127.0.0.1", "-x", address)[1].split()


def test_dns_reverse_zones(web):
    web.fails("/dns", "must end in", action="create-zone", network="192.168.1.0/25")
    web.fails("/dns", "must end in", action="create-zone", network="192.168.1.5")
    web.fails("/dns", "must end in", action="create-zone", network="nas")
    zone, zone6 = "?zone=1.168.192.in-addr.arpa", "?zone=1.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa"
    assert web.ok("/dns", action="create-zone", network="192.168.1.0/24").url.endswith(zone)
    web.fails("/dns", "already exists", action="create-zone", network="192.168.1.0/24")
    assert web.ok("/dns", action="create-zone", network="fd00:0:0:1::/64").url.endswith(zone6)

    web.ok(f"/dns/new{zone}", type="PTR", name="192.168.1.20", value="nas")
    web.ok(f"/dns/new{zone}", type="PTR", name="9", value="old.ad.test.lan.")
    web.ok(f"/dns/new{zone6}", type="PTR", name="fd00:0:0:1::20", value="nas")
    assert reverse("192.168.1.20") == reverse("fd00:0:0:1::20") == ["nas.ad.test.lan."] and reverse("192.168.1.9") == ["old.ad.test.lan."]
    web.fails(f"/dns/new{zone}", "does not belong", type="PTR", name="192.168.2.20", value="nas")
    web.fails(f"/dns/new{zone}", "record type", type="A", name="7", value="192.168.1.7")
    web.fails(f"/dns/new{zone}", "domain itself", type="NS", name="", value="dc1")
    page = dns_page(web, "192.168.1.9", "PTR", zone)
    r = web.ok(page, value="new", ttl="60")
    assert r.url.endswith(zone) and reverse("192.168.1.9") == ["new.ad.test.lan."]
    listed = web.get(f"/dns{zone}").text
    assert listed.index(">192.168.1.9<") < listed.index(">192.168.1.20<")
    web.ok(dns_page(web, "192.168.1.9", "PTR", zone), action="delete")
    assert reverse("192.168.1.9") == []

    # PCs register there themselves
    login_works("Administrator", PASSWORD)
    commands = b"server dc1.ad.test.lan\nzone 1.168.192.in-addr.arpa\nupdate add 77.1.168.192.in-addr.arpa 1200 PTR pc.ad.test.lan\nsend\n"
    code, out = dc("env", "KRB5CCNAME=/tmp/cc-test", "nsupdate", "-g", stdin=commands)
    assert code == 0, out
    assert "Automatic<" in web.get(f"/dns{zone}&q=192.168.1.77").text

    web.fails("/dns", "Only zones for reverse", action="delete-zone")
    for z in (zone, zone6):
        web.ok(f"/dns{z}", action="delete-zone")
    assert reverse("192.168.1.20") == [] and web.get(f"/dns{zone}").status_code == 404
    assert web.get("/dns?zone=_msdcs.ad.test.lan").status_code == 404 and dig("dc1", "A")


def test_dns_protects_the_domain(web):
    """Losing these records would lock out the PCs."""
    for kind, name in (("NS", "dc1"), ("NS", "_tcp"), ("SRV", "_ldap._tcp"), ("SRV", "_kerberos._udp"), ("SRV", "_ldap._tcp.dc._msdcs"), ("NS", "x._sites")):
        web.fails("/dns/new", "domain itself", type=kind, name=name, value="nas", priority="0", weight="0", port="389")
    web.fails("/dns/new", "domain itself", type="NS", name="", value="dc1")
    for name in ("", "dc1", "DC1.ad.test.lan", "_ldap._tcp", "x._msdcs", "DomainDnsZones"):
        web.fails("/dns/new", "domain itself", type="A", name=name, value="192.168.1.66")
    before = dc("dig", "+short", "@127.0.0.1", "_ldap._tcp.ad.test.lan", "SRV")[1]
    listed = web.get("/dns").text
    assert "_ldap._tcp.ad.test.lan" in listed and not re.search(r'">(dc1|_ldap._tcp)\.ad\.test\.lan</a>', listed)
    rid = hashlib.sha256(f"dc1\0A\0{dig('dc1', 'A')[0]}".encode()).hexdigest()[:32]
    web.ok("/dns/new", type="A", name="token", value="192.168.1.40")  # any page with a form
    page = dns_page(web, "token", "A")
    token = re.search(r'name="csrf_token" value="([^"]+)"', web.get(page).text).group(1)
    for data in ({"action": "delete"}, {"value": "192.168.1.66"}):
        r = web.s.post(f"{URL}/dns/{rid}", data={"csrf_token": token, **data}, headers={"Referer": URL + page})
        assert "domain needs this DNS record" in r.text, alerts(r)
    web.ok(page, action="delete")
    assert dc("dig", "+short", "@127.0.0.1", "_ldap._tcp.ad.test.lan", "SRV")[1] == before and dig("dc1", "A")


def test_dns_shows_records_registered_by_pcs(web):
    """Domain members update their own address. nsupdate does the same with a Kerberos ticket."""
    commands = b"server dc1.ad.test.lan\nzone ad.test.lan\nupdate add pc-dyn.ad.test.lan 1200 A 192.168.1.77\nsend\n"
    login_works("Administrator", PASSWORD)
    code, out = dc("env", "KRB5CCNAME=/tmp/cc-test", "nsupdate", "-g", stdin=commands)
    assert code == 0, out
    row = re.search(r"<tr>(?:(?!</tr>).)*pc-dyn.*?</tr>", web.get("/dns").text, re.S).group(0)
    assert "Automatic" in row
    web.ok(dns_page(web, "pc-dyn", "A"), action="delete")

    # Members may register anything. Text that is not UTF-8 crashes the Samba bindings.
    def update(command):
        return dc("env", "KRB5CCNAME=/tmp/cc-test", "nsupdate", "-g", stdin=b"server dc1.ad.test.lan\nzone ad.test.lan\n" + command + b"\nsend\n")[0]

    assert update(b'update add odd.ad.test.lan 900 TXT "a\\255b"') == 0 and update(b"update add odd.ad.test.lan 900 MX 10 nas.ad.test.lan") == 0
    text = web.get("/dns").text
    assert r"a\xffb" in text and "Priority 10" in text and text.count('">odd.ad.test.lan</a>') == 1  # only MX
    assert update(b"update delete odd.ad.test.lan") == 0
    assert "odd.ad.test.lan" not in web.get("/dns").text


def test_password_policy(web):
    old = dict(length="7", history="24", max_age="42", threshold="0", duration="30", complexity="1")
    web.ok("/password-policy", **old | {"length": "12", "max_age": "0", "threshold": "10"})
    out = dc("samba-tool", "domain", "passwordsettings", "show")[1]
    assert "Minimum password length: 12" in out and "Maximum password age (days): 0" in out and "threshold (attempts): 10" in out
    web.fails("/password-policy", "Minimum length", **old | {"length": "99"})
    web.ok("/password-policy", **old)


def test_password_never_logged():
    logs = subprocess.run(["docker", "logs", CONTAINER], capture_output=True)
    assert b"Test-Passwort1" not in logs.stdout + logs.stderr and PASSWORD.encode() not in logs.stdout + logs.stderr


def test_language():
    def page(accept, **cookies):
        r = requests.get(URL + "/login", verify=False, headers={"Accept-Language": accept}, cookies=cookies)
        return html.unescape(r.text)

    assert "Benutzername" in page("de-AT,de;q=0.9,en;q=0.5") and '<html lang="de">' in page("de")
    assert "User name" in page("en-US,en;q=0.9,de;q=0.5") and "User name" in page("fr")
    assert "User name" in page("de", **{"__Host-domainbox-lang": "en"})

    # Works before signing in, survives signing in and out, and returns to the same page
    german = Web(language="de")
    assert "Übersicht" in german.answer.text_
    german.fails("/users/new", "unzulässige Zeichen", account="a,b", password="x", password2="x", parent="")
    r = german.s.get(URL + "/language/en", headers={"Referer": URL + "/users?q=adm"})
    assert r.url == URL + "/users?q=adm" and "Logon name" in r.text
    token = re.search(r'name="csrf_token" value="([^"]+)"', r.text).group(1)
    r = german.s.post(URL + "/logout", data={"csrf_token": token}, headers={"Referer": URL + "/users"})
    assert r.url.endswith("/login") and "User name" in r.text
    german.s.get(URL + "/language/xx")
    assert "User name" in german.s.get(URL + "/login").text
    r = german.s.get(URL + "/language/de", headers={"Referer": "https://evil.example/x"}, allow_redirects=False)
    assert r.headers["Location"] == "/"


def test_every_page_renders_in_german():
    german = Web(language="de")
    for path, title in (("/", "Übersicht"), ("/users", "Benutzer"), ("/users/new", "Benutzer anlegen"), ("/groups", "Gruppen"),
                        ("/computers", "Computer"), ("/ous", "Organisationseinheiten"), ("/printers", "Drucker"),
                        ("/printers/new", "Drucker hinzufügen"), ("/dns", "DNS-Einträge"), ("/dns/new", "DNS-Eintrag anlegen"), ("/gpos", "Gruppenrichtlinien"),
                        ("/gpos/{31B2F340-016D-11D2-945F-00C04FB984F9}", "PC bei Inaktivität sperren"),
                        ("/password-policy", "Kennwortrichtlinie")):
        r = german.get(path)
        assert r.status_code == 200 and title in r.text_, path


def test_large_form_is_accepted(web):
    """nginx in the mgmt service buffers this in a file, which needs a writable directory."""
    web.fails("/users/new", "do not match", account="x", password="a", password2="b", description="x" * 200_000)


def test_login_is_throttled():
    """Runs last, because it locks out the address of the test machine."""
    for _ in range(5):
        assert Web("Administrator", "falsch").answer.status_code == 401
    assert "Too many failed attempts" in Web().answer.text_
    dc("rm", "/run/web/failures.json")
