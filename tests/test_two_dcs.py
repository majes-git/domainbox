"""Integration tests with a main DC and a second one that has joined its domain.

DC_URL=https://172.30.0.10 DC_CONTAINER=dc1 DC2_URL=https://172.30.0.20 DC2_CONTAINER=dc2 pytest tests/test_two_dcs.py
Only run against a test domain. The main DC is stopped and started again.
"""
import hashlib
import os
import re
import subprocess
import time

import pytest
import requests

from test_web import BASE, CONTAINER, PASSWORD, URL, Web, dns_page, guid

CONTAINER2 = os.environ.get("DC2_CONTAINER", "dc2")
URL2 = os.environ.get("DC2_URL")
SYSVOL = "/var/lib/samba/sysvol/ad.test.lan"
pytestmark = pytest.mark.skipif(not URL2, reason="DC2_URL is not set")


def on(container, *args, **kwargs):
    r = subprocess.run(["docker", "exec", container, *args], capture_output=True, text=True, **kwargs)
    return r.returncode, r.stdout + r.stderr


def wait(check, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        if check():
            return
        time.sleep(2)
    raise AssertionError("not replicated in time")


def copy():
    code, out = on(CONTAINER2, "dc-sync", "--once")
    assert code == 0, out
    return out


def content(container):
    code, out = on(container, "sh", "-c", f"cd {SYSVOL} && find . -type d | sort && find . -type f -print0 | sort -z | xargs -0 md5sum")
    assert code == 0, out
    return out


def acls(container):
    """Permissions as a Windows PC sees them. "smbcacls" resolves the names, so IDs of the DC do not matter."""
    files = on(container, "sh", "-c", "cd /var/lib/samba/sysvol && find ad.test.lan | sort")[1].split("\n")
    script = ('host=$(hostname -f); while read -r f; do echo "$f"; '
              f'smbcacls "//$host/sysvol" "$f" -U "Administrator%{PASSWORD}" 2>&1; done')
    r = subprocess.run(["docker", "exec", "-i", container, "sh", "-c", script], input="\n".join(f for f in files if f),
                       capture_output=True, text=True)
    assert "ALLOWED" in r.stdout and "NT_STATUS" not in r.stdout, r.stdout
    return r.stdout.replace("|SI|", "|")  # "auto-inherited", a note Samba adds when setting permissions


@pytest.fixture(scope="module")
def web():
    return Web(url=URL)


@pytest.fixture(scope="module")
def web2():
    w = Web(url=URL2)
    assert "Overview" in w.answer.text
    return w


def test_users_replicate_in_both_directions(web, web2):
    for source, target, name in ((web, CONTAINER2, "erste"), (web2, CONTAINER, "zweite")):
        uid = guid(source.ok("/users/new", account=name, password="Test-Passwort1", password2="Test-Passwort1", parent=f"CN=Users,{BASE}"))
        wait(lambda: on(target, "samba-tool", "user", "show", name)[0] == 0)
        source.ok(f"/users/{uid}", action="delete")
        wait(lambda: on(target, "samba-tool", "user", "show", name)[0] != 0)


def resolve(container, name, kind):
    return on(container, "dig", "+short", "@127.0.0.1", f"{name}.ad.test.lan", kind)[1].split()


def test_dns_records_on_both_dcs(web, web2):
    names = [on(c, "hostname", "-s")[1].strip().lower() for c in (CONTAINER, CONTAINER2)]
    for w, own, other, record in ((web, CONTAINER, CONTAINER2, "vom-ersten"), (web2, CONTAINER2, CONTAINER, "vom-zweiten")):
        w.ok("/dns/new", type="A", name=record, value="192.168.1.40")
        page = dns_page(w, record, "A")
        # Each DC protects the records of both
        token = re.search(r'name="csrf_token" value="([^"]+)"', w.get(page).text).group(1)
        for name in names:
            w.fails("/dns/new", "domain itself", type="A", name=name, value="192.168.1.66")
            w.fails("/dns/new", "domain itself", type="NS", name="", value=name)
            address = resolve(own, name, "A")
            assert len(address) == 1
            assert not re.search(rf'">{name}\.ad\.test\.lan</a>', w.get("/dns").text)
            rid = hashlib.sha256(f"{name}\0A\0{address[0]}".encode()).hexdigest()[:32]
            for data in ({"action": "delete"}, {"value": "192.168.1.66"}):
                r = w.s.post(f"{w.url}/dns/{rid}", data={"csrf_token": token, **data}, headers={"Referer": w.url + page})
                assert "domain needs this DNS record" in r.text
            assert resolve(own, name, "A") == address
        # Changes reach the other DC
        wait(lambda: resolve(other, record, "A") == ["192.168.1.40"])
        w.ok(page, action="delete")
        wait(lambda: not resolve(other, record, "A"))


def test_policy_edited_on_second_dc(web, web2):
    page = "/gpos/" + guid(web2.ok("/gpos", name="Vom zweiten DC"))
    gid = requests.utils.unquote(page.rsplit("/", 1)[1])
    web2.ok(page, action="settings", side="machine", on_no_widgets="1")
    # Written to the main DC, visible on both right away
    assert on(CONTAINER, "test", "-s", f"{SYSVOL}/Policies/{gid}/Machine/Registry.pol")[0] == 0
    assert 'name="on_no_widgets" value="1" checked' in web2.get(page).text
    copy()
    assert content(CONTAINER) == content(CONTAINER2)
    assert acls(CONTAINER) == acls(CONTAINER2)

    # Same size within the same second, as with a quickly corrected setting
    web2.ok(page, action="settings", side="machine", on_lock_after="1", value_lock_after="10")
    copy()
    web2.ok(page, action="settings", side="machine", on_lock_after="1", value_lock_after="20")
    copy()
    assert content(CONTAINER) == content(CONTAINER2)

    web2.ok(page, action="delete")
    wait(lambda: gid not in on(CONTAINER2, "samba-tool", "gpo", "listall", "-H", "/var/lib/samba/private/sam.ldb")[1])
    copy()
    assert on(CONTAINER2, "test", "-e", f"{SYSVOL}/Policies/{gid}")[0] != 0
    assert content(CONTAINER) == content(CONTAINER2)


def test_copy_repairs_and_removes():
    on(CONTAINER2, "sh", "-c", f"cd {SYSVOL}; echo x > scripts/extra.cmd; mkdir -p 'Policies/{{31B2F340-016D-11D2-945F-00C04FB984F9}}/x/y'; "
                               "echo broken > 'Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/GPT.INI'")
    on(CONTAINER, "sh", "-c", f"echo 'net use' > '{SYSVOL}/scripts/Anmeldung Büro.cmd'")
    copy()
    assert "Anmeldung Büro.cmd" in content(CONTAINER2) and content(CONTAINER) == content(CONTAINER2)
    on(CONTAINER, "rm", f"{SYSVOL}/scripts/Anmeldung Büro.cmd")
    copy()
    assert content(CONTAINER) == content(CONTAINER2)
    assert "changes copied" not in copy(), "a second run must find nothing to do"


def test_missing_source_never_wipes_the_copy():
    before = content(CONTAINER2)
    on(CONTAINER, "mv", f"{SYSVOL}/Policies", "/var/lib/samba/Policies.test")
    try:
        assert on(CONTAINER2, "dc-sync", "--once")[0] != 0
        on(CONTAINER, "mkdir", f"{SYSVOL}/Policies")
        assert on(CONTAINER2, "dc-sync", "--once")[0] != 0
        assert content(CONTAINER2) == before
    finally:
        on(CONTAINER, "rmdir", f"{SYSVOL}/Policies")
        on(CONTAINER, "mv", "/var/lib/samba/Policies.test", f"{SYSVOL}/Policies")
    copy()


def test_only_main_dc_accepts_files():
    for container, expected in ((CONTAINER, True), (CONTAINER2, False)):
        code, out = on(container, "sh", "-c", f'smbclient "//$(hostname -f)/netlogon" -U "Administrator%{PASSWORD}" -c "put /etc/hosts t; rm t"')
        assert (code == 0 and "ACCESS_DENIED" not in out) == expected, out


def test_overview_lists_both(web2):
    page = re.sub(r"\s+", " ", web2.get("/").text_)
    assert "Domain controllers" in page and "In sync" in page and "Not reachable" not in page
    first, second = (u.removeprefix("https://") for u in (URL, URL2))
    assert f"{first}, {second} as the only DNS servers" in page


def test_main_dc_is_down(web2):
    """Users can still sign in and be managed, group policies are read-only."""
    subprocess.run(["docker", "stop", CONTAINER], check=True, capture_output=True)
    try:
        w = Web(url=URL2)
        assert "Overview" in w.answer.text
        uid = guid(w.ok("/users/new", account="notfall", password="Test-Passwort1", password2="Test-Passwort1", parent=f"CN=Users,{BASE}"))
        code, _ = on(CONTAINER2, "sh", "-c", "echo Test-Passwort1 | kinit -c /tmp/cc-test notfall@AD.TEST.LAN")
        assert code == 0
        w.ok(f"/users/{uid}", action="delete")
        page = "/gpos/{31B2F340-016D-11D2-945F-00C04FB984F9}"
        assert "but not changed" in w.get(page).text
        r = w.post(page, action="disable")
        assert "but not changed" in r.text and "alert-success" not in r.text
        assert "but not changed" in w.get("/printers").text
        assert on(CONTAINER2, "dc-healthcheck")[0] == 0
        assert on(CONTAINER2, "dc-sync", "--once")[0] != 0
    finally:
        subprocess.run(["docker", "start", CONTAINER], check=True, capture_output=True)
    wait(lambda: on(CONTAINER, "dc-healthcheck")[0] == 0)
    copy()
