# DomainBox

An Active Directory domain for Windows 11 PCs in a single Docker container, designed to run on a NAS
(UGREEN, Synology, QNAP) or any other Linux machine with Docker.

- **Domain controller:** Samba 4.23 with DNS, Kerberos, LDAP, SYSVOL and signed time, functional level 2016
- **Web interface:** users, groups, computers, DNS records, organizational units, printers, group policies, password policy.
  Available in English and German. It follows the browser language and can be switched in the top right corner.
- **Daily backup** at 02:30 to `data/backup`

| Overview | Group policy |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Group policy](docs/screenshots/policy.png) |

> **Status:** early version. Automated tests cover the container and web interface, and a Linux client has joined
> the domain. A first Windows 11 PC has joined as well. It has not yet been tested on a UGREEN NAS or on ARM. Start with a single
> test PC.

## Requirements

- Docker with Compose. On UGREEN: the "Docker" app, plus SSH for the setup.
- An ext4 or btrfs volume on the NAS, not a network share. The container checks this at startup.
- A free static IP address on your LAN. The container gets it exclusively through macvlan, so there are no port
  conflicts with services on the NAS. The NAS must use a wired connection for this. On a machine that only runs
  DomainBox, the container can [use the address of the machine](#sharing-the-address-of-the-docker-host) instead.
- Windows 11 Pro, Enterprise or Education. The Home edition cannot join a domain.

## Installation

```sh
git clone https://github.com/majes-git/domainbox && cd domainbox
cp .env.example .env
ip route | grep default         # shows gateway and interface (after "dev")
nano .env
docker compose up -d --build
docker compose logs -f          # until "Starting: https://..." appears
```

`REALM`, `DOMAIN` and `DC_HOSTNAME` are permanent, so choose them carefully. For `REALM`, a subdomain of a domain
you own works best, for example `ad.example.com`. `.local` conflicts with mDNS.

Then delete `ADMIN_PASSWORD` from `.env`, open `https://<DC_IP>/` and sign in as `Administrator` (not `admin`). The browser
warns about the self-signed certificate. To use your own, store it as `data/samba/web/tls.crt` and `tls.key` and
run `docker compose restart`.

`ADMIN_PASSWORD` is only used to create the domain. Changing it in `.env` later has no effect. If signing in fails
or you forgot the password, set a new one:

```sh
docker compose exec dc samba-tool user setpassword Administrator
```

Like any other password, the one of `Administrator` expires after 42 days. You can change that under
"Password policy", or for a single user with "Password never expires".

**`DC_IP` must not be the address of the NAS itself**, except in
[shared address mode](#sharing-the-address-of-the-docker-host). The domain controller has its own address in the LAN.
If both are the same, `https://<DC_IP>/` ends at the NAS and is refused.

**`DC_IP` cannot be reached from the NAS itself.** This is how macvlan works and does not affect the PCs. Test from
another device. To open the web interface at the address of the NAS as well, see the next section and set `MGMT_IP`
to that address. This also works with a single network interface.

To change `DC_IP` later, edit `.env`, run `docker compose up -d` and enter the new address as DNS server on the PCs.

### Sharing the address of the Docker host

On a server or virtual machine that only runs DomainBox, the domain controller can use the address of that machine. No
second address is needed, and the web interface can also be opened from the machine itself. A NAS is usually not
suitable, because its own file sharing already uses port 445.

The machine needs a static address. In `.env`, set `DC_IP` to it and enable the mode:

```sh
DC_IP=192.168.1.10
COMPOSE_FILE=compose.yaml:compose.shared-ip.yaml
```

Leave `LAN_GATEWAY` and `LAN_INTERFACE` in the file, they are not used in this mode. This requires Docker Compose
2.24.4 or newer (`docker compose version`).

An existing domain is kept when you switch. Run `docker compose down` **before** editing `.env`, then
`docker compose up -d --build`. If `DC_IP` changes, enter the new address as DNS server on the PCs.

The container uses the network of the host directly and listens only on `DC_IP` and `127.0.0.1`. If another program
already uses one of the ports, the container does not start and `docker compose logs` lists the ports. If the host has a
firewall, allow these ports from the LAN: TCP 53, 88, 135, 139, 389, 443, 445, 464, 636, 3268, 3269, 49152-65535 and
UDP 53, 88, 123, 137, 138, 389, 464.

### Web interface on a second network interface

If the NAS has several interfaces, for example `eth1` for the LAN and `eth0` for management, set `LAN_INTERFACE`
to the LAN side (`eth1`). To open the web interface from the management network as well, add this to `.env`, with
the address the NAS has on `eth0`:

```sh
COMPOSE_PROFILES=mgmt
MGMT_IP=192.168.100.5
MGMT_PORT=8443
```

After `docker compose up -d` it is available at `https://<MGMT_IP>:8443/`, and still at `https://<DC_IP>/`. Only
the web interface is published there. The domain controller stays on the LAN, because a second address in DNS
would make PCs contact the wrong one. If the NAS has a firewall, allow the port there.

## Adding a Windows 11 PC

1. The PC must use `DC_IP` as its **only** DNS server, otherwise it cannot find the domain. The easiest way is to
   set it in the DHCP server of your router. The DC forwards all other names to `DNS_FORWARDER`. If the router
   also hands out IPv6 DNS servers, turn that off. Otherwise Windows may ask the router instead of the DC and report
   that the domain could not be found. To check, turn off IPv6 on the network adapter of the PC and try again.
2. Settings → Accounts → Access work or school → Connect → "Join this device to a local Active Directory domain",
   or in PowerShell as administrator: `Add-Computer -DomainName ad.example.com -Restart`
3. Confirm with `Administrator` and restart.
4. Check: `nltest /dsgetdc:ad.example.com` and `gpupdate /force`

New PCs end up in the `Computers` container. This is not an organizational unit, so only policies for the entire
domain apply there. To target a PC with specific policies, move it to an organizational unit in the web interface.

## DNS records

Under "DNS", the web interface manages records of the types A, AAAA, CNAME, MX, NS, SRV and TXT in the zone of the
domain, for example `nas.ad.example.com` for the NAS. Windows PCs register their own addresses, these records are
marked "Automatic". A wildcard such as `*.apps` works as well.

To find names for addresses (PTR records), create a reverse zone for your network there, for example
`192.168.1.0/24`. PCs can then register in it themselves.

The records that PCs need to find the domain are listed separately and cannot be changed. The DC does not forward
queries for a subdomain delegated with NS records to its name server, a limitation of the DNS server in Samba. For
everything else, use the DNS console on a Windows PC in the domain (optional feature "RSAT: DNS Server Tools"). Both
can be used side by side.

## Printers

The web interface creates a policy named "DomainBox printers". Its startup script syncs the printers of each PC
with the list at boot: new printers are added, removed ones are deleted. Printers that users set up themselves are
left alone. PCs print directly to the device.

- **IPP:** Windows uses its built-in driver. The right choice for almost all network printers of the last ten years.
- **TCP/IP:** for older devices. The driver must already be present on the PC.

The log on the PC is `C:\Windows\DomainBox\printers.log`.

## Group policies

The web interface offers a selection of common Windows 11 settings plus arbitrary registry values. For everything
else, use Microsoft's Group Policy Management on a Windows PC in the domain (optional feature "RSAT: Group Policy
Management Tools"). Both can be used side by side.

## Backup and restore

```sh
docker compose exec dc dc-backup      # back up now
```

Backups contain all password hashes of the domain. Keep them protected, and store a copy outside the NAS.

To restore:

```sh
docker compose down
mv data/samba data/samba.old
nano .env                             # set DC_HOSTNAME to a new name, e.g. dc2
docker compose run --rm dc restore /backup/samba-backup-....tar.bz2
docker compose up -d
```

The new host name is mandatory, Samba does not accept the old one again. `DC_IP` can stay the same, the PCs find
the new DC through DNS.

## Updates

```sh
git pull
docker compose build --pull --no-cache && docker compose up -d
```

Run this regularly, at least once a month. In December 2026 Samba fixed critical vulnerabilities, including
[CVE-2026-135113](https://www.samba.org/samba/latest_news.html), which can be exploited without signing in. The
build fails if it only finds a Samba version older than 4.23.15. Never expose the ports of the container to the
internet.

## Security

- The container runs without `privileged` and without extra capabilities. To make this possible, NT ACLs are stored
  in `user.NTACL` instead of `security.NTACL`. As a result, `samba-tool ntacl sysvolcheck` and `ntacl get` report
  errors.
- The web interface runs as a separate user without access to the Samba database. At sign-in it obtains a Kerberos
  ticket and acts only with the permissions of that account. Passwords are not stored.
- Members of `Domain Admins` have access, including nested members. Change this with `WEB_ADMIN_GROUP`.
- After 5 failed attempts, sign-in to the web interface is blocked for 5 minutes. Every change is logged with the
  user's name in `docker compose logs`.

## Limitations

- There is a single DC. If the NAS is down, users can only sign in with cached credentials.
- The DC is not a file or print server. The NAS and the printers themselves take care of that.
- Custom `smb.conf` settings belong in `data/samba/etc/custom.conf`.

## Development

| Path | Content |
| --- | --- |
| `compose.shared-ip.yaml` | Shared address mode |
| `rootfs/usr/local/bin/entrypoint.sh` | First-start provisioning, restore |
| `rootfs/etc/supervisord.conf` | Services: Samba, chrony, web interface, backup |
| `web/app.py` | Pages of the web interface |
| `web/directory.py`, `web/gpo.py`, `web/printers.py`, `web/dnszone.py` | AD, group policies, printers, DNS |
| `web/catalog.py` | Windows settings on offer, extend here |
| `web/translations/` | Translations |
| `tests/` | Tests, see the top of `test_web.py` for the integration tests |

Texts in the code are English. After changing them, update the German translation (needs `pip install Babel Jinja2`)
and fill in the new entries in `web/translations/de/LC_MESSAGES/messages.po`:

```sh
cd web
pybabel extract -F babel.cfg -k N_ -k _l --no-location -o messages.pot .
pybabel update -i messages.pot -d translations --no-fuzzy-matching --ignore-obsolete
```

The image build compiles the translations. `tests/test_translations.py` reports missing entries.
