# DomainBox

An Active Directory domain for Windows 11 PCs in a single Docker container, designed to run on a NAS
(UGREEN, Synology, QNAP) or any other Linux machine with Docker.

- **Domain controller:** Samba 4.23 with DNS, Kerberos, LDAP, SYSVOL and signed time, functional level 2016
- **Web interface:** users, groups, computers, DNS records, organizational units, printers, group policies, password policy.
  Available in English and German. It follows the browser language and can be switched in the top right corner.
- **Second domain controller** (optional) on another device, so that sign-in keeps working if one fails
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

To change `DC_IP` later, edit `.env`, run `docker compose up -d` and enter the new address as DNS server on the PCs. A
second domain controller learns the new address by itself within a few minutes, as long as it is running.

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

## Second domain controller

A second DomainBox on another device keeps the domain running if the first one fails. Both hold the same users, groups,
computers, DNS records and group policies, and PCs can sign in at either one. It does not replace the backup: if you
delete a user by mistake, the user disappears from both.

Use a separate device. Both address modes work and can be mixed, for example a small server in shared address mode and
a NAS with its own container address. The clocks of both devices must be right, so turn on time synchronization.

1. Update the existing DC (see [Updates](#updates)) and run a backup there: `docker compose exec dc dc-backup`
2. Install DomainBox on the second device as described above, but with these values in `.env`:

   ```sh
   REALM=ad.example.com        # same as on the first DC
   DOMAIN=EXAMPLE              # same as on the first DC
   DC_HOSTNAME=dc2             # new name
   DC_IP=192.168.1.11          # new address
   JOIN_DC=192.168.1.10        # address of the first DC
   ADMIN_PASSWORD='...'        # current password of Administrator in the domain
   ```

   **Do not forget `JOIN_DC`.** Without it, the container creates a separate new domain with the same name.
3. After `docker compose up -d --build`, wait for "Joined the domain" in `docker compose logs -f`, then delete
   `ADMIN_PASSWORD` from `.env`. `JOIN_DC` has no effect any more and can stay.
4. Enter both addresses as DNS servers in the DHCP server of the router, or on the PCs. Without this, the PCs do not
   find the second DC when the first one is down.

It can take 10 to 15 minutes until the first DC has fetched changes from the second one for the first time. After that,
changes arrive within seconds. The overview page of the web interface shows whether both are in sync.

**Main DC:** Samba does not replicate the files of the group policies. The first DC is therefore the main DC for them, and
the other one copies them once a minute. The web interface on the second DC edits group policies and printers directly
on the main DC. While that one is down, they are read-only. Everything else can be changed on either DC. The shares
`sysvol` and `netlogon` only accept files on the main DC.

### If one of them fails

If it comes back, you do not have to do anything. If it is lost for good, remove it from the domain on the remaining DC.
In this example `dc1` is lost and `dc2` remains:

```sh
docker compose exec dc samba-tool fsmo seize --role=all --force       # only if the main DC was lost
docker compose exec dc samba-tool domain demote --remove-other-dead-server=DC1
```

`dc2` is now the main DC. **Never start the lost DC with its old data again.** To get back to two, set up a new one with an
empty `data` directory and `JOIN_DC` set to the remaining DC. It may use the old address, but give it a new name such as
`dc3`. With the old name, the remaining DC has to be restarted before it accepts the new one.

To make the second DC the main one while both are running, for example before replacing the first device, run this on
the second DC, at least two minutes after the last change to a group policy:
`docker compose exec dc samba-tool fsmo transfer --role=all -U Administrator`

To remove the second DC while both are running, run `docker compose exec dc samba-tool domain demote -U Administrator`
on it and then `docker compose down`.

## Adding a Windows 11 PC

1. The PC must use `DC_IP` as its **only** DNS server (or the addresses of both DCs, if you have two), otherwise it cannot find the domain. The easiest way is to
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

## Files and profiles on the NAS

Users can have the same files and settings on every PC. There are two ways, which can be combined:

- **Folder redirection** keeps folders such as Desktop and Documents directly on the NAS. Usually the better choice, because
  nothing is copied at sign-in. Set it up in a group policy, on the "User" tab.
- **Roaming profile** copies the whole Windows profile from the NAS at sign-in and back at sign-out. Set the profile path on the
  page of a user. Large profiles make both slow, and if a user is signed in to two PCs at once, changes can get lost.

If you want both, start with folder redirection and add the profile path once the folders have moved. This keeps the profiles small.

### Preparing the NAS

The files are on the NAS (or another file server), not on the domain controller.

1. Join the NAS to the domain, with `DC_IP` as its DNS server. On UGREEN (UGOS 1.20 or newer): Control Panel → Domain/LDAP.
   Synology and QNAP offer this as well.
2. If the NAS is not listed under "DNS", create an A record for it there. Always use its name in paths, not its address.
3. Create **separate** shares, for example `users$` for redirected folders and `profiles$` for profiles. The `$` hides a share
   from the network view. Turn off offline caching for `profiles$` if the NAS has such a setting.
4. Give `Domain Users` read and write access to the shares.
5. Sign in to a PC as `Administrator`, open the properties of the main folder of each share → Security → Advanced, disable
   inheritance and set these permissions. Remove all others, otherwise users may be able to read the files of others.

   | Account | Access | Applies to |
   | --- | --- | --- |
   | SYSTEM | Full control | This folder, subfolders and files |
   | Administrators | Full control | This folder only |
   | CREATOR OWNER | Full control | Subfolders and files only |
   | Domain Users | List folder / read data, Create folders / append data, Read attributes, Read extended attributes, Read permissions, Traverse folder | This folder only |

   These are the [permissions recommended by Microsoft](https://learn.microsoft.com/windows-server/storage/folder-redirection/deploy-folder-redirection).
   If the NAS cannot store them, do not use it for this.
6. Try it with a test user first, and check with a second user that they cannot open the folders of the first one.

### Folder redirection

Create a policy, open the "User" tab, enter the share (such as `\\nas\users$`), select the folders and link the policy to the
organizational unit with the **users**. Windows creates `\\nas\users$\<user>\Documents` and so on, moves the existing files there and
gives access only to the user. Administrators cannot open these folders without taking ownership.

It takes effect at the second sign-in. To make it work at the first one, turn on "Wait for the network at startup" in a policy for
the PCs. If it does not work, look for "Folder Redirection" in the application log of the Windows Event Viewer.

If you turn off the redirection or remove the policy, the folders stay on the NAS, unless "copy the files back to the PC" was selected
while the redirection was active. Settings made with the Windows console that differ per group are kept and can only be changed there.

### Roaming profile

Enter a path such as `\\nas\profiles$\%username%` on the page of the user. `%username%` is replaced when saving. The folder
appears on the NAS after the next sign-in and sign-out, with the ending `.V6` that Windows adds. Leave this ending out in the path.
A new path may take two sign-ins to apply.

## Backup and restore

```sh
docker compose exec dc dc-backup      # back up now
```

Backups contain all password hashes of the domain. Keep them protected, and store a copy outside the NAS.

If a [second domain controller](#second-domain-controller) is still running, do not restore a backup. Set up the failed one
again instead, it gets everything from the other. A backup brings back the domain with a single DC, so restore it only
if all DCs are lost or the domain itself is damaged, and with all other DCs switched off for good.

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

- With a single DC, users can only sign in with cached credentials while the NAS is down. A
  [second domain controller](#second-domain-controller) avoids this.
- The DC is not a file or print server. The NAS and the printers themselves take care of that.
- Custom `smb.conf` settings belong in `data/samba/etc/custom.conf`.

## Development

| Path | Content |
| --- | --- |
| `compose.shared-ip.yaml` | Shared address mode |
| `rootfs/usr/local/bin/entrypoint.sh` | First-start provisioning, joining a domain, restore |
| `rootfs/usr/local/bin/dc-sync` | Several DCs: copies SYSVOL, state for the overview |
| `rootfs/etc/supervisord.conf` | Services: Samba, chrony, web interface, backup, sync |
| `web/app.py` | Pages of the web interface |
| `web/directory.py`, `web/gpo.py`, `web/printers.py`, `web/dnszone.py` | AD, group policies, printers, DNS |
| `web/redirection.py` | File format of the folder redirection |
| `web/controllers.py` | Several DCs: state, access to the main DC |
| `web/catalog.py` | Windows settings on offer, extend here |
| `web/translations/` | Translations |
| `tests/` | Tests, see the top of `test_web.py` and `test_two_dcs.py` for the integration tests |

Texts in the code are English. After changing them, update the German translation (needs `pip install Babel Jinja2`)
and fill in the new entries in `web/translations/de/LC_MESSAGES/messages.po`:

```sh
cd web
pybabel extract -F babel.cfg -k N_ -k _l --no-location --no-wrap -o messages.pot .
pybabel update -i messages.pot -d translations --no-fuzzy-matching --ignore-obsolete --no-wrap
```

The image build compiles the translations. `tests/test_translations.py` reports missing entries.
