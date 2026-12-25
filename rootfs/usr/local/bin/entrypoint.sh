#!/bin/bash
# Provisions the domain or joins an existing one (JOIN_DC) on the first start, then starts all services.
# "mgmt-proxy" only forwards HTTPS to the web interface of the DC container (service "mgmt").
# "restore FILE" instead restores a dc-backup archive into an empty data directory.
set -euo pipefail

STATE=/var/lib/samba
CONF=$STATE/etc
SMB_CONF=/etc/samba/smb.conf
# NT ACLs are stored in user.* instead of security.*, so the container does not need CAP_SYS_ADMIN.
ACL_OPTION="acl_xattr:security_acl_name = user.NTACL"

die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "[entrypoint] $*"; }

if [[ "${1:-}" == mgmt-proxy ]]; then
  until [[ -s /tls/tls.key && -s /tls/tls.crt ]]; do sleep 1; done
  exec nginx -c /etc/nginx/mgmt.conf
fi

[[ -n "${REALM:-}" ]] || die "REALM is not set (e.g. ad.example.com)."
[[ -n "${DOMAIN:-}" ]] || die "DOMAIN is not set (e.g. EXAMPLE)."
HOST=$(hostname -s)
REALM_LC=${REALM,,}; REALM_UC=${REALM^^}; DOMAIN_UC=${DOMAIN^^}
[[ "$REALM_LC" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$ ]] || die "REALM '$REALM' is not a valid DNS name with at least one dot."
[[ "$DOMAIN_UC" =~ ^[A-Z0-9][A-Z0-9-]{0,14}$ ]] || die "DOMAIN '$DOMAIN' is not a valid NetBIOS name (max. 15 characters, no dot)."
[[ "$HOST" =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,14}$ ]] || die "Host name '$HOST' is invalid (max. 15 characters)."
[[ "${HOST^^}" != "$DOMAIN_UC" ]] || die "Host name and DOMAIN must not be the same."
DC_IP=${DC_IP:-$(hostname -i | awk '{print $1}')}
for ip in "$DC_IP" ${DNS_FORWARDER:-} ${JOIN_DC:-}; do
  [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "'$ip' is not an IPv4 address."
done
[[ "$DC_IP" != "${JOIN_DC:-}" ]] || die "JOIN_DC is the address of the existing DC. This DC needs a different DC_IP."

# --- Own address or address of the Docker host --------------------------------
# On the host network, listen on DC_IP only. This also keeps the other addresses of the host
# (docker0, IPv6) out of DNS.
WEB_BIND=0.0.0.0
NET_OPTIONS=()
if [[ "${SHARED_IP:-}" == true ]]; then
  WEB_BIND=$DC_IP
  NET_OPTIONS=("interfaces = lo $DC_IP" "bind interfaces only = yes")
  [[ "${1:-}" == restore ]] || DC_IP=$DC_IP dc-portcheck || exit 1
fi

mkdir -p "$CONF" "$STATE/private" "$STATE/sysvol" /etc/samba /run/samba /var/cache/samba /var/log/samba

# --- Does the file system support what Samba needs? ---------------------------
probe=$(mktemp "$STATE/.probe.XXXXXX")
trap 'rm -f "$probe"' EXIT
setfattr -n user.NTACL -v test "$probe" 2>/dev/null \
  || die "The file system at $STATE does not support extended attributes. Use an ext4 or btrfs volume, not a network share."
setfacl -m u:12345:rwx "$probe" 2>/dev/null \
  || die "The file system at $STATE does not support POSIX ACLs. Use an ext4 or btrfs volume."
rm -f "$probe"; trap - EXIT

# --- Name resolution: the DC asks itself --------------------------------------
FQDN="${HOST,,}.$REALM_LC"
{ echo "127.0.0.1 localhost"; echo "$DC_IP $FQDN ${HOST,,}"; } > /etc/hosts
use_dns() { printf 'search %s\nnameserver %s\n' "$REALM_LC" "$1" > /etc/resolv.conf; }
use_dns 127.0.0.1

write_smb_conf() {
  cat > "$SMB_CONF" <<EOF
# Regenerated on every start. Your own settings go into $CONF/custom.conf
[global]
	server role = active directory domain controller
	realm = $REALM_UC
	workgroup = $DOMAIN_UC
	netbios name = ${HOST^^}
	ad dc functional level = 2016
	${DNS_FORWARDER:+dns forwarder = $DNS_FORWARDER}
	$ACL_OPTION
$(printf '\t%s\n' "${NET_OPTIONS[@]}")
	# The DC is not a print server
	load printers = no
	printcap name = /dev/null
	disable spoolss = yes
	logging = file
	log file = /dev/stdout
	include = $CONF/custom.conf

# ea support = no: otherwise user.NTACL would be exposed as an attribute over SMB
# sysvol.conf: written by dc-sync, only the main DC accepts changes
[sysvol]
	path = $STATE/sysvol
	ea support = no
	include = /etc/samba/sysvol.conf

[netlogon]
	path = $STATE/sysvol/$REALM_LC/scripts
	ea support = no
	include = /etc/samba/sysvol.conf
EOF
  chmod 644 "$SMB_CONF"
}

write_identity() { printf '%s\n%s\n%s\n' "$REALM_UC" "$DOMAIN_UC" "${HOST^^}" > "$CONF/identity"; }

if [[ "${1:-}" == restore ]]; then
  [[ ! -e $STATE/private/sam.ldb ]] || die "There already is a domain in $STATE. Empty or rename the data directory before restoring."
  [[ -f "${2:-}" ]] || die "Backup file '${2:-}' not found."
  rm -rf "$STATE/.restore"
  if ! samba-tool domain backup restore --backup-file="$2" --targetdir="$STATE/.restore" \
      --newservername="${HOST,,}" --host-ip="$DC_IP" "${NET_OPTIONS[@]/#/--option=}" > /tmp/restore.log 2>&1; then
    tail -n 15 /tmp/restore.log >&2
    rm -rf "$STATE/.restore"
    die "Restore failed. DC_HOSTNAME must be a new name that has never been a DC in this domain (e.g. dc2)."
  fi
  rm -rf "${STATE:?}/private" "${STATE:?}/sysvol" "$STATE/.restore/state/web"
  mv "$STATE/.restore/private" "$STATE/private"
  cp -a "$STATE/.restore/state/." "$STATE/"
  rm -rf "$STATE/.restore"
  write_identity
  log "Backup restored. Now start normally: docker compose up -d"
  exit 0
fi

if [[ ! -e $STATE/private/sam.ldb && -n "${JOIN_DC:-}" ]]; then
  # --- First start of an additional DC -----------------------------------------
  [[ -n "${ADMIN_PASSWORD:-}" ]] || die "To join the domain, set ADMIN_PASSWORD to the password of Administrator in the existing domain."
  use_dns "$JOIN_DC"
  peer=$(JOIN_DC=$JOIN_DC REALM_LC=$REALM_LC DOMAIN_UC=$DOMAIN_UC HOST=$HOST dc-joincheck) || exit 1

  log "Joining domain $REALM_LC through $peer ..."
  rm -f "$SMB_CONF"
  if ! PASSWD=$ADMIN_PASSWORD samba-tool domain join "$REALM_LC" DC --server="$peer" -U "$DOMAIN_UC\\Administrator" \
      --dns-backend=SAMBA_INTERNAL --option="netbios name = ${HOST^^}" \
      --option="ad dc functional level = 2016" --option="$ACL_OPTION" "${NET_OPTIONS[@]/#/--option=}" \
      > /tmp/join.log 2>&1; then
    tail -n 30 /tmp/join.log >&2
    rm -rf "${STATE:?}/private" "${STATE:?}/sysvol"
    die "This DC could not join the domain."
  fi
  write_identity
  provisioned=1
  touch "$CONF/custom.conf"
  dc-sync --share
  write_smb_conf
  # Still through the other DC, because PCs may ask this one for group policies as soon as it runs
  dc-sync --once || log "WARNING: The group policies could not be copied yet, this is retried every minute."
  use_dns 127.0.0.1
  log "Joined the domain. You can now delete ADMIN_PASSWORD from .env."
elif [[ ! -e $STATE/private/sam.ldb ]]; then
  # --- First start -----------------------------------------------------------
  [[ -n "${ADMIN_PASSWORD:-}" ]] || die "ADMIN_PASSWORD must be set for the first start."
  classes=0
  for re in '[a-z]' '[A-Z]' '[0-9]' '[^a-zA-Z0-9]'; do [[ "$ADMIN_PASSWORD" =~ $re ]] && classes=$((classes+1)); done
  (( ${#ADMIN_PASSWORD} >= 10 && classes >= 3 )) \
    || die "ADMIN_PASSWORD needs at least 10 characters from 3 groups (lower case, upper case, digits, symbols)."

  log "Provisioning domain $REALM_LC ..."
  rm -f "$SMB_CONF"
  if ! samba-tool domain provision \
      --server-role=dc --use-rfc2307 --dns-backend=SAMBA_INTERNAL \
      --realm="$REALM_UC" --domain="$DOMAIN_UC" --host-name="${HOST,,}" --host-ip="$DC_IP" \
      --adminpass="$ADMIN_PASSWORD" --function-level=2016 \
      --option="ad dc functional level = 2016" --option="$ACL_OPTION" "${NET_OPTIONS[@]/#/--option=}" \
      > /tmp/provision.log 2>&1; then
    tail -n 30 /tmp/provision.log >&2
    # Remove the half-created database so that the next start begins cleanly
    rm -rf "${STATE:?}/private" "${STATE:?}/sysvol"
    die "The domain could not be provisioned."
  fi
  write_identity
  provisioned=1
  log "Domain provisioned. You can now delete ADMIN_PASSWORD from .env."
elif [[ -e $CONF/identity ]]; then
  current=$(printf '%s\n%s\n%s' "$REALM_UC" "$DOMAIN_UC" "${HOST^^}")
  [[ "$current" == "$(cat "$CONF/identity")" ]] \
    || die "REALM, DOMAIN or host name do not match the existing domain ($(tr '\n' ' ' < "$CONF/identity"))."
fi

if [[ -n "${ADMIN_PASSWORD:-}" && -z "${provisioned:-}" ]]; then
  log "NOTE: ADMIN_PASSWORD is ignored because the domain already exists. To set a new password:"
  log "      docker compose exec dc samba-tool user setpassword Administrator"
fi

touch "$CONF/custom.conf"
write_smb_conf
dc-sync --share || log "WARNING: SYSVOL stays read-only until dc-sync can determine the main DC."
dc-mfa setup || log "WARNING: The storage for two-step sign-in could not be prepared, dc-sync tries again."
# Always ask the KDC of this DC. Found through DNS it could be another DC, which may be down or not know this one yet.
cat > /etc/krb5.conf <<EOF
[libdefaults]
	default_realm = $REALM_UC
	dns_lookup_realm = false
[realms]
	$REALM_UC = {
		kdc = $DC_IP
		default_domain = $REALM_LC
	}
[domain_realm]
	${HOST,,} = $REALM_UC
	.$REALM_LC = $REALM_UC
EOF
chmod 644 /etc/krb5.conf

# --- Time service: signed NTP for domain members -----------------------------
mkdir -p "$STATE/ntp_signd" /run/chrony; chmod 750 /run/chrony
chown chrony:chrony /run/chrony; chown root:chrony "$STATE/ntp_signd"; chmod 750 "$STATE/ntp_signd"
{
  echo "ntpsigndsocket $STATE/ntp_signd"
  echo "local stratum 8"
  echo "cmdport 0"
  [[ "${SHARED_IP:-}" != true ]] || echo "bindaddress $DC_IP"
  for net in ${NTP_ALLOW:-10.0.0.0/8 172.16.0.0/12 192.168.0.0/16}; do echo "allow $net"; done
} > /etc/chrony/chrony.conf

# --- Web interface ------------------------------------------------------------
WEB=$STATE/web
mkdir -p "$WEB" /run/web/sessions
if [[ ! -e $WEB/tls.key ]]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=$FQDN" \
    -addext "subjectAltName=DNS:$FQDN,DNS:${HOST,,},IP:$DC_IP" \
    -keyout "$WEB/tls.key" -out "$WEB/tls.crt" 2>/dev/null
fi
(umask 077; head -c 32 /dev/urandom | base64 > /run/web/secret)
chown -R webui:nogroup "$WEB" /run/web
mkdir -p /run/mgmt; chown webui:nogroup /run/mgmt
chmod 700 "$WEB" /run/web /run/web/sessions /run/mgmt; chmod 600 "$WEB/tls.key"
# The web interface must be able to traverse $STATE to its own directory, but not into private/
chmod 755 "$STATE"; chmod 700 "$STATE/private"

mkdir -p /backup; chmod 700 /backup
unset ADMIN_PASSWORD
[[ "${WEB_MGMT:-}" == true ]] || WEB_MGMT=false
export WEB_MGMT WEB_BIND DC_IP REALM=$REALM_LC DC_FQDN=$FQDN WEB_ADMIN_GROUP=${WEB_ADMIN_GROUP:-Domain Admins}
log "Starting: https://$DC_IP/ (web interface), DC $FQDN"
exec supervisord -n -c /etc/supervisord.conf
