# Samba Active Directory domain controller with web interface
ARG BASE_IMAGE=alpine:3.25
FROM ${BASE_IMAGE}

# Samba before 4.23.15 is affected by CVE-2026-135113 (unauthenticated LDAP heap overflow),
# CVE-2026-125632 and others. The build fails if the package mirror only offers older packages.
RUN apk add --no-cache \
      "samba-dc>=4.23.15" samba-client py3-samba \
      krb5 chrony bind-tools nginx openssl supervisor tini tzdata acl attr bash \
      py3-flask py3-flask-babel py3-flask-wtf py3-gunicorn \
 && adduser -S -D -H -h /nonexistent -s /sbin/nologin -G nogroup webui \
 && rm -f /etc/samba/smb.conf

COPY rootfs/ /
COPY web/ /opt/web/
RUN chmod 755 /usr/local/bin/* && pybabel compile -d /opt/web/translations

VOLUME ["/var/lib/samba", "/backup"]

# DNS, Kerberos, NTP, RPC, NetBIOS, LDAP(S), SMB, kpasswd, Global Catalog, web interface
EXPOSE 53/tcp 53/udp 88/tcp 88/udp 123/udp 135/tcp 137/udp 138/udp 139/tcp \
       389/tcp 389/udp 443/tcp 445/tcp 464/tcp 464/udp 636/tcp 3268/tcp 3269/tcp \
       49152-65535/tcp

HEALTHCHECK --interval=30s --timeout=10s --start-period=180s --retries=3 CMD ["dc-healthcheck"]

ENTRYPOINT ["/sbin/tini", "--", "entrypoint.sh"]
