#!/bin/bash
set -e
REALM=LAB.LOCAL
DOMAIN=LAB
ADMINPASS='P@ssw0rd123!'

if [ ! -f /var/lib/samba/.provisioned ]; then
  echo "[lab] provisioning Samba AD DC for $REALM ..."
  rm -f /etc/samba/smb.conf
  samba-tool domain provision \
    --use-rfc2307 \
    --domain="$DOMAIN" \
    --realm="$REALM" \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="$ADMINPASS" \
    --option="dns forwarder=127.0.0.1"
  cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
  touch /var/lib/samba/.provisioned
  echo "[lab] provision done"
fi

# Allow simple binds over plaintext LDAP so the ADRewind proxy can inspect
# traffic. LAB ONLY - never do this on a real DC.
if ! grep -q "ldap server require strong auth" /etc/samba/smb.conf; then
  sed -i '/^\[global\]/a \\tldap server require strong auth = no' /etc/samba/smb.conf
fi
echo "[lab] starting samba ..."
exec samba -i -s /etc/samba/smb.conf
