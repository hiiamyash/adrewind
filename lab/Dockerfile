FROM debian:12
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      samba samba-ad-provision samba-dsdb-modules samba-vfs-modules smbclient ldap-utils winbind libnss-winbind krb5-user \
      ca-certificates procps iproute2 && \
    rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 389 636 88 464
ENTRYPOINT ["/entrypoint.sh"]
