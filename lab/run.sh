#!/usr/bin/env bash
# Build and start a throwaway Samba AD DC for validating ADRewind, then run
# the validator against it. LAB ONLY — this DC allows plaintext simple binds.
set -euo pipefail

cd "$(dirname "$0")"
IMAGE=adrewind-samba
NAME=adrewind-dc
LDAP_PORT=${LDAP_PORT:-13389}
LDAPS_PORT=${LDAPS_PORT:-13636}

echo "[lab] building $IMAGE ..."
docker build -t "$IMAGE" .

echo "[lab] (re)starting $NAME on 127.0.0.1:$LDAP_PORT ..."
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --hostname dc01 --privileged \
  -p "$LDAP_PORT:389" -p "$LDAPS_PORT:636" "$IMAGE" >/dev/null

echo "[lab] waiting for the DC to provision and serve LDAP ..."
for i in $(seq 1 60); do
  if docker exec "$NAME" bash -c 'ss -tln 2>/dev/null | grep -q :389'; then
    echo "[lab] DC is up."
    break
  fi
  sleep 2
  if [ "$i" = 60 ]; then echo "[lab] DC did not come up in time"; docker logs "$NAME" | tail -20; exit 1; fi
done

echo "[lab] running the validator ..."
cd ..
ADR_DC="ldap://127.0.0.1:$LDAP_PORT" go run ./cmd/labvalidate

echo
echo "[lab] stop and remove the DC with:  docker rm -f $NAME"
