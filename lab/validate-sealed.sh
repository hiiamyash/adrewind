#!/usr/bin/env bash
# Prove ADRewind captures NTLM-SIGNED/SEALED writes from a real tool (bloodyAD),
# then rolls them back. Requires the lab DC running (./lab/run.sh) and bloodyAD
# on PATH. LAB ONLY.
set -euo pipefail
cd "$(dirname "$0")/.."

PORT=${LDAP_PORT:-13389}
DC="ldap://127.0.0.1:$PORT"
PASS='P@ssw0rd123!'
J="$(mktemp -d)/sealed.jsonl"

echo "[seal] seeding victim + group on the DC"
docker exec adrewind-dc bash -c "samba-tool user delete sv 2>/dev/null; samba-tool user create sv '$PASS' >/dev/null; samba-tool group delete sg 2>/dev/null; samba-tool group add sg >/dev/null" || true

echo "[seal] starting proxy with NTLM seal decryption"
go build -o /tmp/adrewind-seal ./cmd/adrewind
/tmp/adrewind-seal proxy -listen 127.0.0.1:1389 -dc "$DC" \
  -user 'Administrator@LAB.LOCAL' -password "$PASS" \
  -seal-password "$PASS" -journal "$J" -operator lab >/tmp/adrewind-seal.log 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
sleep 2

echo "[seal] bloodyAD (DEFAULT = signed) through the proxy"
bloodyAD --host '127.0.0.1:1389' --dc-ip 127.0.0.1 -d LAB.LOCAL -u Administrator -p "$PASS" add groupMember sg sv
bloodyAD --host '127.0.0.1:1389' --dc-ip 127.0.0.1 -d LAB.LOCAL -u Administrator -p "$PASS" set object sv servicePrincipalName -v 'ADR/sealed.lab.local'
sleep 1

N=$(/tmp/adrewind-seal list -journal "$J" | grep -c modify || true)
echo "[seal] captured $N signed writes (expect 2)"
[ "$N" -eq 2 ] || { echo "FAIL: signed writes not captured"; tail -5 /tmp/adrewind-seal.log; exit 1; }

echo "[seal] rolling back"
/tmp/adrewind-seal undo -dc "$DC" -user 'Administrator@LAB.LOCAL' -password "$PASS" -journal "$J" -yes

M=$(docker exec adrewind-dc samba-tool group listmembers sg 2>/dev/null | wc -l)
S=$(docker exec adrewind-dc samba-tool spn list sv 2>/dev/null | grep -c 'ADR/sealed' || true)
echo "[seal] after rollback: group members=$M spn=$S (expect 0 0)"
docker exec adrewind-dc bash -c 'samba-tool user delete sv 2>/dev/null; samba-tool group delete sg 2>/dev/null' || true
[ "$M" -eq 0 ] && [ "$S" -eq 0 ] && echo "PASS: signed writes captured and reverted" || { echo "FAIL"; exit 1; }
