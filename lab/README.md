# ADRewind validation lab

A throwaway **Samba Active Directory domain controller** in Docker, used to
validate ADRewind end to end against a real directory (not the mock DC the
unit tests use).

> ⚠️ **Lab only.** This DC is configured with
> `ldap server require strong auth = no` so the proxy can inspect plaintext
> LDAP. Never configure a real DC this way. Only ever point ADRewind at a
> directory you are authorised to test.

## One command

```bash
./lab/run.sh
```

It builds the image, starts the DC (`LAB.LOCAL`, admin `Administrator` /
`P@ssw0rd123!`) on `127.0.0.1:13389`, waits for it to serve LDAP, and runs
`cmd/labvalidate` against it. Expected result:

```
10 passed, 0 failed
```

Stop it with `docker rm -f adrewind-dc`.

## What the validator proves (against real Samba AD)

| Check | Technique | Proven |
|---|---|---|
| A | Machine-account creation (Add) | write forwarded + captured |
| B | Group-member grant (Modify add) | captured + rolled back + read-back gone |
| C | SPN set — Kerberoasting (Modify add) | captured + rolled back + read-back gone |
| D | `nTSecurityDescriptor` read with the SD-flags control | SD control works on real AD |
| E | A write the DC rejects | recorded as `rejected`, not `applied` |
| F–I | Rollback of every open change, confirmed on the DC | reverted + verified |
| J | Journal hash chain | intact |

## Manual exercise with a real tool

```bash
# start the proxy in front of the lab DC
go run ./cmd/adrewind proxy -listen 127.0.0.1:1389 \
  -dc ldap://127.0.0.1:13389 -user 'Administrator@LAB.LOCAL' -password 'P@ssw0rd123!' \
  -journal /tmp/eng.jsonl -operator you

# point a tool at the proxy (plaintext LDAP so capture works), then:
go run ./cmd/adrewind list     -journal /tmp/eng.jsonl
go run ./cmd/adrewind undo -dc ldap://127.0.0.1:13389 \
  -user 'Administrator@LAB.LOCAL' -password 'P@ssw0rd123!' -journal /tmp/eng.jsonl
```

### Signed LDAP (bloodyAD default) — now captured

bloodyAD and most modern tools negotiate NTLM **signing/sealing** by default.
Give the proxy the bind account's credential and it passively decrypts that
traffic, so signed writes are captured:

```bash
./lab/validate-sealed.sh
```

This starts the proxy with `-seal-password`, runs bloodyAD in its default
signed mode through it, and shows both writes captured and rolled back,
confirmed on the real DC (`PASS: signed writes captured and reverted`).

Kerberos (AES) seal and StartTLS/LDAPS are still tunnelled uncaptured — see
`docs/STATUS.md`.
