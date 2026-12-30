# ADRewind

**An intercepting LDAP proxy that records every Active Directory write an attack tool makes — with the exact value it overwrote — and later undoes those writes, proving each one is undone by reading it back from the directory.**

Red-team and pentest tools are good at recording what you *did* to Active Directory. Almost none check that you *undid* it. At the end of an engagement the RBCD delegation you set, the shadow-credential key you added, the SPN you planted and the ACE you wrote are all still there, and cleanup is a spreadsheet and a good memory. ADRewind makes the cleanup a property of the tooling instead of the operator.

```
tool (bloodyAD / Certipy / Impacket / PowerShell)
        │  ldap://127.0.0.1:389
        ▼
┌───────────────────────┐     reads before-image
│      ADRewind         │──────────────────────────► Domain Controller
│   intercepting proxy  │◄─────────────────────────   (ldap / ldaps)
└───────────────────────┘     forwards write verbatim
        │
        ▼
  hash-chained journal  ──►  adrewind undo  ──►  read-back verified rollback
  (optionally encrypted)     adrewind report ──► client-ready deliverable
```

> ⚠️ **Authorized testing only.** Point ADRewind at a directory you have written permission to test. Rollback restores *directory state*; it does **not** revoke Kerberos tickets, certificates or passwords an attack already obtained. Those are called out per technique and must be handled with the client.

---

## Why it's different

| Tool | What it does | The gap ADRewind fills |
|---|---|---|
| [ldapx](https://github.com/Macmod/ldapx) | LDAP proxy that transforms requests | No change journal, no undo |
| [Redsweep](https://github.com/1337exe/Redsweep) | Change ledger + rollback verifier for engagements | Operator registers each change by hand; not wired into LDAP |
| [bloodyAD](https://github.com/CravateRouge/bloodyAD) / Certipy / Impacket | Perform the attacks | You remember and reverse each change yourself |

ADRewind is the combination: it sits in the LDAP path, so it captures the before-image **automatically for any tool** that speaks LDAP, and the rollback is **verified** — a change is "reverted" only when the directory read-back matches the captured value, never just because the undo command returned success.

## What it captures and can undo

| Technique | Attribute / operation | ATT&CK | Rollback |
|---|---|---|---|
| RBCD | `msDS-AllowedToActOnBehalfOfOtherIdentity` | T1098 | remove the delegation |
| Shadow Credentials | `msDS-KeyCredentialLink` | T1098 | remove the key |
| Targeted Kerberoasting | `servicePrincipalName` | T1558.003 | remove the SPN |
| DACL abuse | `nTSecurityDescriptor` | T1098 | restore the descriptor |
| AD CS ESC (UPN/dNSHostName/template) | `userPrincipalName`, `dNSHostName`, `msPKI-*` | T1649 | restore the attribute |
| Machine account creation | Add `objectClass: computer` | T1136.002 | delete the account |
| Object deletion | Delete | T1485 | re-create from the before-image |
| Rename / move | ModifyDN | — | rename back |
| Password reset | `unicodePwd` | T1098 | **not reversible** — flagged, must be `accept`-ed |

Any other LDAP write is captured generically and can be rolled back from its before-image; the table above is just what gets a named technique label in the report.

## Install

```bash
go install github.com/hiiamyash/adrewind/cmd/adrewind@latest
# or from a clone:
go build -o adrewind ./cmd/adrewind
```

Requires Go 1.26+. No external services; the only runtime dependency is a reachable domain controller.

## Prove it works in 10 seconds (no DC needed)

```bash
adrewind selftest
```

This spins up an **in-process mock domain controller**, runs the proxy in front of it, drives a real RBCD write through the proxy with an LDAP client, rolls it back, and confirms by read-back that the directory is restored — then confirms tamper-detection on the journal. It exits non-zero on any failure, so CI and a sceptical reviewer can both trust it.

```
ADRewind self-test (mock DC, no network)
  1. mock DC up at ldap://127.0.0.1:43725
  2. proxy up at 127.0.0.1:41835
  3. RBCD write applied through the proxy and recorded
  4. journal intact: 1 applied change, classified as "RBCD ...", before-image captured
  5. rollback reverted the change; read-back confirms the attribute is gone
  6. engagement is clean; tamper detection works

PASS: proxy captured the attack, rollback restored the directory, journal verified.
```

## Use it on a real engagement

```bash
# 1. (optional) encrypt the journal — before-images can hold sensitive values
adrewind keygen -out engagement.key

# 2. run the proxy in front of the DC
adrewind proxy \
  -listen 127.0.0.1:389 \
  -dc ldap://10.0.0.10:389 \
  -domain LAB -user svc_test -password-env ADR_PASS \
  -operator alice -key engagement.key

# 3. point your tools at the proxy instead of the DC
bloodyAD --host 127.0.0.1 -d lab.local -u svc_test -p "$ADR_PASS" \
  add rbcd 'WS01$' 'ATTACKER$'

# 4. watch, review, and clean up
adrewind list                     # every change, its technique and status
adrewind show C-1a2b3c4d          # one change in full, with its before-image
adrewind undo -dc ldap://10.0.0.10:389 -domain LAB -user svc_test -password-env ADR_PASS --dry-run
adrewind undo -dc ldap://10.0.0.10:389 -domain LAB -user svc_test -password-env ADR_PASS
adrewind status                   # exits non-zero while anything is still open
adrewind report -format md -engagement "ACME Q1" -out report.md
```

A password reset (or anything else that can't be read back) is reported as irreversible. Reset it with the client, then record that decision so the engagement can close clean:

```bash
adrewind accept -reason "client reset svc_test password out of band" C-9f8e7d6c
```

## How rollback stays safe

- **Before-image first.** The proxy reads the object's current values and writes them to the journal *before* forwarding the attack write, and `fsync`s that line, so a crash mid-write still leaves a recoverable record.
- **Verified, not assumed.** A change is `reverted` only when a post-undo read-back equals the captured value. If the undo write succeeds but the read-back disagrees, it's `revert-failed` and stays open.
- **Newest-first.** Stacked changes to one attribute unwind in reverse order to the original value.
- **Conflict-aware.** If an object changed *again* after ADRewind's write (someone else's legitimate edit), rollback refuses that attribute rather than clobbering their work — override with `--force` only when you mean it.
- **Tamper-evident.** The journal is an append-only, SHA-256 hash-chained log; `adrewind verify` (and every report) flags a removed or altered line. With `-key` each line is sealed with AES-256-GCM.

## Scope enforcement (optional)

The proxy can refuse out-of-scope writes before they reach the DC. Wire a policy into `Proxy.AllowWrite` (a DN allow-list front-end is on the roadmap); refused writes are answered to the tool with `unwillingToPerform` and never touch the directory.

## Limits (read before relying on it)

- **NTLM sign & seal: captured, with the bind credential.** Most tools (bloodyAD, Impacket) negotiate NTLM signing/sealing by default. Give the proxy the bind account's password or NT hash (`-seal-password` / `-seal-password-env` / `-seal-nt-hash`) and it **passively decrypts that traffic** — recovering the session key from the observed NTLMSSP exchange — so signed writes are captured and rollable. It never alters the stream: the sealed bytes are forwarded verbatim and only a copy is decrypted. Without the credential, such a connection is tunnelled uncaptured, with a warning. Scope refusal (`AllowWrite`) is not available on a sealed connection.
- **Kerberos seal and TLS are still opaque.** Kerberos (GSSAPI/AES) sealing and StartTLS/LDAPS are tunnelled uncaptured for now (Kerberos needs the service key; TLS needs listener termination — both on the roadmap).
- **LDAP only.** Writes over SAMR/MS-RPC, DRSUAPI (DCSync), or direct SYSVOL file writes do not pass through an LDAP proxy and are out of scope by design.
- **Re-created objects get a new identity.** Undoing a *delete* re-adds the object from its before-image, but with a new `objectGUID`/`objectSID`. Use the AD Recycle Bin when original identity matters.
- **State, not secrets.** Rollback can't un-issue a certificate, un-grant a TGT, or restore a password. Those are flagged per technique.

## Validated against a real DC

Beyond the mock-DC unit tests, ADRewind is validated against a real **Samba AD**
domain controller in Docker. One command:

```bash
./lab/run.sh        # builds a LAB.LOCAL DC, runs cmd/labvalidate against it
```

Latest run — **10/10**: machine-account creation, group-member grant and SPN set
captured through the proxy and **rolled back with read-back confirmation on the real
DC**; the `nTSecurityDescriptor` SD-flags control exercised against real AD; a
DC-rejected write correctly recorded as `rejected`; journal hash chain intact.
Transparent forwarding was also confirmed with **bloodyAD** — with the important
caveat below. See [`lab/`](lab/) and [`docs/STATUS.md`](docs/STATUS.md).

Signed-LDAP capture is proven too: `./lab/validate-sealed.sh` drives **bloodyAD in its
default (NTLM-signed) mode** through the proxy and shows the writes captured and rolled
back, by passively decrypting the sealed stream with the bind credential.

This is **v0.3**: unit-tested (including decryption of a real captured bloodyAD
session), mock-DC end-to-end tested, and validated against real Samba AD for both
plaintext and NTLM-sealed traffic. Remaining before "production ready": Kerberos (AES)
seal and TLS termination, and Windows-AD validation of the attribute writes Samba
blocks as "system" (RBCD, shadow creds). See [`docs/STATUS.md`](docs/STATUS.md).

## Development

```bash
go test ./...          # unit + end-to-end tests
go test -race ./...     # the proxy is concurrent; race-clean
go run ./cmd/adrewind selftest
```

Package layout:

| Package | Responsibility |
|---|---|
| `internal/ldapwire` | Decode LDAP messages (Modify/Add/Delete/ModifyDN) off the wire; forward bytes verbatim |
| `internal/proxy` | The intercepting TCP proxy: capture before-images, journal, enforce scope, tunnel on TLS/SASL |
| `internal/journal` | Append-only, hash-chained, optionally AES-GCM-sealed change ledger |
| `internal/classify` | Map an attribute/operation to an AD attack technique + ATT&CK ID |
| `internal/directory` | The LDAP slice ADRewind needs, with a real client and an in-memory fake |
| `internal/rollback` | Compute the inverse of a change, apply it, verify by read-back |
| `internal/report` | Text / Markdown / JSON engagement deliverable |
| `internal/mockdc` | A tiny LDAP server over the fake directory, for tests and `selftest` |

## License

MIT — see [LICENSE](LICENSE).
