# Project status — honest maturity bar

**Current: v0.1 — working and tested, NOT yet production-validated.**

## What is proven

- ✅ Builds clean, `go vet` clean, `gofmt` clean.
- ✅ Unit tests across every package; `go test -race ./...` is clean.
- ✅ **End-to-end** test (`adrewind selftest` and `internal/proxy` tests): a real LDAP
  client drives Modify / Add / Delete / ModifyDN through the proxy against an
  in-process mock DC; before-images are captured; rollback restores state and is
  confirmed by read-back.
- ✅ Journal tamper-evidence (hash chain) and AES-GCM encryption round-trip tested.
- ✅ Scope refusal, conflict detection, newest-first ordering, dry-run and the
  irreversible-password path all tested.

## What is NOT yet done (do not claim "production ready" until these are green)

1. **Validation against a real domain controller.** Everything so far runs against a
   mock DC. Needed: a Samba AD or Windows Server lab, and a pass of each technique end
   to end with the real tools:
   - [ ] bloodyAD — RBCD, shadow credentials, SPN, DACL, UPN
   - [ ] Certipy — AD CS ESC attribute writes
   - [ ] Impacket (`ntlmrelayx` SOCKS, `addcomputer.py`, `dacledit.py`)
   - [ ] PowerShell / `Set-ADObject`
2. **Signed/sealed LDAP capture.** NTLM/Kerberos *sign & seal* and StartTLS currently
   turn off inspection (the proxy tunnels, uncaptured). Options to evaluate:
   terminating TLS on the listener, or recovering the SASL session key the way ldapx
   does, to decrypt and re-seal. Until then, document the plaintext-LDAP requirement
   loudly (done in the README).
3. **`nTSecurityDescriptor` round-trip on a real DC.** The SD control is sent, but the
   byte-for-byte restore of a security descriptor must be confirmed against AD, which
   canonicalises it (the rollback already treats SD as a canonicalised attribute).
4. **Scope policy UX.** `AllowWrite` is a hook; a DN allow/deny-list front-end and a
   `-scope` flag are not built yet.
5. **Packaging.** Release binaries, a man page, and a signed release.

## Definition of "production ready" for this project

- Items 1–3 above are green in a documented lab run, with the numbers in the README
  ("N techniques, M captured, M rolled back and verified").
- A short screen recording of the real-DC demo.
- CI passing on tagged release.
