# Project status — honest maturity bar

**Current: v0.2 — validated against a real Samba AD DC. Signed-LDAP capture is the remaining gap.**

## Real-DC validation (2026-12-30)

Run it yourself: `./lab/run.sh` (a Samba `LAB.LOCAL` DC in Docker).

- ✅ **10/10 checks pass** against real Samba AD via `cmd/labvalidate`: machine-account
  creation (Add), group-member grant and SPN set (Modify), each **rolled back and
  confirmed gone by reading the real DC**; `nTSecurityDescriptor` read with the
  Microsoft SD-flags control; a DC-rejected write correctly recorded as `rejected`;
  journal hash chain intact.
- ✅ Transparent forwarding confirmed with a real third-party tool (**bloodyAD**):
  its group-member and SPN writes reached the DC through the proxy.
- ⚠️ **bloodyAD runs signed by default, so those writes were NOT captured** — the proxy
  detected the non-plaintext stream, tunnelled it, and warned. This is limitation #2
  below, now confirmed in practice rather than in theory.
- ⚠️ Samba refuses `msDS-AllowedToActOnBehalfOfOtherIdentity` over LDAP
  ("can only be modified as system"); the RBCD *attribute* modify therefore can't be
  exercised on Samba (it works on Windows AD). ADRewind handled the rejection correctly.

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

1. **Validation against a real domain controller.**
   - [x] Samba AD lab (`lab/`), full capture→rollback→read-back loop, 10/10.
   - [x] Transparent forwarding with a real tool (bloodyAD).
   - [ ] Windows Server AD (to exercise RBCD/shadow-cred/UPN attribute writes Samba
         blocks as "system").
   - [ ] Capture (not just forwarding) with bloodyAD/Certipy/Impacket — blocked by #2.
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
