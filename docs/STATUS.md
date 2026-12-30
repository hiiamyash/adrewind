# Project status — honest maturity bar

**Current: v0.3 — validated against real Samba AD for plaintext AND NTLM-sealed traffic.**

## NTLM sign/seal capture (2026-12-30)

- ✅ `internal/ntlm` recovers the NTLMv2 session key from the observed AUTHENTICATE
  message plus the operator's bind credential, derives the per-direction RC4 sealing
  keys (MS-NLMP 3.4.5.2) and passively decrypts a copy of the sealed stream while
  forwarding the original bytes verbatim.
- ✅ Unit-tested by **decrypting a real captured bloodyAD session** (testdata) and
  asserting the plaintext parses as LDAP, plus a seal→unseal round-trip across flag
  combinations and an NT-hash known-answer vector.
- ✅ `./lab/validate-sealed.sh`: bloodyAD in its **default signed mode** through the
  proxy → both writes captured → rolled back → confirmed gone on the real DC.
- Before-image is captured before the sealed write is forwarded, so rollback is
  deterministic (fixed from an earlier forward-first ordering bug).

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
2. **Signed/sealed LDAP capture.**
   - [x] **NTLM sign & seal** — passive decryption with the operator's bind credential
         (`-seal-password` / `-seal-nt-hash`). Validated with bloodyAD.
   - [ ] **Kerberos (GSSAPI/AES) seal** — needs the target service's key (keytab); the
         session key is inside the AP-REQ, not derivable from the user password alone.
   - [ ] **StartTLS / LDAPS** — terminate TLS on the listener and re-originate to the
         DC (a deliberate MITM; the client must trust the proxy cert or skip verify).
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
