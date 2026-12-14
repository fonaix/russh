# NyaTerm fork notes

## 2026-12-14 short RSA host-key verification (PR #2)

The upstream feature rename left the verifier and its tests behind the old
`rsa` alias. Gate both on `key-rsa` and use the unsigned `Mpint` API from
ssh-encoding 0.4. Only explicitly opted-in connections retry verification
for 512–1023-bit RSA host keys after the standard verifier rejects them.

Enable `dep:sha1` directly in `key-rsa` for the local `ssh-rsa` verifier.
The separate `hash-sha1` feature remains optional. The pinned `ssh-key/rsa`
already enables PKCS#1 v1.5.

Validated on Linux x86_64 with Rust 1.91.0. All 269 tests passed with
`cargo test --locked -p russh --lib --features des,dsa`, including all ten
short RSA tests. The following build also passed without `hash-sha1`.

```sh
cargo check --locked -p russh --lib --no-default-features \
    --features ring,cipher-aes-cbc,cipher-aes-ctr,key-ecdsa,key-rsa
```

The branch workflow now checks that build and requires the explicit
opt-in test to pass in the default library suite. All 267 default tests
and `cargo fmt --all -- --check` passed locally.

## Upstream synchronization (2026-12-13)

Branch: `nyaterm`. Base: `Eugeny/russh@047b5ae8b3dfa49fa1d5dd4d01bf32c5aef8c57d`.
Previous tip `c61abddc0a1127aa7b71e30eee0bf77262353e9f` retained at `backup/nyaterm-20261213`.

Update to russh 0.66.1, use ssh-encoding 0.4 and published ssh-key 0.7.0
with the NyaTerm SM2 patch at 7d6fba6714fe8ad6e0109d5843a79fbd80b5b467.
Use the bounded Decoder for SM2KAP and require the whole packet to be consumed.
Retain negotiated signature checks before optional legacy RSA verification,
the opt-in GM algorithms, keepalive mode and bounded login preambles.

Linux x86_64, Rust 1.100.1: cargo test -p russh --lib --features des,dsa
passed (259 tests) with both the local and published ssh-key patch.

## Previous notes

## 2026-12-01 ProxyCommand login preambles (#1417)

- Base fork revision: `34b35b8f888ac40db648248caabe4d20fad4fdef` (upstream base unchanged).
- Keep RFC 4253's 255-byte SSH identifier limit separate from preliminary
  server/proxy text: allow 8 KiB per preliminary line, 64 KiB in total, and
  at most 20 lines, including line endings. Memory remains bounded.
- Recognize LF-only empty lines and fragmented CRLF correctly, preserve bytes
  read beyond the identifier, and reject malformed `SSH-` identifiers instead
  of skipping them. Server-side client identification still forbids preambles.
- Remove raw preliminary text from trace and Debug output: browser login URLs
  may carry credentials. This fixes long ossh sign-in URLs failing before the
  SSH handshake in nyakang/nyaterm#1417; it adds no public API.

Validation: Linux x86_64, Rust 1.99.1: `cargo test -p russh --lib --offline`
(259 passed); signer-failure, pre-auth keepalive and window-adjust integration
suites (6 passed); `cargo clippy -p russh --lib --offline` (existing warnings
only); workspace formatting check and direct `ssh_read.rs` formatting check.
New cases cover URL/line/total/count boundaries, bytewise reads, empty lines,
EOF, invalid identifiers, unchanged server rejection and binary tail preservation.
Actual ossh browser login on macOS has not been exercised.

## Upstream synchronization (2026-11-25)

- Upstream base: `ba6e2c165ccc71761004560cbd590d64db09b25d` (Eugeny/russh, main).
- Previous published head: `25446652f68d69fc78037fadb6b645885da64e35`.
- Preserved remote backup: `backup/nyaterm-20261125-25446652`.

Retain strict/compatible keepalives, legacy ECDSA compatibility, explicit short RSA opt-in and upstream negotiated host-key/signature algorithm checks. Preserve both upstream and fork regression suites.

Linux x86_64, Rust 1.99.1: 244 library tests, three signer-failure, two pre-auth keepalive and one window-adjust integration tests passed. Package library Clippy and workspace formatting checks passed. Real appliances and Windows/macOS were not exercised.

## 2026-11-18 explicit short-RSA verification coverage

The exchange verifier now uses one tested verification gate: the ordinary
verifier always runs first; only an explicit `allow_short_rsa_host_keys` opt-in
permits the existing 512–1023-bit RSA fallback. Host identity checking and
signature verification remain required.

Replaced embedded private-key test components with test-only, in-memory key
generation (`rsa/hazmat` is enabled only through the development dependency).
Added exchange-gate tests for opt-in off/on, SHA-256 and SHA-512 signatures,
foreign exchange hashes, and normal 1024-bit RSA verification under both flags.

Validation: Linux x86_64, Rust 1.99.1, `cargo test -p russh --lib`:
230 passed; `cargo clippy -p russh --lib` passed with existing warnings;
`cargo fmt -p russh -- --check` passed. No physical legacy appliance was
available for this follow-up.


## 2026-11-17 sub-1024-bit RSA host keys

`ssh-key`'s `Verifier for RsaPublicKey` builds `rsa::PublicKey` with the crate
default `MIN_SIZE = 1024`, so a 512–1023 bit server key fails before the
signature is evaluated and the handshake reports `Error::WrongServerSig`. Real
appliances do this: Huawei S2326TP-EI (VRP 5.70, S2300 V100R005C01SPC100) serves
a 768-bit `ssh-rsa` host key and signs correctly. `rsa local-key-pair create`
with 2048 bits, `rsa local-key-pair destroy`, `save` and a restart all leave
that key untouched — the probe fingerprint stayed identical before and after.

Added `client::Config::allow_short_rsa_host_keys` (default `false`). When the
standard verification fails, RSA keys in `512..1024` bits are re-verified
through the same PKCS#1 v1.5 verifier built with `PublicKey::new_with_size_limits`
so padding, DigestInfo and the signature comparison are unchanged; only the
modulus size floor moves. Keys at or above the floor, non-RSA keys and keys
below 512 bits never take the fallback, and a failed fallback still returns
`WrongServerSig`.

Validation on Windows 11, Rust 1.99.1:
`cargo test -p russh --lib` (214 passed, including 7 new cases in
`client::kex::short_rsa_host_key_tests`: valid 768-bit signature accepted;
tampered signature, foreign exchange hash, 1024-bit key, Ed25519 key and 264-bit
key all rejected), `cargo fmt --all -- --check`, `cargo clippy -p russh --lib`
(no new warnings). Against the live device: the flag off reproduces
`Wrong server signature`; the flag on completes the handshake. Windows only;
other platforms and other appliances were not exercised.

## Current upstream sync (2026-11-14)

- Upstream base: `b541663a88381aab9f6af1af7bbadb02e155058a` (`https://github.com/Eugeny/russh`, `main`).
- Previous published revision: `831c8ddd2898f472fb88e80a93cbf9beb40a0fe2`.
- Preserved backup: `backup/nyaterm-20261114`; branch: `nyaterm`.

Retain the pre-authentication keepalive patch. Drop the old VerifiedPublicKey test adaptation because upstream now supplies it. Keep upstream ssh-key rc12 and stable RSA 0.10, including certificate-CA rejection and signing hardening. The consumer uses the compatible SSPI/Picky fork graph.

Windows, Rust 1.99.1: 207 library tests and auth_signer_failure, test_window_adjust, test_keepalive_before_auth integration tests passed against the rebased upstream dependency graph. Real SSH servers were not exercised.

Earlier dated sections below describe historical revisions and validation.


This branch tracks upstream `russh` with the patches documented below, so
[NyaTerm](https://github.com/nyakang/nyaterm) compiles a revision that has been
verified.

- Fork: <https://github.com/nyakang/russh>
- Upstream: <https://github.com/warp-tech/russh>
- Base revision: `183a22e8f8f490fa09b6eb7bd044ef99d8c4414f` (fixed upstream target, 2026-11-03)
- Branch: `nyaterm`

## Current upstream sync (2026-11-03)

Upstream pre-authentication keepalive rearming replaces the old sent-probe guard. Strict/Compatible modes, strict unanswered counts, and reply-free Compatible probes remain fork policy. Regression handlers use the upstream VerifiedPublicKey contract.

Windows: 201 library tests; pre-auth keepalive, window-adjust and signer-failure integration tests; workspace fmt check; library clippy all passed. NyaTerm transport/terminal/VNC-helper check passed. Real SSH servers and other platforms were not exercised.

Previous published revision: `3092e06cc827fc0f8d4c991280478f6e53c121a3`. Backup: `backup/nyaterm-20261103`. Older dated validation sections below describe historical baselines.

## Patches

- Add `client::KeepaliveMode::{Strict, Compatible}`. Strict preserves upstream;
  Compatible sends no-reply probes and does not close appliances that ignore them.
- No-reply keepalives must not enqueue global-response slots, which would otherwise
  misattribute a later forwarded-port or ping response.
- Regression coverage checks the wire reply flag and global-response queue.

## Not carried here

- `fix(helpers): accept a single trailing comma in a name-list` — dropped when
  this series was rebased from `4882af71` (`v0.62.5`) onto `v0.63.1`. Upstream
  implemented the same behaviour independently in `c465e3f` ("accept a single
  trailing comma in SSH name-lists", #743): it strips exactly one trailing comma
  before splitting, so an empty whole list stays valid while a lone comma, a
  double comma, and leading or mid-list empty entries stay rejected. That is the
  same accept/reject set the NyaTerm patch defined, so keeping both would have
  been duplicate logic on the packet decoding path. The patch's extra test cases
  (compression name-list, leading empty entry, non-ASCII name) went with it;
  upstream covers the behaviour with its own two tests.
- The NyaTerm snapshot adds `!Cargo.lock` to `.gitignore` and keeps a committed
  `Cargo.lock` so vendored validation resolves reproducibly. That is a vendoring
  concern, not a library change, so this branch keeps upstream's ignore rule and
  no lock file.

## Validation

On Windows 11, with the toolchain `rust-toolchain.toml` pins (1.91.0):

```sh
cargo fmt --all -- --check   # clean
cargo test -p russh --lib    # 175 passed
```

The 2026-09-22 merge to `d49f3e7a4d` conflicted only in
`russh/src/client/mod.rs`. The resolution keeps upstream's current session loop
and timer reset structure. Strict mode requests replies, counts missed probes,
and enforces `keepalive_max`; Compatible mode sends no-reply probes without
incrementing the timeout counter or adding a global-response queue entry.

## 2026-10-01 upstream merge

Merged upstream main without content conflicts. Host-key ownership proof and
Pageant principal fixes coexist with the Strict/Compatible keepalive patch.
Windows validation: `cargo test -p russh --lib` (181 passed) and
`cargo fmt --all -- --check` passed with the pinned Rust 1.91.0 toolchain.

## 2026-10-13 upstream rebase

Upstream `main` is fixed at `e5d80a07dc554480b6ea3b2e14adfc190407b627`.
Previous published NyaTerm head: `5ed33bde6e9f0288b7f0d54394d29f436849582b`.
The previous branch is retained locally as `backup/nyaterm-20261013`.

Replay commits before this documentation update:

- `73fa47470efcd0f0ad1211795e0edd7e31d9ba45` ci: verify fmt and library tests on the nyaterm branch
- `d277312d6ead687aa588aa0957aeb091223ae40b` ci: install rustfmt for the pinned toolchain
- `05ed9d8ee78e48df627131e0a446fe1bb878f9aa` docs: record the NyaTerm fork baseline and patch set
- `1793afca8879a59ab57437cc81728c3906d4db4b` feat(client): add compatible automatic keepalive mode
- `448d83f8c670da3147cd6dcb11f396db64c60f33` docs(fork): record russh baseline and validation

Retained compatible no-reply keepalive probes, strict timeout accounting and
the rule that probes without replies never enter the global response queue.
Compared the complete old and new upstream-relative client diffs, including
the strict-mode fix previously recorded only in a merge resolution.

Windows: `cargo test -p russh --lib` (194 passed),
`cargo fmt --all -- --check`, and `cargo clippy -p russh --lib` passed.
All-target clippy cannot build upstream Unix-only examples on Windows;
`--lib --tests` additionally rejects 487 preexisting unwraps in upstream tests.
No unrelated test/lint policy was changed to conceal these baseline failures.


Validation is on Windows; native macOS/Linux checks are delegated to the
branch workflow. Interactive GUI/file-drop and real-server authentication
checks were not performed by this update. Their outcomes must not be inferred
from scripted peers or compile checks.

## 2026-11-29: explicit SM4-CTR and HMAC-SM3

Register pure Rust `sm4-ctr` and `hmac-sm3` without changing Preferred defaults.
Use the existing packet framing, sequence-bound constant-time MAC verification
and CTR continuation machinery. No SM4-CBC or encrypt-then-MAC alias is added.

Validation: SM4 standard block vector plus arbitrary chunk continuation and
round trip; HMAC-SM3 independently generated OpenSSL vector including the SSH
sequence number, altered sequence/message/tag rejection; real openEuler
9.3p2-11.oe2403 password and key-authenticated exec. Linux x86_64 library suite
(248 tests including KAP) and library Clippy passed.

## 2026-11-29: openEuler SM2KAP and host keys

Add `sm2-sm3` using openEuler's SM2KAP profile, with binary KAP identity
`01 02 03 04 05 06 07 08` repeated twice. The same per-exchange key occupies
both static and ephemeral positions. Keep client/server Z order, SM3 exchange
hash/SSH key derivation and mpint framing. Reject invalid/uncompressed points
and malformed init messages. Secrets use zeroizing storage. Default algorithm
preferences remain unchanged. This is not ordinary SM2 ECDH or `ecgm-sm2-sm3`.

Pin the ssh-key SM2 patch to `247bb1c34740be552e98482c9eb33c7191718125` at
https://github.com/nyakang/ssh-key (branch `nyaterm`). Consumers must carry the
same crates.io patch so all SSH key types resolve to that one source.

Validation on Linux x86_64: 248 library tests and library Clippy; deterministic
KAP differential vector from openEuler kexsm2.c; invalid point/state and role
ordering tests; pure Rust client/server two-channel traffic across three
explicit client rekeys. NyaTerm connects to real openEuler 9.3p2-11.oe2403 with
password/plain/encrypted SM2 keys, rejects wrong password/host key, and executes
1 MiB output plus terminal/shared connection traffic across server rekeys.
The distribution's original sshd misses KEX_SM2_SM3 callback restoration in
monitor.c and fails rekey itself (`unknown kex type 10`); the fixture restores
that single callback for long-session validation, without disabling rekey.
Windows/macOS, other GM profiles, SM2 certificates and external agents are not
covered. Source fixture and reproducible build live in NyaTerm's
scripts/test/ssh-gm (issue 1387).

Follow-up parser regression: explicitly reject a wrong KEX message, an oversized
or truncated string, and a valid point with trailing payload before deriving a
secret. `cargo test -p russh --lib kex::sm2_kap` passed all three focused tests
on Linux x86_64. This follow-up changes tests only.

## 2026-11-29: explicit SM4-CBC transport

Register `sm4-cbc` using the existing CBC packet adapter without changing default
preferences. Linux x86_64: OpenSSL differential two-block vector, continuous
packet processing, non-advancing length probe and MAC tampering test passed.
All 252 library tests passed with the accompanying PKCS#8 patch. An independent
OpenSSL-based openEuler fixture with an added CBC cipher entry passed reference
and Rust SSH authentication, bulk traffic, rekey and SFTP. This modified peer is
not evidence of unmodified vendor CBC dialect compatibility.

## 2026-11-29: SM2 PKCS#8 import

Recognize id-ecPublicKey with the SM2 curve OID and validate the scalar/public
point with RustCrypto before converting to the existing SSH SM2 key. Enable
SM2 PKCS#8 parsing; reuse existing PBES2 decryption. No new private-key cipher or
SHA1 PBKDF2 feature is enabled. Linux x86_64: 252 library tests passed, including
plain/encrypted key equality and signing, wrong passphrase, truncated DER,
corrupted public point and zero scalar rejection. Independent OpenSSL-generated
plain, AES128/256 + PBKDF2-SHA256 and scrypt + AES256 PEM/DER probes passed.

PKCS#8 follow-up: a plaintext PEM container ignores an optional saved
passphrase, matching the existing OpenSSH behavior. Without this distinction,
replacing an encrypted key with a plaintext PKCS#8 key while retaining a saved
passphrase caused an unnecessary decryption failure. The generated SM2 regression
covers this case; both focused PKCS#8 tests pass on Linux x86_64. Library Clippy
also passed for the extension implementation.
