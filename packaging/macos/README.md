# macOS packaging

**macOS is a deployment target.** Not a dev profile, not a reduced tier — a platform Maknae
intends to serve, alongside the Linux reference. `packaging/isolation-contract.md` carries the
normative statement; this directory holds the packaging that follows from it.

> **Rewritten 2026-08-30.** The previous text read *"macOS is a dev profile, not an enforcement
> reference."* That phrasing was never a decision about macOS's status — it was a note that work
> should not stall while macOS hardware was unavailable to test on. It was read as a status
> ruling anyway, including by an agent that used it to argue an unverified macOS syscall lane was
> acceptable because "macOS is a dev host". Replaced outright rather than annotated, because the
> sentence was the problem: a scheduling caveat written as an architectural claim.

## What ships

| Artifact | Tool | State |
|---|---|---|
| `maknaed` + `maknae` + `maknae-egress` **Apple Silicon** binaries | `cargo auditable build --release --target aarch64-apple-darwin` | **built** (`build-pkg.sh`) |
| launchd plists for `maknaed`, `maknae-egress` and the opt-in sync-back job | hand-authored; `plutil -lint` in smoke | **authored** (`io.maknae.maknaed.plist`, `io.maknae.maknae-egress.plist`, `io.maknae.policy-sync.plist`), all shipped `launchctl disable`d |
| `_maknae` + `_maknae-egress` daemon users | `dscl` in the installer `preinstall` | **authored** (`scripts/preinstall`) |
| **AWS-LC FIPS module (`libaws_lc_fips_*.dylib`)** | shipped to `/usr/local/lib/maknae`, pinned by **absolute install name** | **shipped** |
| `.pkg` installer | `pkgbuild` → `productbuild` | **built** (`dist/Maknae-<version>-arm64.pkg`) |
| Install/boot/uninstall verification | `smoke.sh phase1` (no root) / `phase2` (root) | phase 1 **green** on the `macos-26` runner (release.yml run 36358466995 on `main`, an ad-hoc signature); phase 2 **green** on a notarized Developer ID package (0.0.81, macOS 26 on Apple Silicon: 0 failures) |
| Signature + notarization | Developer ID Application (code + dylib) → Developer ID Installer (`productsign`) → `notarytool` → `stapler` | **built** — a notarized Developer ID package (0.0.81) was built locally with `build-pkg.sh` and installed; no release was published (`build-pkg.sh`, declared via `MAKNAE_SIGN_IDENTITY` / `MAKNAE_INSTALLER_IDENTITY` / `MAKNAE_NOTARY_PROFILE`; unset = ad-hoc); every packaged Mach-O and the FIPS dylib is read back after signing — Hardened Runtime present, entitlements empty — and the build refuses otherwise (`build-pkg.sh`, `signing-lib.sh`) |

> **`maknae-spifc` is deliberately not packaged.** One manifest, `packaging/common/packaged-binaries.txt`, names the five binaries every package ships (`maknaed`, `maknae`, `maknae-egress`, `maknae-agentd`, `maknae-proxy`) and drives both the Linux build lanes (`build-deb.sh:72-75`, `ci/gates/packaged-binaries.sh`) and `build-pkg.sh:70-72`; `maknae-spifc`, a setup-only tool, is deliberately not in it (`packaged-binaries.txt:13`).
>
> **Install is not enable, and on macOS that takes an explicit step.** `/Library/LaunchDaemons` is scanned at boot (`man launchd`), so `scripts/postinstall` runs `launchctl disable` on every job on a fresh install, and on the deputy or the sync-back job on an upgrade from a package that did not ship it (`scripts/postinstall:100-118`). The flow is: install → `sudo maknae enroll` (which writes `/etc/maknae/egress-bounds.yaml`) → start both jobs → each user runs `maknae login`.
>
> **The sync-back job is opt-in.** `io.maknae.policy-sync` watches `/usr/local/var/db/maknae/state/bindings.mirror.yaml`, runs `maknae policy sync` as root, and after an install sends `maknaed` `SIGHUP`; its output goes to `/Library/Logs/maknae-policy-sync.log`, which is root-owned. `scripts/postinstall` disables it on a fresh install and on an upgrade that adds it; `uninstall.sh` boots it out and removes it. Opt in with `sudo launchctl enable system/io.maknae.policy-sync && sudo launchctl bootstrap system /Library/LaunchDaemons/io.maknae.policy-sync.plist` (see [Sync back](../README.md#sync-back-opt-in)).

## Vendor grammars and entry templates

The payload ships `/usr/local/share/maknae/grammars/gh.yaml` (the vendor grammar `maknae tools enable` links to; `maknaed` reads it through the link) and `/usr/local/share/maknae/tools.d/gh.yaml` (the entry template; never read by `maknaed`), both `root:wheel 0644` in `0755` directories, outside `defaults/` so `postinstall` never copies them. `postinstall` creates `/etc/maknae/grammars` and `/etc/maknae/tools.d` as `root:_maknae 0750` when absent and re-asserts them on every install; they are not in the payload, so an upgrade never empties them. `smoke.sh` checks the payload inventory at release.

## Plane secrets: the System keychain

`sudo maknae enroll` writes one generic-password item per plane into
`/Library/Keychains/System.keychain` (service `io.maknae.maknaed` / `io.maknae.maknae-egress`,
account `secret-id`), ACL'd to that plane's designated requirement, named by root-owned pointer
files `private/maknaed-secret-id.keychain` and `egress/maknae-egress-secret-id.keychain` under
`/etc/maknae`. The daemon's item holds its AppRole SecretID; the Egress Daemon's holds the
lower-case hex of its P-384 seal key's PKCS#8 DER
([ADR-0028](../../design/adr/ADR-0028-per-user-model-providers-and-kernel-blind-credentials.md)
decision 6). The forward proxy's Vault SecretID is the item `io.maknae.maknae-proxy.secret-id`
(account `secret-id`), ACL'd to `maknae-proxy`'s designated requirement and named by
`proxy/maknae-proxy-secret-id.keychain`. Each process checks it runs as its own account before reading; the posture this
gives is `code_bound` — no Secure Enclave route reaches a launchd daemon
([ADR-0018](../../design/adr/ADR-0018-local-plane-authorization-deployment-model.md) decision 6).
Enroll checks, in `bins/maknae/src/enroll/keychain_write.rs`: root-install (`check_install_path`),
Developer ID of one team (`own_team`), and — per plane — Hardened Runtime, no entitlements and a
strong embedded designated requirement before writing (`verify_release`).

Enroll also publishes the seal key's public half, root-owned `0644` in a `0755` directory, at
`/Library/Application Support/Maknae/pki/seal.pub`. Every user's `maknae` reads it there directly,
never through `maknaed`, and refuses it unless it is root-owned, not group- or other-writable, a
regular file with one link and at most 215 bytes. Neither `_maknae` nor `_maknae-egress` can
write it.

The CLI holds no SecretID. `maknae login` keeps the user's Vault token in that user's default
keychain (usually login: service `maknae-cli`, account `maknae-vault-token`), and `maknae logout`
revokes and erases it. `uninstall.sh` deletes every plane item but the graph key (the `kc_left` keychain loop:
`maknaed`'s SecretID, the Egress Daemon's seal key and SecretID, and the proxy's SecretID)
and the published `seal.pub` (the `seal_left` block after it), and its closing `FAILED:` report
exits non-zero if any remains; smoke phase 2 runs it as root. A user's token item is that user's: run `maknae logout` as each user before
uninstalling.

## The FIPS module is a dylib on macOS, and the package must carry it

This is the row most likely to be missed, because nothing about it is visible until a binary is
run **outside** `cargo`. Measured on `main`, 2026-09-12:

```
$ otool -L target/debug/maknaed | grep aws
    @rpath/libaws_lc_fips_0_13_17_crypto.dylib
$ otool -l target/debug/maknaed | grep -c LC_RPATH
0
```

*(The measurement above is left at its observed value. **The dylib's basename carries the
`aws-lc-fips-sys` crate version, so it moved with the 4.x module: on and after 2026-09-19 (#320)
it is `libaws_lc_fips_0_14_2_crypto.dylib`.** Nothing in the packaging depends on the literal name
— `build-pkg.sh` globs `libaws_lc_fips_*_crypto.dylib` and `smoke.sh` normalises it to `FIPSDYLIB`
before comparing the bill of materials — but a reader matching this block against a fresh `otool`
would otherwise see a mismatch and suspect the wrong thing.)*

`cargo run` and `cargo test` work only because cargo injects `DYLD_*`. **An installed binary has
no such help.** This is not a Maknae defect and not a macOS deficiency — it is upstream's required
configuration: `aws-lc-fips-sys/README.md:143` calls a shared `libcrypto` *"the required form for
FIPS on macOS and Windows"*, and `aws-lc/CMakeLists.txt:842` refuses a static FIPS build outside
Linux outright (confirmed by running `AWS_LC_FIPS_SYS_STATIC=1 cargo build --target
aarch64-apple-darwin`, which dies on that exact line).

**The hazard is fail-open, not fail-closed**, which is why it gets its own section. Upstream's own
warning (`README.md:141-149`): a shared install's directory is not embedded in the consumer binary,
so *"a different `libcrypto` may be loaded — on macOS the build-host's `@rpath` install name can
resolve to an unrelated library."* An unresolved `@rpath` **searches**. The bad outcome is not a
clean startup failure; it is Maknae running on **some other `libcrypto` entirely** — one nobody
chose, self-tested or shipped — while the posture statement claims otherwise. *(Corrected
2026-09-19, #320: this said "a **non-validated** crypto module". The hazard was never about the
CMVP list; it is that an unresolved `@rpath` binds an arbitrary library. Maknae's own module is
itself no longer on the validated list — see the posture correction below — and the hazard is
exactly as serious.)*

**The packaging answer: an absolute install name, no rpath.** `install_name_tool -change
@rpath/libaws_lc_fips_<ver>_crypto.dylib /usr/local/lib/maknae/libaws_lc_fips_<ver>_crypto.dylib`
at build time, with the dylib shipped at that path. This is the established pattern for a
`.pkg`-installed daemon on this platform — Cisco AnyConnect's `vpnagentd` references its own crypto
the same way (`/opt/cisco/anyconnect/lib/libacciscocrypto.dylib`, **zero `LC_RPATH`**). One file,
no search order, nothing for a hijack to exploit.

**Signing interaction, measured 2026-09-12.** Hardened Runtime (`codesign --options runtime`)
enables library validation, which requires the loaded dylib to carry the **same Team ID** as the
process. Ad-hoc signatures carry *no* Team ID, so an ad-hoc binary refuses an ad-hoc dylib:
`dyld: ... not valid for use in process: mapping process and mapped file (non-platform) have
different Team IDs` (rc 134). A real **Developer ID** signs both with one Team ID and is expected to
satisfy it with no entitlement.

**VERIFIED 2026-09-19 (#227), on the day the certificate existed, exactly as the sentence above
demanded — and it PASSES.** One Developer ID over both the binary and the FIPS dylib, under
`--options runtime` and timestamped, starts cleanly. The negative control was observed first: the
identical two files re-signed ad-hoc fail `rc 134` with *"mapping process and mapped file
(non-platform) have different Team IDs"*, so the check was seen failing before it was trusted
passing. **Consequence: `com.apple.security.cs.disable-library-validation` never has to exist on
any path.** `packaging/macos/`'s `maknae.entitlements`, `maknaed.entitlements` and
`maknae-egress.entitlements` stay deliberately empty, and no Hardened Runtime exception reaches a
shipped artifact. `build-pkg.sh` signs the dylib from the **same** variable as the executables,
because signing the executables alone produces an artifact that only fails once installed.

## The isolation delta, stated

**The recommended production host is Rocky Linux 10 or RHEL 10 with TPM 2.0.** It gives the
strongest posture: a TPM-sealed bootstrap credential, SELinux and systemd confinement. macOS is
supported, with the deltas below.

macOS has **no seccomp equivalent**, so the systemd `SystemCallFilter=` half of the Linux
profile has no counterpart. That is a genuine platform fact and is recorded as a delta in the
isolation contract. **"We have not tested it there" is not a delta** — it is an unmet
obligation, and the distinction is the whole point of the rewrite above.

The launchd job delivers a dedicated unprivileged daemon user, no elevated capabilities, and a
fail-closed refusal rather than a degrading one. It has **no filesystem confinement** —
`packaging/isolation-contract.md:35` is the normative statement; there is no sanctioned
daemon-sandbox route on macOS, and this is not a gap in scope, it is a platform fact.

The deltas that follow from that, stated rather than left implicit:

- **(a)** Code-bound under a root-held key, not hardware (ADR-0018 decision 6, delta 1; the root
  off-host decryption is **inferred**).
- **(b)** The ACL checks code, not user (measured). Each process's own-account check keeps other
  users out, and an administrator can approve a read in a console session (measured) (delta 2).
- **(c)** A development (ad-hoc) build cannot be enrolled (delta 3).
- **(d)** FileVault gates start (**inferred**, delta 4).
- **(e)** The deputy binds its own socket. launchd socket activation would need
  `launch_activate_socket`, a C API the Rust TCB does not call (ADR-0023). No date.
- **(f)** No shutdown ordering. `launchd.plist(5)` has no ordering key like systemd's
  `After=`/`Before=` (**Apple-documented**). On SIGTERM the deputy retires its plane leaf,
  revokes its Vault tokens within `PLANE_SHUTDOWN_BOUND` and exits; its plist's `ExitTimeOut`
  (75 s) covers that bound. It does not drain provider calls, so a call in flight at shutdown is
  cut off (**inferred**). The kernel records that turn `OutcomeUnknown`, "the provider may have
  received the prompt" (`crates/maknae-kernel/src/egress.rs:89-96,580-585`), not "nothing left".
- **(g)** `kickstart -k` restarts the definition launchd already holds (**Apple-documented**,
  `launchctl(1)`). An upgrade that changes a plist needs `bootout` plus `bootstrap`;
  `scripts/postinstall` uses `kickstart -k` (`:144-157`), so a future package that changes a plist
  must change `postinstall` too.
- **(h)** The `.err` files are not rotated, and the deputy's can hold up to 4 KiB of conversation
  content per provider error (`docs/configuration.md` §6.2).

## Signing is a different trust chain from Linux

`packaging/sign.sh` signs rpm/deb with the project GPG key. **That does not transfer.** Gatekeeper
does not consult GPG; macOS distribution requires Apple's chain:

- a **Developer ID Application** certificate for the binaries,
- a **Developer ID Installer** certificate for the `.pkg` — a different cert, not the same one,
- **notarization** through `notarytool` with an App Store Connect API key, then `stapler` to
  attach the ticket so first launch works offline.

Unsigned or un-notarized packages are refused on any Mac that has not had the policy relaxed.
An MDM-managed fleet can carry an exception, but designing for that narrows deployment to
managed estates only — decide it deliberately rather than by omission.

**Mechanism for CI.** GitHub documents the runner-side pattern —
[Installing an Apple certificate on macOS runners for Xcode development](https://docs.github.com/en/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications):
base64 the `.p12` into a secret, import it into a **temporary keychain** created for
the run, and delete the keychain in an `if: always()` cleanup step. The same shape
applies to a `pkgbuild`/`productbuild` flow — the certificate is different (Installer,
not Application) but the custody pattern is identical. Notarization credentials
(App Store Connect key id, issuer id, `.p8`) are separate secrets on the same footing.

Two things that guide does not decide for us: the cleanup step is **not optional** on a
hosted runner (an un-deleted keychain outlives the job only if the runner is reused —
which is exactly the case on a self-hosted one), and `if: always()` is what makes it
hold on a failed run.

**The key-custody question is sharper here than for GPG.** A leaked Developer ID certificate
signs software attributed to the operator's identity, and revoking it invalidates everything
previously shipped under it. The GPG-key-on-ephemeral-runners trade was accepted knowingly; this
one deserves its own decision rather than inheriting that one.

**Shared with the iOS surface.** The proposed iOS remote-interface app needs the same Apple
Developer infrastructure — membership, certificates, API keys, notarization workflow. This is not
a macOS-only cost, and sequencing the two together avoids standing it up twice.

### Building a signed package

Set `MAKNAE_SIGN_IDENTITY` / `MAKNAE_INSTALLER_IDENTITY` / `MAKNAE_NOTARY_PROFILE` to build signed
and notarized; unset means ad-hoc, and a named-but-absent identity refuses rather than falling
back (`build-pkg.sh:10-19,140-148`). With an identity set, the build also refuses entitled
`.entitlements` files before signing (`build-pkg.sh:149-152`). `payload-xattr-clean` passes only in
two measured contexts — a launchd-spawned process, or the `macos-26` GitHub Actions runner — and
refuses an interactive local build on a SIP-enabled host (`com.apple.provenance`)
(`payload-xattr-clean.sh:36-40`). These are the build's constraints, not a procedure: **the
repository documents no signed-build procedure, and no signed release exists yet.** The release
workflow runs on the runner, which holds no signing secrets, so it builds ad-hoc and runs
`smoke.sh phase1` (`release.yml:123-128`, `build-pkg.sh:236-240`).

## Verification status

CI verifies macOS in three layers, none of which is a substitute for another:

1. **Cross-compile check** (`darwin-cross`, on the Linux runner) — checks every workspace member for `aarch64-apple-darwin` and names what the Linux host cannot build (the SDK crates), the supported Apple Silicon target. No hosted Mac is needed. It caught `RecvFlags::CMSG_CLOEXEC` not existing on darwin, which meant `maknae-io::recv_delegated` did not compile there at all. The corresponding `FD_CLOEXEC` handling must be checked on the supported platform.
2. **Native test run** (`darwin-native`, on the `macos-26` hosted runner) — executes `cargo test --locked --workspace`: the **whole** workspace, SDK crates included, with the unified-log round-trip a hard failure. This is what turned "written" into "verified" for ADR-0009's `F_GETPATH` lane. It runs whenever Rust is affected (docs-only changes skip it). *(Corrected 2026-09-11, #198: this said the native lane ran "the suites for the crates that build without a macOS SDK" and ran only when "a covered crate or one of its dependencies" changed — both were true while it inherited the cross-check's hand list, and both are now false.)*
3. **Package smoke** (`release.yml`'s `macos-package` job, on the `macos-26` hosted runner) — builds the ad-hoc `.pkg` and runs `smoke.sh phase1` against it (`release.yml:138-141`), on a `v*` tag or a manual dispatch; it does not run on pull requests. Phase 2 (install, boot, uninstall as root) runs in none of these layers.

**Corrected 2026-09-11 (#198).** This paragraph said `maknae-vault` and everything above it were covered by neither lane and rested on manual Wrathion runs. That was true while `darwin-native` inherited the cross-check's SDK-free list; it now tests the **whole workspace** — the `macos-26` runner has the SDK, and GitHub's billing doc is explicit that standard hosted runners, macOS included, are free on public repositories. What remains true: `aws-lc-fips-sys` and `ring` cannot be **cross-checked from Linux** *(corrected 2026-09-19, #320: the SDK-blocked set is `aws-lc-sys` and `aws-lc-fips-sys` — `ring` is no longer in the graph on any target, though the gate still matches it by name, harmlessly)* (their build scripts need the SDK), so the cross-check lane runs the check per member and reports what the Linux host cannot build, by name, on every run, and the native lane is the only CI evidence for them. Separately and more importantly:
whether `aws-lc-fips` is FIPS-140-3 **validated** on macOS arm64 — as opposed to merely
compiling — is an open compliance question, and the answer may reshape what macOS deployment
means for a FIPS-posture product.

**RESOLVED 2026-09-11 (#200, maintainer ruling).** It is not. The AWS-LC FIPS 3.x line Maknae pinned until 2026-09-19 (`aws-lc-fips-sys` 0.13.x) *(present tense struck, #320: the pin is gone and the tree is on 0.14.x / the 4.x line — the sentence describes what was, and the dated correction below gives what is)* is the line CMVP validated as **certificate #5314** (static; #5298 dynamic — **on macOS the applicable line is #5298; see the 2026-09-12 correction below**). **MAINTAINER RULING 2026-09-13 (restated; first given 2026-09-12): ANY 3.x implementation is approved.** The AWS-LC-FIPS **3.x line** is what CMVP validated and what an assessor evaluates; that the certificate was issued at 3.1.0 while the pinned crate vendors 3.6.0 is **not a finding** and is not tracked. Prose treating it as an unresolved 'version mapping' is struck and must not be reintroduced. What #5314 establishes, and what the real limitation is, is the environment list: its security policy, Table 3 *Tested Operational Environments*, lists exactly: **Amazon Linux 2023 on Graviton4 (ARMv9, r8g.metal-24xl) and on Intel Xeon Platinum 8375C (c6i.metal), each with and without PAA** — vendor-affirmed environments: *N/A*. The policy's own words: *"CMVP makes no statement as to the correct operation of the module or the security strengths of the generated keys when so ported if the specific operational environment is not listed on the validation certificate."* macOS on Apple Silicon is therefore a **ported**, unvalidated operational environment: the module compiles and its self-tests and our suites pass there in CI (`darwin-native`, observed green 2026-09-11), and Maknae does **not** claim FIPS 140-3 validation on macOS. Note the same table for the Linux profile: RHEL/Rocky 9 on generic x86_64/aarch64 is not a listed environment either — the validated deployment is Amazon Linux 2023 on those two CPUs; everything else runs the module *line* that was validated, outside its tested *environments*. The honest claim on every platform Maknae ships today concerns the ENVIRONMENT, not the version: the module line is validated, and the environment Maknae ships on is not one the certificate lists. The ruling: macOS stays a production target; a deployment with a FIPS compliance obligation will not be on macOS regardless (there is a macOS STIG, but a STIG'd host is still an unlisted environment for this module), so the posture statement is the fact above, not a plan to change it.

> **CORRECTED 2026-09-12 (#227, from upstream AWS-LC source — this is the macOS build's own linkage, not an inference).** The paragraph above cites **#5314** as the certificate Maknae's FIPS line maps to. **#5314 is the STATIC module, and macOS cannot use it.** Upstream forbids a static FIPS build outside Linux — `aws-lc/CMakeLists.txt:842`: `if(NOT BUILD_SHARED_LIBS AND NOT (UNIX AND NOT APPLE)) message(FATAL_ERROR "Static FIPS build of AWS-LC is suported only on Linux")` (verified by running `AWS_LC_FIPS_SYS_STATIC=1 cargo build --target aarch64-apple-darwin`, which fails on exactly that line) — and `aws-lc-fips-sys/README.md:143` states plainly that a shared `libcrypto` is *"the required form for FIPS on macOS and Windows"*. **So on macOS the applicable validation line is #5298 (dynamic), not #5314 (static).** Every Maknae document that cited #5314 in a macOS context named the wrong line of the wrong module; corrected here and in `packaging/macos/README.md`, `design/adr/ADR-0002-kernel-is-rust.md` and `design/adr/ADR-0009-subject-side-os-dac-evaluation.md` on the same date.
>
> **This is not a macOS deficiency.** Shared is a first-class upstream FIPS mode, not a fallback: `aws-lc/crypto/CMakeLists.txt:621-623` — *"Rewrite libcrypto.so, libcrypto.dylib, or crypto.dll to inject the correct module hash value. For now we support the FIPS build only on Linux, macOS, iOS, and Windows"* — with a dedicated `-apple` flag for `inject_hash.go`, and `aarch64_apple_darwin` carrying pregenerated bindings. The two modes differ only in how the module's self-integrity region is made hashable: shared treats the dylib itself as the module boundary, while static must synthesise one with **delocate**, which rewrites the module's assembly to lay text and rodata contiguously — ELF-specific machinery, which is exactly what the guard above encodes. Upstream's own README speaks of *"the static **or** dynamic AWS-LC Cryptographic Module"*: two separately validated modules, neither weaker. *(Corrected 2026-09-19, #320: true of the 3.x pair this was written about; under 4.x **neither** is validated — v4.0 static and v4.0 dynamic are both Modules In Process. The structural point stands: shared is a first-class upstream FIPS mode, not a fallback.)*
>
> **What DOES change, and it is a packaging obligation with a fail-open edge.** `aws-lc-fips-sys/README.md:141-149` warns that a shared install's library directory is not embedded in the consumer binary, so *"a different `libcrypto` may be loaded — on macOS the build-host's `@rpath` install name can resolve to an unrelated library."* Measured on `main` 2026-09-12: `otool -L target/debug/maknaed` shows `@rpath/libaws_lc_fips_0_13_17_crypto.dylib` and `otool -l` shows **zero `LC_RPATH`**; the binaries run under `cargo` only because cargo injects `DYLD_*`. The hazard is therefore not merely "the installed binary fails to start" — it is that an unresolved `@rpath` **searches**, and can bind a `libcrypto` nobody chose while the posture claims otherwise. *(Corrected 2026-09-19, #320 — the same strike applied in `packaging/macos/README.md`: the hazard was never about the CMVP list. An unresolved `@rpath` binds **some other `libcrypto` entirely** — one nobody chose, self-tested or shipped. Maknae's own module is no longer on the validated list either ([ADR-0025](../../design/adr/ADR-0025-fips-validation-is-a-goal-not-a-constraint.md)), which is exactly why the old wording now reads as a contradiction rather than a warning; the hazard is unchanged and just as serious.)* #227 pins the module by **absolute install name** (the pattern Cisco AnyConnect uses for its own crypto dylibs on this platform: `/opt/cisco/anyconnect/lib/libacciscocrypto.dylib`, zero `LC_RPATH`), so the loader can resolve exactly one file and no search occurs.
>
> **The certificate SPLIT is the real correction here, and it stands.** **MAINTAINER RULING 2026-09-13 (restated; first given 2026-09-12): ANY 3.x implementation is approved. The AWS-LC-FIPS **3.x line** is what CMVP validated and what an assessor evaluates; that the certificate was issued at 3.1.0 while the pinned crate vendors 3.6.0 is NOT a finding and is not tracked. Earlier prose here treated it as an unresolved 'version mapping' that barred citing the certificate — that was wrong, it is struck, and it must not be reintroduced.** What changes on macOS is *which certificate applies* — #5298, the dynamic line — not any question about the module's version. The normative statement lives in `packaging/isolation-contract.md`; this paragraph mirrors it.

> **CORRECTED 2026-09-19 (#320, maintainer ruling) — the answer above is now "it is not, on either axis".** The blocks above resolve one question (*is `aws-lc-fips` FIPS-140-3 validated on macOS arm64?*) with *no, because the operational environment is not listed*, while the module line itself was validated. **Maknae has since moved off that line.** RUSTSEC-2026-0285 is fixed only in rustls 0.23.45, which requires `aws-lc-rs >=1.18` — the AWS-LC-FIPS **4.x** module, which upstream lists as *Modules In Process* (v4.0 static and dynamic, "Review"; `aws-lc/crypto/fipsmodule/FIPS.md`, read 2026-09-19). The maintainer's ruling, recorded as **[ADR-0025](../../design/adr/ADR-0025-fips-validation-is-a-goal-not-a-constraint.md)** — the decision of record, which this paragraph mirrors: *"The design goal is the same (FIPS Validated), but it's a goal not a constraint."* **So on macOS the applicable module is v4.0 dynamic, submitted and under CMVP review — the static/dynamic split above still holds, because upstream submitted v4.0 as the same two modules.** Both axes are now incomplete: certificate and environment. Every "validated" above is history, not a current claim about what the `.pkg` installs. **What does not change:** the dylib packaging obligation, the absolute-install-name pinning, and the runtime `.fips()` assertion — which proved the FIPS build, never a certificate. The v4.0 certificate is **not tracked** (maintainer, 2026-09-19: *"We don't need to be FIPS Validated because there is no CAT I"*) — no watch issue, nothing owed.

## References

- `packaging/isolation-contract.md` — the normative property × profile table
- **ADR-0009** — the `F_GETPATH` lane and its verification condition
- **ADR-0006** decision 4 — the macOS local-authentication predicate (kernel-attested peer uid +
  `maknae`-group membership per request, bounded by the visit clock; account state not read)
  and its documented attribution residual (no per-message sender credentials)
- the maintainer's out-of-repo host notes — why no standing Linux host can verify macOS
