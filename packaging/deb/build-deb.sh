#!/bin/bash

# Build the maknae .deb from pre-built binaries + packaging/ assets.
# CI-ready: non-interactive, hermetic, deterministic output name. Can run on any
# host with dpkg-deb (no Debian target host required for the build itself).
#
#   build-deb.sh <version> [<bindir>]
#     <version>  e.g. 0.1.0  (required — becomes the deb Version <version>-1)
#     <bindir>   dir holding the pre-built `maknaed` + `maknae` (default: target/release)
#
# maknae-confine is built here, for x86_64-unknown-linux-musl, by ci/gates/confine-static.sh:
# that target, cargo-auditable, readelf and python3 must be installed.
#
# Output: dist/maknae_<version>-1_amd64.deb and dist/maknae-launch_<version>-1_amd64.deb
#
# NOTE (vs the rpm): Debian gets the AppArmor profile, NOT the SELinux .pp or the
# fapolicyd trust fragment — both are SELinux-N/A on Debian and are deliberately
# skipped here. The Vault-port helper IS shipped for layout parity but is a no-op
# on AppArmor hosts (documented SELinux-only in the README).
set -euo pipefail

VERSION="${1:?usage: build-deb.sh <version> [<bindir>]}"
# Validate VERSION before it lands in control/changelog/sed/paths: a crafted
# value could inject Debian control fields or arbitrary output paths.
if ! printf '%s' "$VERSION" | grep -qE '^[0-9][0-9A-Za-z.~+_-]*$'; then
    echo "ERROR: invalid version '$VERSION' (allowed: ^[0-9][0-9A-Za-z.~+_-]*\$)" >&2
    exit 2
fi
BINDIR="${2:-target/release}"
ARCH="amd64"
DEBVER="${VERSION}-1"

HERE="$(cd "$(dirname "$0")" && pwd)"          # packaging/deb
REPO="$(cd "$HERE/../.." && pwd)"              # repo root
COMMON="$REPO/packaging/common"
LAUNCH="$REPO/packaging/launch"
DIST="$REPO/dist"

# The binaries this package SHIPS, from the shared manifest. NOT derived from
# `cargo metadata`: the workspace builds maknae-spifc and the packages do not
# ship it, so a metadata-derived set selects a binary that never lands in the
# payload — it broke this build and proved nothing about package content
# (reviewed finding, #293). The helper validates the manifest against metadata
# in the other direction: every named binary must be a real bin target.
. "$REPO/ci/gates/packaged-binaries.sh"
. "$REPO/ci/gates/lib.sh"
BINS="$(packaged_binaries "$REPO")"
LAUNCH_BINS="$(packaged_binaries "$REPO" "$LAUNCH/packaged-binaries.txt")"

PKG_ROOT="$(mktemp -d)"
LAUNCH_ROOT="$(mktemp -d)"
CONFINE_BIN="$(mktemp -d)"
trap 'rm -rf "$PKG_ROOT" "$LAUNCH_ROOT" "$CONFINE_BIN" "$PKG_ROOT.files" "$LAUNCH_ROOT.files"' EXIT
CONFINE_TARGET=x86_64-unknown-linux-musl CONFINE_OUT="$CONFINE_BIN/maknae-confine" "$REPO/ci/gates/confine-static.sh"
bin_src() { if [ -e "$CONFINE_BIN/$1" ]; then echo "$CONFINE_BIN/$1"; else echo "$BINDIR/$1"; fi; }
for b in $BINS $LAUNCH_BINS; do
    [ -x "$(bin_src "$b")" ] || { echo "ERROR: missing binary $(bin_src "$b")" >&2; exit 1; }
done
chmod 0755 "$PKG_ROOT" "$LAUNCH_ROOT"

# --- DEBIAN control directory ---------------------------------------------------
mkdir -p "$PKG_ROOT/DEBIAN"
# Stamp Version (and Architecture, for safety) from the CLI so the git tag is the
# single source of truth.
sed -e "s/^Version:.*/Version: ${DEBVER}/" \
    -e "s/^Architecture:.*/Architecture: ${ARCH}/" \
    "$HERE/control" > "$PKG_ROOT/DEBIAN/control"

install -m 0755 "$HERE/postinst" "$PKG_ROOT/DEBIAN/postinst"
install -m 0755 "$HERE/prerm"    "$PKG_ROOT/DEBIAN/prerm"
install -m 0755 "$HERE/postrm"   "$PKG_ROOT/DEBIAN/postrm"

# conffiles — the shipped YAML defaults dpkg must preserve across upgrades.
# (Their ownership is re-asserted root:_maknae 0640 in postinst on every configure;
# dpkg records conffiles root:root and tracks CONTENT only.)
cat > "$PKG_ROOT/DEBIAN/conffiles" <<'CONF'
/etc/maknae/authz.yaml
/etc/maknae/bindings.yaml
/etc/maknae/maknae.yaml
/etc/maknae/sensitive.yaml
/etc/maknae/proxy.yaml
/etc/maknae-external/external.yaml
/etc/apparmor.d/usr.bin.maknaed
/etc/apparmor.d/usr.bin.maknae-egress
/etc/apparmor.d/usr.bin.maknae-proxy
/etc/apparmor.d/usr.bin.maknae-agentd
/etc/apparmor.d/tunables/maknae-agents
CONF

# --- Binaries -------------------------------------------------------------------
# ONE list drives the check above AND the payload below, so the two cannot
# disagree — which is the defect this replaces.
for b in $BINS; do
    install -D -m 0755 "$BINDIR/$b" "$PKG_ROOT/usr/bin/$b"
done
# Strip debug symbols (lintian: unstripped-binary-or-object) — best-effort.
for b in $BINS; do
    strip --strip-unneeded "$PKG_ROOT/usr/bin/$b" 2>/dev/null || true
done

# --- systemd unit ---------------------------------------------------------------
install -D -m 0644 "$COMMON/maknae-first-start.service" \
    "$PKG_ROOT/usr/lib/systemd/system/maknae-first-start.service"
install -D -m 0644 "$COMMON/maknaed.service" \
    "$PKG_ROOT/usr/lib/systemd/system/maknaed.service"
# #240a: the deputy's unit AND its socket. The socket unit is what lets the
# init system own the socket, so the deputy needs no chgrp and no CAP_CHOWN.
install -D -m 0644 "$COMMON/maknae-egress.service" \
    "$PKG_ROOT/usr/lib/systemd/system/maknae-egress.service"
install -D -m 0644 "$COMMON/maknae-egress.socket" \
    "$PKG_ROOT/usr/lib/systemd/system/maknae-egress.socket"
install -D -m 0644 "$COMMON/maknae-egress-control.socket" \
    "$PKG_ROOT/usr/lib/systemd/system/maknae-egress-control.socket"
install -D -m 0644 "$COMMON/maknae-proxy.service" \
    "$PKG_ROOT/usr/lib/systemd/system/maknae-proxy.service"
install -D -m 0644 "$COMMON/maknae-proxy-control.socket" \
    "$PKG_ROOT/usr/lib/systemd/system/maknae-proxy-control.socket"
install -D -m 0644 "$COMMON/maknae-policy-sync.path" \
    "$PKG_ROOT/usr/lib/systemd/system/maknae-policy-sync.path"
install -D -m 0644 "$COMMON/maknae-policy-sync.service" \
    "$PKG_ROOT/usr/lib/systemd/system/maknae-policy-sync.service"
install -D -m 0644 "$COMMON/maknae-agent@.service" \
    "$PKG_ROOT/usr/lib/systemd/system/maknae-agent@.service"
install -D -m 0644 "$COMMON/maknae-agent-fence@.service" \
    "$PKG_ROOT/usr/lib/systemd/system/maknae-agent-fence@.service"
install -D -m 0644 "$COMMON/80-maknae.preset" \
    "$PKG_ROOT/usr/lib/systemd/system-preset/80-maknae.preset"

# --- sysusers.d -----------------------------------------------------------------
install -D -m 0644 "$COMMON/maknae.sysusers" \
    "$PKG_ROOT/usr/lib/sysusers.d/maknae.conf"

# --- AppArmor profile -----------------------------------------------------------
install -D -m 0644 "$HERE/apparmor/usr.bin.maknaed" \
    "$PKG_ROOT/etc/apparmor.d/usr.bin.maknaed"
install -D -m 0644 "$HERE/apparmor/usr.bin.maknae-egress" \
    "$PKG_ROOT/etc/apparmor.d/usr.bin.maknae-egress"
install -D -m 0644 "$HERE/apparmor/usr.bin.maknae-proxy" \
    "$PKG_ROOT/etc/apparmor.d/usr.bin.maknae-proxy"
install -D -m 0644 "$HERE/apparmor/usr.bin.maknae-agentd" \
    "$PKG_ROOT/etc/apparmor.d/usr.bin.maknae-agentd"
install -D -m 0644 "$HERE/apparmor/tunables.maknae-agents" \
    "$PKG_ROOT/etc/apparmor.d/tunables/maknae-agents"
install -d -m 0755 "$PKG_ROOT/etc/apparmor.d/tunables/maknae-agents.d"

# --- Vault-port label helper (layout parity; SELinux-only no-op on Debian) ------
install -D -m 0750 "$COMMON/maknae-selinux-ports.sh" \
    "$PKG_ROOT/usr/libexec/maknae/maknae-selinux-ports.sh"

# --- Shipped config defaults (conffiles) ----------------------------------------
# Payload mode 0640; final ownership (root:_maknae) is set in postinst since
# dpkg-deb --root-owner-group records root:root.
install -D -m 0640 "$COMMON/authz.yaml"  "$PKG_ROOT/etc/maknae/authz.yaml"
install -D -m 0640 "$COMMON/bindings.yaml" "$PKG_ROOT/etc/maknae/bindings.yaml"
install -D -m 0640 "$COMMON/maknae.yaml" "$PKG_ROOT/etc/maknae/maknae.yaml"
install -D -m 0640 "$COMMON/sensitive.yaml" "$PKG_ROOT/etc/maknae/sensitive.yaml"
install -D -m 0640 "$COMMON/proxy.yaml" "$PKG_ROOT/etc/maknae/proxy.yaml"
# Read by every account: the CLI, the Agent Daemon and the Egress Daemon open it.
install -d -m 0755 "$PKG_ROOT/etc/maknae-external"
install -m 0644 "$COMMON/external.yaml" "$PKG_ROOT/etc/maknae-external/external.yaml"
install -D -m 0644 "$COMMON/tools-homelab.yaml" "$PKG_ROOT/usr/share/maknae/tools-homelab.yaml"
install -D -m 0644 "$COMMON/grammars/gh.yaml" "$PKG_ROOT/usr/share/maknae/grammars/gh.yaml"
install -D -m 0644 "$COMMON/tools.d/gh.yaml" "$PKG_ROOT/usr/share/maknae/tools.d/gh.yaml"

# NOTE: /var/log/maknae/audit.jsonl is NOT a payload file — postinst creates it
# when absent, then chattr +a.
# Shipping it as payload would collide with the append-only inode on upgrade.

# --- Debian Policy 12.5: copyright ----------------------------------------------
install -D -m 0644 "$HERE/copyright" \
    "$PKG_ROOT/usr/share/doc/maknae/copyright"

# --- Debian Policy 4.4: changelog (non-native → changelog.Debian.gz) -------------
install -d "$PKG_ROOT/usr/share/doc/maknae"
cat > "$PKG_ROOT/usr/share/doc/maknae/changelog.Debian" <<CHLOG
maknae (${VERSION}-1) stable; urgency=medium

  * Tokki PR-T1 initial packaging: maknaed/maknae, hardened systemd unit
    (TPM2 LoadCredentialEncrypted), AppArmor profile, two-group sysusers,
    shipped authz.yaml DAC default + maknae.yaml skeleton.

 -- Alex Ackerman <developer@maknae.io>  Mon, 17 Aug 2026 00:00:00 +0000
CHLOG
gzip -9n "$PKG_ROOT/usr/share/doc/maknae/changelog.Debian"
chmod 0644 "$PKG_ROOT/usr/share/doc/maknae/changelog.Debian.gz"

# --- Payload vs its own manifest and asset directory --------------------------
(cd "$PKG_ROOT" && find . \( -type f -o -type l \) | sed 's|^\.||') >"$PKG_ROOT.files"
package_set_check "$PKG_ROOT.files" "$COMMON" "$COMMON/packaged-binaries.txt"

# --- Payload vs declaration: every conffile MUST be in the payload ------------
# #240a. The failure this prevents, which shipped once and was caught in review:
# the egress AppArmor profile was DECLARED in conffiles and LOADED in postinst,
# but never installed into $PKG_ROOT. postinst suppresses parser errors with
# `|| :`, so the install completed and the deputy ran UNCONFINED — a declared
# control that was silently absent.
#
# Derived from the conffiles list rather than a second hand-written list: a
# hand-written copy is the drift this exists to stop.
#
# WHY THIS IS SHELL AND NOT THE COMPILER (#290/#291/#292's standard): the
# property is "the .deb payload contains what DEBIAN/conffiles declares" — a
# dpkg property, not a Rust one, so there is no type to make it structural. It
# reads dpkg's OWN format (one path per line), not a model of some other
# language, and it derives from the declaration rather than duplicating it.
# That is the distinction those issues draw: a gate re-deriving Rust's type
# inventory by regex is the problem; a gate checking a package payload is not.
#
# FAIL CLOSED ON ZERO. A missing or empty conffiles file would run the loop
# zero times and report success (#219). A present file is not a
# scanned file.
[ -s "$PKG_ROOT/DEBIAN/conffiles" ] || {
    echo "ERROR: DEBIAN/conffiles is absent or empty — nothing was checked" >&2
    exit 1
}
checked=0
while IFS= read -r cf; do
    [ -n "$cf" ] || continue
    [ -f "$PKG_ROOT$cf" ] || {
        echo "ERROR: conffile '$cf' is declared but not present in the payload" >&2
        exit 1
    }
    checked=$((checked + 1))
done < "$PKG_ROOT/DEBIAN/conffiles"
[ "$checked" -gt 0 ] || { echo "ERROR: checked ZERO conffiles" >&2; exit 1; }
echo "payload check: $checked declared conffile(s) present"

profiles_shipped="$(cd "$HERE/apparmor" && ls usr.bin.* | sort)"
for p in $profiles_shipped; do
    grep -qx "/etc/apparmor.d/$p" "$PKG_ROOT/DEBIAN/conffiles" || {
        echo "ERROR: AppArmor profile $p is not a declared conffile" >&2; exit 1; }
    grep -q "apparmor_parser -r /etc/apparmor.d/$p " "$PKG_ROOT/DEBIAN/postinst" || {
        echo "ERROR: postinst does not load the AppArmor profile $p" >&2; exit 1; }
    grep -q "apparmor_parser -R /etc/apparmor.d/$p " "$PKG_ROOT/DEBIAN/prerm" || {
        echo "ERROR: prerm does not unload the AppArmor profile $p" >&2; exit 1; }
done
echo "payload check: $(echo $profiles_shipped | wc -w) AppArmor profile(s) declared, loaded and unloaded"

# --- Build the .deb -------------------------------------------------------------
mkdir -p "$DIST"
OUT="$DIST/maknae_${DEBVER}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$PKG_ROOT" "$OUT"

echo "Built: $OUT"

# --- maknae-launch -------------------------------------------------------------
mkdir -p "$LAUNCH_ROOT/DEBIAN"
sed -e "s/^Version:.*/Version: ${DEBVER}/" \
    -e "s/^Architecture:.*/Architecture: ${ARCH}/" \
    -e "s/maknae (= [^)]*)/maknae (= ${DEBVER})/" \
    "$LAUNCH/deb/control" > "$LAUNCH_ROOT/DEBIAN/control"
grep -q "^Depends: maknae (= ${DEBVER})," "$LAUNCH_ROOT/DEBIAN/control" || {
    echo "ERROR: maknae-launch control does not depend on maknae (= ${DEBVER})" >&2; exit 1; }
install -m 0755 "$LAUNCH/deb/postinst" "$LAUNCH_ROOT/DEBIAN/postinst"
install -m 0755 "$LAUNCH/deb/prerm"    "$LAUNCH_ROOT/DEBIAN/prerm"
install -m 0755 "$LAUNCH/deb/postrm"   "$LAUNCH_ROOT/DEBIAN/postrm"
printf '%s\n' /etc/maknae-launch/launch.yaml /etc/apparmor.d/usr.libexec.maknae.maknae-tool-run /etc/apparmor.d/maknae-tool-relay > "$LAUNCH_ROOT/DEBIAN/conffiles"

for b in $LAUNCH_BINS; do
    at="$LAUNCH_ROOT$(packaged_dir "$LAUNCH/packaged-binaries.txt" "$b")/$b"
    install -D -m 0755 "$(bin_src "$b")" "$at"
    strip --strip-unneeded "$at" 2>/dev/null || true
done
install -D -m 0644 "$LAUNCH/maknae-launch@.service" \
    "$LAUNCH_ROOT/usr/lib/systemd/system/maknae-launch@.service"
for u in maknae-launch-order@ maknae-launch-relay@; do
    install -D -m 0644 "$LAUNCH/$u.socket" "$LAUNCH_ROOT/usr/lib/systemd/system/$u.socket"
done
install -D -m 0644 "$LAUNCH/deb/maknae-launch-runtime@.service" \
    "$LAUNCH_ROOT/usr/lib/systemd/system/maknae-launch-runtime@.service"
install -D -m 0644 "$LAUNCH/deb/maknae-launch-runtime.conf" \
    "$LAUNCH_ROOT/usr/lib/systemd/system/maknae-launch@.service.d/maknae-launch-runtime.conf"
install -D -m 0644 "$LAUNCH/user/maknae-launch.service" \
    "$LAUNCH_ROOT/usr/lib/systemd/user/maknae-launch.service"
install -D -m 0644 "$LAUNCH/user-delegate.conf" \
    "$LAUNCH_ROOT/usr/lib/systemd/system/user@.service.d/50-maknae-launch.conf"
for u in maknae-tool-run maknae-tool-run-agent; do
    install -D -m 0644 "$LAUNCH/$u.socket" "$LAUNCH_ROOT/usr/lib/systemd/system/$u.socket"
    install -D -m 0644 "$LAUNCH/$u-relay.socket" "$LAUNCH_ROOT/usr/lib/systemd/system/$u-relay.socket"
    install -D -m 0644 "$LAUNCH/$u.service" "$LAUNCH_ROOT/usr/lib/systemd/system/$u.service"
done
install -D -m 0644 "$LAUNCH/deb/apparmor/usr.libexec.maknae.maknae-tool-run" \
    "$LAUNCH_ROOT/etc/apparmor.d/usr.libexec.maknae.maknae-tool-run"
install -D -m 0644 "$LAUNCH/deb/apparmor/maknae-tool-relay" \
    "$LAUNCH_ROOT/etc/apparmor.d/maknae-tool-relay"
install -d -m 0755 "$LAUNCH_ROOT/etc/maknae-launch" "$LAUNCH_ROOT/etc/maknae-launch/keys"
install -m 0644 "$LAUNCH/deb/launch.yaml" "$LAUNCH_ROOT/etc/maknae-launch/launch.yaml"
install -D -m 0644 "$HERE/copyright" "$LAUNCH_ROOT/usr/share/doc/maknae-launch/copyright"
cat > "$LAUNCH_ROOT/usr/share/doc/maknae-launch/changelog.Debian" <<CHLOG
maknae-launch (${VERSION}-1) stable; urgency=medium

  * The per-uid launch helper, its system and user units and site launch
    settings (#809).

 -- Alex Ackerman <developer@maknae.io>  Fri, 11 Dec 2026 00:00:00 +0000
CHLOG
gzip -9n "$LAUNCH_ROOT/usr/share/doc/maknae-launch/changelog.Debian"
chmod 0644 "$LAUNCH_ROOT/usr/share/doc/maknae-launch/changelog.Debian.gz"

(cd "$LAUNCH_ROOT" && find . \( -type f -o -type l \) | sed 's|^\.||') >"$LAUNCH_ROOT.files"
package_set_check "$LAUNCH_ROOT.files" "$LAUNCH" "$LAUNCH/packaged-binaries.txt" deb "$LAUNCH_ROOT"
while IFS= read -r cf; do
    [ -f "$LAUNCH_ROOT$cf" ] || { echo "ERROR: maknae-launch conffile '$cf' is not in the payload" >&2; exit 1; }
done < "$LAUNCH_ROOT/DEBIAN/conffiles"

for p in $(cd "$LAUNCH/deb/apparmor" && ls); do
    grep -qx "/etc/apparmor.d/$p" "$LAUNCH_ROOT/DEBIAN/conffiles" || {
        echo "ERROR: AppArmor profile $p is not a declared maknae-launch conffile" >&2; exit 1; }
    grep -q "apparmor_parser -r /etc/apparmor.d/$p " "$LAUNCH_ROOT/DEBIAN/postinst" || {
        echo "ERROR: the maknae-launch postinst does not load the AppArmor profile $p" >&2; exit 1; }
    grep -q "apparmor_parser -R /etc/apparmor.d/$p " "$LAUNCH_ROOT/DEBIAN/prerm" || {
        echo "ERROR: the maknae-launch prerm does not unload the AppArmor profile $p" >&2; exit 1; }
done
LAUNCH_OUT="$DIST/maknae-launch_${DEBVER}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$LAUNCH_ROOT" "$LAUNCH_OUT"

echo "Built: $LAUNCH_OUT"
