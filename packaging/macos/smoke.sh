#!/bin/bash
# macOS packaging smoke test, in two phases.
#
#   smoke.sh phase1   # no root; runs on any Apple Silicon dev host
#   smoke.sh phase2   # REQUIRES root; installs, boots, observes, uninstalls
#
# phase2 REFUSES without root rather than skipping. A check that reports success on
# nothing is the ok-on-nothing class (#219); a skipped install check that prints
# ok is the same defect.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
LABEL="io.maknae.maknaed"
PKG="$(ls -1t "$REPO"/dist/Maknae-*-arm64.pkg 2>/dev/null | head -1 || true)"
fails=0
ok()   { echo "  ok   — $1"; }
fail() { echo "  FAIL — $1"; fails=$((fails+1)); }

# Drives postinstall's grant_reader_traverse with a stub helper and a recording chmod.
reader_grant_cases() {
    local fn="$1" t out rc
    t="$(mktemp -d)"
    run_grant() {   # $1=helper stdout  $2=helper exit  $3=chmod exit
        printf '#!/bin/sh\nprintf "%%s" "$MK_OUT"\necho helper-said-no >&2\nexit "$MK_RC"\n' >"$t/maknae"
        chmod 0755 "$t/maknae"
        (
            # shellcheck disable=SC2329
            chmod() { echo "$*" >>"$t/granted"; return "$MK_CHMOD"; }
            eval "${fn//\/usr\/local\/bin\/maknae/$t/maknae}"
            MK_OUT="$1" MK_RC="$2" MK_CHMOD="$3"
            export MK_OUT MK_RC
            grant_reader_traverse
        ) 2>"$t/err"
    }
    rm -f "$t/granted"; run_grant $'alice\n_vector' 0 0; rc=$?
    out="$(cat "$t/granted" 2>/dev/null)"
    [ "$rc" -eq 0 ] && [ "$out" = $'-h +a user:alice allow search /var/log/maknae\n-h +a user:_vector allow search /var/log/maknae' ] \
        && ok "grant: each declared reader gets one search entry on the directory" \
        || fail "grant: valid readers -> rc=$rc granted='$out'"
    for bad in '*' 'Alice' 'a b' 'x$y' 'abcdefghijklmnopqrstuvwxyzabcdefg' $'alice\n-r'; do
        rm -f "$t/granted"; run_grant "$bad" 0 0; rc=$?
        [ "$rc" -eq 0 ] && [ ! -e "$t/granted" ] && grep -q 'unexpected name' "$t/err" \
            && ok "grant: helper output '${bad//$'\n'/\\n}' grants no one" \
            || fail "grant: helper output '${bad//$'\n'/\\n}' -> rc=$rc granted='$(cat "$t/granted" 2>/dev/null)'"
    done
    rm -f "$t/granted"; run_grant 'alice' 1 0; rc=$?
    [ "$rc" -eq 0 ] && [ ! -e "$t/granted" ] && grep -q 'not applied: helper-said-no' "$t/err" \
        && ok "grant: a refusing helper grants no one, reports its error and does not fail the install" \
        || fail "grant: a refusing helper -> rc=$rc granted='$(cat "$t/granted" 2>/dev/null)'"
    rm -f "$t/granted"; run_grant '' 0 0; rc=$?
    [ "$rc" -eq 0 ] && [ ! -e "$t/granted" ] \
        && ok "grant: no declared reader grants no one" || fail "grant: empty helper output -> rc=$rc"
    rm -f "$t/granted"; run_grant 'alice' 0 1; rc=$?
    [ "$rc" -ne 0 ] && ok "grant: a failed chmod fails the grant" || fail "grant: a failed chmod returned 0"
    rm -rf "$t"
}

phase1() {
    echo "== phase 1 (no root) =="

    [ "$(uname -m)" = "arm64" ] && ok "Apple Silicon host" || fail "not arm64"

    # A missing tool must REFUSE, not silently pass — the same rule phase 2 applies.
    for t in shellcheck xmllint rust-audit-info; do
        command -v "$t" >/dev/null 2>&1 \
            || { echo "REFUSED: $t not installed; phase 1 cannot attest its checks." >&2; exit 2; }
    done

    # packaged-binaries.sh sets -e; this script counts failures instead.
    . "$REPO/ci/gates/packaged-binaries.sh"; set +e
    . "$HERE/signing-lib.sh"
    local BINS
    BINS="$(packaged_binaries "$REPO")" && [ -n "$BINS" ] \
        || { echo "REFUSED: the packaged-binaries manifest could not be read." >&2; exit 2; }

    for f in "$HERE"/*.plist "$HERE"/*.entitlements; do
        plutil -lint "$f" >/dev/null 2>&1 && ok "plutil -lint $(basename "$f")" \
                                          || fail "plutil -lint $(basename "$f")"
    done
    local job lim
    for job in io.maknae.maknaed io.maknae.maknae-egress io.maknae.maknae-proxy; do
        for lim in SoftResourceLimits HardResourceLimits; do
            [ "$(plutil -extract "$lim.NumberOfFiles" raw -o - "$HERE/$job.plist" 2>/dev/null)" = 65536 ] \
                && ok "$job.plist: $lim NumberOfFiles 65536" || fail "$job.plist: $lim NumberOfFiles is not 65536"
        done
    done

    xmllint --noout "$HERE/distribution.xml" 2>/dev/null \
        && ok "distribution.xml well-formed" || fail "distribution.xml malformed"
    grep -q 'hostArchitectures="arm64"' "$HERE/distribution.xml" \
        && ok "arm64-only constraint" || fail "arm64 constraint MISSING"
    grep -q '<os-version min="26.0"/>' "$HERE/distribution.xml" \
        && ok "macOS 26 floor" || fail "macOS 26 floor MISSING"
    [ "$(grep -o 'choice="io.maknae.[a-z]*"' "$HERE/distribution.xml" | tr '\n' ' ')" \
        = 'choice="io.maknae.cli" choice="io.maknae.daemon" ' ] \
        && ok "the CLI installs before the daemon" || fail "the daemon installs before the CLI"

    for s in "$HERE/scripts/preinstall" "$HERE/scripts/postinstall" \
             "$HERE/uninstall.sh" "$HERE/build-pkg.sh" "$HERE/smoke.sh" \
             "$HERE/signing-lib.sh"; do
        bash -n "$s" 2>/dev/null && ok "bash -n $(basename "$s")" || fail "bash -n $(basename "$s")"
        shellcheck -S warning "$s" >/dev/null 2>&1 && ok "shellcheck $(basename "$s")" \
                                                   || fail "shellcheck $(basename "$s")"
        [ -x "$s" ] && ok "executable $(basename "$s")" || fail "not executable $(basename "$s")"
    done

    # THE D1 ASSERTION, statically and SEMANTICALLY: the runtime dir must be
    # group-owned by the OPERATOR group, because that — not the daemon's own group —
    # is what BSD inheritance copies onto the socket. The realistic mistake is
    # `-g "$MAKNAE_GID"`, which looks right and silently yields an unreachable socket.
    rt_line="$(grep -E '^install -d .*/usr/local/var/run/maknae$' "$HERE/scripts/preinstall" || true)"
    case "$rt_line" in
        *'-g "$OPERATOR_GID"'*) ok "runtime dir group-owned by the operator group (D1)" ;;
        '')  fail "no runtime-dir install line found in preinstall" ;;
        *)   fail "runtime dir not -g \"\$OPERATOR_GID\" — D1's premise is broken: $rt_line" ;;
    esac
    ert_line="$(grep -E '^install -d .*/usr/local/var/run/maknae-egress$' "$HERE/scripts/preinstall" || true)"
    case "$ert_line" in
        *'-o "$EGRESS_UID" -g "$MAKNAE_GID"'*) ok "deputy runtime dir is _maknae-egress:_maknae" ;;
        '')  fail "no deputy runtime-dir install line found in preinstall" ;;
        *)   fail "deputy runtime dir not -o \"\$EGRESS_UID\" -g \"\$MAKNAE_GID\": $ert_line" ;;
    esac
    prc_line="$(grep -E '^install -d .*/usr/local/var/run/maknae-proxy-control$' "$HERE/scripts/preinstall" || true)"
    case "$prc_line" in
        *'-m 0750 -o "$PROXY_UID" -g "$MAKNAE_GID"'*) ok "proxy control dir is _maknae-proxy:_maknae 0750" ;;
        '')  fail "no proxy control-dir install line found in preinstall" ;;
        *)   fail "proxy control dir not -m 0750 -o \"\$PROXY_UID\" -g \"\$MAKNAE_GID\": $prc_line" ;;
    esac
    grep -qF '"/usr/local/var/run/maknae-proxy-control:$PROXY_UID $MAKNAE_GID 750"' "$HERE/scripts/preinstall" \
        && ok "preinstall verifies the proxy control dir's owner and mode" || fail "preinstall does not verify /usr/local/var/run/maknae-proxy-control"
    grep -Eq '^ +/usr/local/var/run/maknae-proxy /usr/local/var/run/maknae-proxy-control ' "$HERE/scripts/preinstall" \
        && ok "preinstall refuses a symlinked proxy control dir" || fail "preinstall does not symlink-check /usr/local/var/run/maknae-proxy-control"
    grep -qx 'rm -rf /usr/local/var/run/maknae-proxy /usr/local/var/run/maknae-proxy-control /usr/local/var/log/maknae-proxy' "$HERE/uninstall.sh" \
        && ok "uninstall.sh removes the proxy control dir" || fail "uninstall.sh leaves /usr/local/var/run/maknae-proxy-control"
    irt_line="$(grep -E '^install -d .*/usr/local/var/run/maknae-issue$' "$HERE/scripts/preinstall" || true)"
    case "$irt_line" in
        *'-m 0751 -o "$MAKNAE_UID" -g "$MAKNAE_GID"'*) ok "issue socket dir is _maknae:_maknae 0751" ;;
        '')  fail "no issue socket dir install line found in preinstall" ;;
        *)   fail "issue socket dir not -m 0751 -o \"\$MAKNAE_UID\" -g \"\$MAKNAE_GID\": $irt_line" ;;
    esac
    grep -qF '"/usr/local/var/run/maknae-issue:$MAKNAE_UID $MAKNAE_GID 751"' "$HERE/scripts/preinstall" \
        && ok "preinstall verifies the issue socket dir's owner and mode" || fail "preinstall does not verify /usr/local/var/run/maknae-issue"
    grep -Eq '^ +/usr/local/var/run/maknae-issue; do$' "$HERE/scripts/preinstall" \
        && ok "preinstall refuses a symlinked issue socket dir" || fail "preinstall does not symlink-check /usr/local/var/run/maknae-issue"
    grep -qx 'rm -rf /usr/local/var/run/maknae-issue' "$HERE/uninstall.sh" \
        && ok "uninstall.sh removes the issue socket dir" || fail "uninstall.sh leaves /usr/local/var/run/maknae-issue"
    grep -qxF 'rm -f "$PKI_DIR/seal.pub" "$PKI_DIR/maknae-root-ca.crt" "$PKI_DIR/maknae-int-ca.crt" "$PKI_DIR/maknae-client-ca.crt" 2>/dev/null || :' "$HERE/uninstall.sh" \
        && grep -qx '\[ ! -e "\$PKI_DIR" \] || pki_left=true' "$HERE/uninstall.sh" \
        && ok "uninstall.sh removes the published CA certificates and seal.pub, and fails loudly on a pki dir left" \
        || fail "uninstall.sh leaves the published CA certificates in /Library/Application Support/Maknae/pki"
    [ "$(plutil -extract ProgramArguments json -o - "$HERE/io.maknae.first-start.plist" 2>/dev/null)" = '["\/usr\/local\/bin\/maknae","first-start"]' ] \
        && [ "$(plutil -extract RunAtLoad raw -o - "$HERE/io.maknae.first-start.plist" 2>/dev/null)" = true ] \
        && ok "io.maknae.first-start runs maknae first-start at load" || fail "io.maknae.first-start.plist does not run /usr/local/bin/maknae first-start at load"
    grep -qF 'launchctl bootstrap system "/Library/LaunchDaemons/$FIRST_LABEL.plist"' "$HERE/scripts/postinstall" \
        && ok "postinstall loads io.maknae.first-start" || fail "postinstall does not load io.maknae.first-start"
    grep -qx 'launchctl bootout system/io.maknae.first-start 2>/dev/null || :' "$HERE/uninstall.sh" \
        && grep -qx 'rm -f /Library/LaunchDaemons/io.maknae.first-start.plist' "$HERE/uninstall.sh" \
        && ok "uninstall.sh boots out and removes io.maknae.first-start" || fail "uninstall.sh leaves io.maknae.first-start"
    art_line="$(grep -E '^install -d .*/usr/local/var/run/maknae-agent$' "$HERE/scripts/preinstall" || true)"
    case "$art_line" in
        *'-m 0750 -o "$MAKNAE_UID" -g "$AGENTS_GID"'*) ok "agent runtime dir is _maknae:maknae-agents 0750 (D1 for the agent socket)" ;;
        '')  fail "no agent runtime-dir install line found in preinstall" ;;
        *)   fail "agent runtime dir not -m 0750 -o \"\$MAKNAE_UID\" -g \"\$AGENTS_GID\": $art_line" ;;
    esac
    elog_line="$(grep -E '^install -d .*/usr/local/var/log/maknae-egress$' "$HERE/scripts/preinstall" | tr -s ' ')"
    case "$elog_line" in
        *'-m 0750 -o "$EGRESS_UID" -g "$EGRESS_GID"'*) ok "deputy log dir is _maknae-egress:_maknae-egress 0750" ;;
        '')  fail "no deputy log-dir install line found in preinstall" ;;
        *)   fail "deputy log dir not -m 0750 -o \"\$EGRESS_UID\" -g \"\$EGRESS_GID\": $elog_line" ;;
    esac
    dlog_line="$(grep -E '^install -d .*/usr/local/var/log/maknae$' "$HERE/scripts/preinstall" | tr -s ' ')"
    case "$dlog_line" in
        *'-m 0750 -o "$MAKNAE_UID" -g "$MAKNAE_GID"'*) ok "daemon log dir is _maknae:_maknae 0750" ;;
        '')  fail "no daemon log-dir install line found in preinstall" ;;
        *)   fail "daemon log dir not -m 0750 -o \"\$MAKNAE_UID\" -g \"\$MAKNAE_GID\": $dlog_line" ;;
    esac
    state_line="$(grep -E '^install -d .*/usr/local/var/db/maknae/state$' "$HERE/scripts/preinstall" | tr -s ' ')"
    case "$state_line" in
        *'-m 0700 -o "$MAKNAE_UID" -g "$MAKNAE_GID"'*) ok "kernel graph state dir is _maknae:_maknae 0700" ;;
        '')  fail "no kernel graph state-dir install line found in preinstall" ;;
        *)   fail "kernel graph state dir not -m 0700 -o \"\$MAKNAE_UID\" -g \"\$MAKNAE_GID\": $state_line" ;;
    esac
    grep -qE '^install -d .*/usr/local/var/db/maknae/state/conversations$' "$HERE/scripts/preinstall" \
        && fail "preinstall creates the conversation store beneath a daemon-owned state dir" \
        || ok "preinstall leaves the conversation store to postinstall"
    grep -qF 'hold_dir "$CONV"' "$HERE/scripts/postinstall" \
        && ok "postinstall holds the conversation store while root works on it" \
        || fail "postinstall does not hold the conversation store"
    grep -qF 'verify "$CONV ownership/mode" "$MUID $MGID 700"' "$HERE/scripts/postinstall" \
        && ok "postinstall verifies the conversation store dir" \
        || fail "postinstall does not verify the conversation store dir"
    grep -qE '^install -d .*/usr/local/var/db/maknae/state/tasks$' "$HERE/scripts/preinstall" \
        && fail "preinstall creates the task store beneath a daemon-owned state dir" \
        || ok "preinstall leaves the task store to postinstall"
    grep -qF 'hold_dir "$TASKS"' "$HERE/scripts/postinstall" \
        && ok "postinstall holds the task store while root works on it" \
        || fail "postinstall does not hold the task store"
    grep -qF 'verify "$TASKS ownership/mode" "$MUID $MGID 700"' "$HERE/scripts/postinstall" \
        && ok "postinstall verifies the task store dir" \
        || fail "postinstall does not verify the task store dir"
    grep -qE '^install -d .*/usr/local/var/db/maknae/state/board$' "$HERE/scripts/preinstall" \
        && fail "preinstall creates the board store beneath a daemon-owned state dir" \
        || ok "preinstall leaves the board store to postinstall"
    grep -qF 'hold_dir "$BOARD"' "$HERE/scripts/postinstall" \
        && ok "postinstall holds the board store while root works on it" \
        || fail "postinstall does not hold the board store"
    grep -qF 'verify "$BOARD ownership/mode" "$MUID $MGID 700"' "$HERE/scripts/postinstall" \
        && ok "postinstall verifies the board store dir" \
        || fail "postinstall does not verify the board store dir"
    grep -qF 'verify "$STATE ownership/mode" "$MUID $MGID 700"' "$HERE/scripts/postinstall" \
        && ok "postinstall verifies the kernel graph state dir" \
        || fail "postinstall does not verify the kernel graph state dir"
    grep -qxF 'elif [ ! -e "/usr/local/var/db/maknae/state/kernel.graph" ]; then' "$HERE/scripts/postinstall" \
        && ok "postinstall installs the default bindings.yaml only when no kernel graph store exists" \
        || fail "postinstall can recreate a bindings.yaml root removed over an existing store"
    local pi="$HERE/scripts/postinstall" hold first last back hfn
    hfn="$(sed -n '/^hold_dir() {$/,/^}$/p' "$pi")"
    case "$hfn" in
        *'chown 0:0 "$1" && chmod -N "$1" && chmod 0700 "$1" || return 1'*'"0 0 700"'*'ls -led "$1" | wc -l)" -eq 1'*)
            ok "postinstall's hold strips ACLs, forces 0700 and verifies root 0700 with no ACL" ;;
        *) fail "postinstall's hold_dir does not strip ACLs, force 0700 and verify the result" ;;
    esac
    hold="$(grep -nE '^hold_dir /var/log/maknae \|\| ' "$pi" | head -n 1 | cut -d: -f1)"
    first="$(grep -nF '"$AUDIT"' "$pi" | head -n 1 | cut -d: -f1)"
    last="$(grep -nF '"$AUDIT"' "$pi" | tail -n 1 | cut -d: -f1)"
    back="$(grep -nxF 'chown -h "$MUID:$MGID" /var/log/maknae' "$pi" | tail -n 1 | cut -d: -f1)"
    if [ -n "$hold" ] && [ -n "$first" ] && [ -n "$last" ] && [ -n "$back" ] \
        && [ "$hold" -lt "$first" ] && [ "$last" -lt "$back" ] \
        && grep -qF 'verify "/var/log/maknae ownership/mode" "$MUID $MGID 700"' "$pi"; then
        ok "postinstall holds the audit dir as root before acting on audit.jsonl and hands it back after"
    else
        fail "postinstall does not hold the audit dir as root around every act on audit.jsonl (hold=$hold first=$first last=$last back=$back)"
    fi
    local grant gfn
    grant="$(grep -nxF 'if ! grant_reader_traverse; then' "$pi" | cut -d: -f1)"
    gfn="$(sed -n '/^grant_reader_traverse() {$/,/^}$/p' "$pi")"
    if [ -n "$grant" ] && [ -n "$last" ] && [ -n "$back" ] && [ "$last" -lt "$grant" ] && [ "$grant" -lt "$back" ] \
        && [ "$(grep -c 'chmod -h +a' <<<"$gfn")" -eq 1 ] \
        && grep -qF 'chmod -h +a "user:$r allow search" /var/log/maknae || return 1' <<<"$gfn" \
        && ! grep -qE 'AUDIT|jsonl|chflags' <<<"$gfn"; then
        ok "postinstall grants the readers' directory search inside the hold and never touches a trail file"
    else
        fail "postinstall's reader grant is outside the hold or touches more than the directory (grant=$grant)"
    fi
    reader_grant_cases "$gfn"

    "$REPO/ci/gates/entitlements-empty.sh" "$HERE"/*.entitlements >/dev/null \
        && ok "every entitlements file is empty" \
        || fail "an entitlements file declares entitlements (ADR-0018 decision 6)"

    grep -q 'launchctl disable' "$HERE/scripts/postinstall" \
        && ok "postinstall disables the job by default" \
        || fail "postinstall does NOT disable — an unenrolled install will respawn-loop"
    grep -qxF 'EGRESS_LABEL="io.maknae.maknae-egress"' "$HERE/scripts/postinstall" \
        && grep -qF 'launchctl disable "system/$EGRESS_LABEL"' "$HERE/scripts/postinstall" \
        && ok "postinstall disables the deputy job by default" \
        || fail "postinstall does NOT disable the deputy — an unenrolled install will respawn-loop it"
    grep -qxF 'SYNC_LABEL="io.maknae.policy-sync"' "$HERE/scripts/postinstall" \
        && grep -qF 'launchctl disable "system/$SYNC_LABEL"' "$HERE/scripts/postinstall" \
        && grep -A1 -xF 'if [ "$KIND" = "fresh" ] || [ "$SYNC_PLIST_EXISTED" != "true" ]; then' "$HERE/scripts/postinstall" \
            | grep -qxF '    DISABLE_SYNC=true' \
        && ok "postinstall disables the policy-sync job by default" \
        || fail "postinstall does NOT disable the policy-sync job — the opt-in would be on by default"
    grep -q 'usr/local/share/maknae/defaults' "$HERE/build-pkg.sh" \
        && ok "config defaults staged outside /etc" \
        || fail "config staged into /etc — upgrades would clobber enrollment"
    grep -qxF "sed -i '' 's/^  mode: linux-host\$/  mode: macos-host/' \"\$D/usr/local/share/maknae/defaults/maknae.yaml\"" "$HERE/build-pkg.sh" \
        && [ "$(grep -c '^  mode: linux-host$' "$REPO/packaging/common/maknae.yaml")" -eq 1 ] \
        && ok "the staged maknae.yaml replaces the skeleton's one linux-host mode with macos-host" \
        || fail "build-pkg.sh does not replace deployment.mode with macos-host — a macOS build refuses linux-host"
    grep -q 'install_name_tool -change' "$HERE/build-pkg.sh" \
        && ok "FIPS dylib pinned by absolute install name" \
        || fail "no install_name_tool — an unresolved @rpath can load SOME OTHER libcrypto"

    local B="$REPO/target/aarch64-apple-darwin/release"
    for b in $BINS; do
        if [ ! -x "$B/$b" ]; then fail "no built $b to inspect"; continue; fi
        # CAPTURE, then match — never `cmd | grep -q` under `set -o pipefail`.
        # `grep -q` exits on the FIRST match and SIGPIPEs the writer, so pipefail
        # returns 141 and the pipeline reports FAILURE precisely when the match
        # SUCCEEDS. Measured 2026-09-12: rc=0 without pipefail, rc=141 with it, and
        # rc=1 when there is no match (grep drains the input, so no SIGPIPE). The
        # inverted logic makes it fire only on correct artifacts.
        local linkage; linkage="$(otool -L "$B/$b" 2>/dev/null)"
        case "$linkage" in
            *@rpath/*) fail "$b still loads an @rpath dylib — the installed binary cannot start" ;;
            *)         ok "$b carries no unresolved @rpath" ;;
        esac
        case "$linkage" in
            */usr/local/lib/maknae/libaws_lc_fips_*) ok "$b pins the FIPS module by absolute path" ;;
            *) fail "$b does not reference /usr/local/lib/maknae/libaws_lc_fips_*" ;;
        esac
        codesign --verify --strict "$B/$b" 2>/dev/null && ok "codesign --verify $b" \
                                                       || fail "codesign --verify $b"
        codesign -d --entitlements - "$B/$b" >/dev/null 2>&1 && ok "entitlements readable on $b" \
                                                             || fail "entitlements unreadable on $b"
        signed_entitlements_empty "$B/$b" && ok "$b was signed with no entitlements" \
                                          || fail "$b carries signed entitlements, or none could be read"
        signed_hardened_runtime "$B/$b" && ok "$b was signed with Hardened Runtime" \
                                        || fail "$b was signed without Hardened Runtime, or its signature could not be read"
        local cs; cs="$(codesign -dv "$B/$b" 2>&1)"
        case "$cs" in
            *"Identifier=io.maknae.$b"*) ok "$b carries Identifier=io.maknae.$b" ;;
            *) fail "$b has no embedded CFBundleIdentifier — the PPPC anchor is missing" ;;
        esac
        rust-audit-info "$B/$b" >/dev/null 2>&1 && ok "embedded SBOM in $b" \
                                                || fail "no embedded SBOM in $b"
    done

    # --- #227 item 3: the Developer ID signing seam --------------------------
    # MEASURED 2026-09-19 on Wrathion: Hardened Runtime library validation requires
    # the process and the loaded FIPS dylib to carry the SAME Team ID. Developer ID
    # on both satisfies it with NO entitlement; ad-hoc on both fails rc 134
    # ("different Team IDs"). The dangerous middle case is an identity applied to
    # the binaries but NOT the dylib — that is invisible until an installed binary
    # runs outside cargo, which is the worst possible moment to find it.
    grep -q 'MAKNAE_SIGN_IDENTITY' "$HERE/build-pkg.sh" \
        && ok "build-pkg.sh carries a signing-identity seam" \
        || fail "no signing seam — Developer ID signing cannot be requested (#227 item 3)"

    # A NAMED identity that is absent must REFUSE, never fall back to ad-hoc. A
    # silent downgrade ships an artifact the operator believes is signed.
    grep -q 'security find-identity' "$HERE/build-pkg.sh" \
        && ok "build-pkg.sh proves the named identity exists before signing" \
        || fail "a named-but-absent identity could silently fall back to ad-hoc"

    grep -q 'productsign' "$HERE/build-pkg.sh" \
        && ok "build-pkg.sh can productsign the distribution" \
        || fail "no productsign — the .pkg cannot carry a Developer ID Installer signature"

    # Team ID CONSISTENCY across EVERY loaded object, including the DYLIB.
    #
    # The executables alone are not enough, and this is the whole failure mode: if the
    # dylib-signing line in build-pkg.sh is deleted or regresses while the executables
    # stay Developer ID signed, every static assertion above still passes and the
    # installed binaries die at launch with the measured "different Team IDs" (rc 134).
    # install_name_tool has already invalidated the dylib's signature by that point, so
    # dropping the signing step leaves it broken rather than merely ad-hoc.
    #
    # The dylib is signed in build-pkg.sh's $STAGE, which is deleted on exit, so it is
    # read back out of the SHIPPED PACKAGE via `pkgutil --expand-full` — asserting on the
    # artifact that actually installs rather than on an intermediate.
    #
    # Holds in BOTH modes, so it never passes on nothing: codesign reports the literal
    # "not set" for ad-hoc, a real identity reports the Team ID, and a MIX is the defect.
    local tid_d tid_b tid_l tids=""
    tid_d="$(codesign -dv --verbose=4 "$B/maknaed" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
    for b in $BINS; do
        tid_b="$(codesign -dv --verbose=4 "$B/$b" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
        tids="$tids $b='$tid_b'"
        [ "$tid_b" = "$tid_d" ] && ok "$b agrees with maknaed on Team ID ($tid_b)" \
                                || fail "Team ID MISMATCH between executables: maknaed='$tid_d' $b='$tid_b'"
    done

    if [ -n "$PKG" ]; then
        local xf dylib
        xf="$(mktemp -d)"
        if pkgutil --expand-full "$PKG" "$xf/full" >/dev/null 2>&1; then
            dylib="$(find "$xf/full" -name 'libaws_lc_fips_*_crypto.dylib' -type f 2>/dev/null | head -1)"
            if [ -n "$dylib" ]; then
                tid_l="$(codesign -dv --verbose=4 "$dylib" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
                if [ "$tid_l" = "$tid_d" ]; then
                    ok "the PACKAGED FIPS dylib carries the same Team ID as every executable ($tid_l)"
                else
                    fail "Team ID MISMATCH — library validation WILL fail at launch (rc 134): dylib='$tid_l'$tids"
                fi
                signed_entitlements_empty "$dylib" && ok "the packaged FIPS dylib was signed with no entitlements" \
                    || fail "the packaged FIPS dylib carries signed entitlements, or none could be read"
                # Hardened Runtime on the dylib too: library validation is what makes the
                # Team ID load-bearing, and it is the runtime flag that enables it.
                #
                # Match the flags FIELD for the word, never the literal hex. Measured
                # 2026-09-20: a Developer ID dylib reports flags=0x10000(runtime) but an
                # ad-hoc one reports flags=0x10002(adhoc,runtime) — BOTH are hardened. An
                # earlier draft compared the exact string 0x10000(runtime), so it really
                # detected "not Developer ID" while REPORTING "not hardened", duplicating
                # the Team ID assertion above under a false name. That is the same defect
                # class this block exists to close, so it is recorded rather than quietly
                # corrected.
                signed_hardened_runtime "$dylib" && ok "the packaged FIPS dylib carries Hardened Runtime" \
                    || fail "the packaged FIPS dylib is NOT hardened, or its signature could not be read — library validation is not enforced on it"
            else
                fail "no libaws_lc_fips_*_crypto.dylib in the package payload — the FIPS module is not shipped"
            fi
        else
            fail "pkgutil --expand-full failed; the packaged dylib's signature cannot be verified"
        fi
        rm -rf "$xf"
    else
        fail "no package built, so the shipped dylib's Team ID cannot be checked"
    fi

    # Notarization is only assertable once a ticket exists. This reports a NOTE
    # rather than ok when absent — an "ok" on an un-notarized package would be the
    # ok-on-nothing class this file refuses elsewhere.
    if [ -n "$PKG" ]; then
        if xcrun stapler validate "$PKG" >/dev/null 2>&1; then
            ok "package carries a stapled notarization ticket (first launch works offline)"
            local asses; asses="$(spctl --assess -t install -vv "$PKG" 2>&1)"
            case "$asses" in
                *"source=Notarized Developer ID"*) ok "Gatekeeper accepts the package as Notarized Developer ID" ;;
                *accepted*) fail "Gatekeeper accepts but NOT as notarized: $asses" ;;
                *) fail "Gatekeeper REJECTS the package despite a stapled ticket: $asses" ;;
            esac
        else
            echo "  note — package is not notarized; set MAKNAE_NOTARY_PROFILE to produce a Gatekeeper-clean artifact"
        fi
    fi

    if [ -n "$PKG" ]; then
        ok "package present: $(basename "$PKG")"
        local x; x="$(mktemp -d)"
        pkgutil --expand "$PKG" "$x/exp" 2>/dev/null && ok "pkgutil --expand" || fail "pkgutil --expand"
        # lsbom, NOT `pkgutil --payload-files`: the latter errors on an expanded
        # component DIRECTORY ("Is a directory") and still exits 0, so every
        # assertion built on it silently reads empty.
        #
        # EXACT set, not inclusion. Spec §5 phase-1 step 6 says "the exact payload
        # path set": an EXTRA row is as much a defect as a missing one — an
        # AppleDouble `._maknae.yaml` sibling would otherwise pass silently, and it
        # was measured appearing before `xattr -rc` was added to build-pkg.sh.
        # The FIPS dylib's filename carries an upstream version, so it is normalised
        # to a fixed token before comparison rather than hardcoded.
        local bom="$x/exp/maknae-daemon.pkg/Bom"
        if [ -f "$bom" ]; then
            printf '%s\n' \
                "./Library" "./Library/LaunchDaemons" \
                "./Library/LaunchDaemons/${LABEL}.plist" \
                "./Library/LaunchDaemons/io.maknae.maknae-egress.plist" \
                "./Library/LaunchDaemons/io.maknae.maknae-proxy.plist" \
                "./Library/LaunchDaemons/io.maknae.policy-sync.plist" \
                "./Library/LaunchDaemons/io.maknae.first-start.plist" \
                "./usr" "./usr/local" "./usr/local/bin" "./usr/local/bin/maknaed" \
                "./usr/local/bin/maknae-egress" \
                "./usr/local/bin/maknae-proxy" \
                "./usr/local/bin/maknae-agentd" \
                "./usr/local/lib" "./usr/local/lib/maknae" \
                "./usr/local/lib/maknae/FIPSDYLIB" \
                "./usr/local/share" "./usr/local/share/maknae" \
                "./usr/local/share/maknae/defaults" \
                "./usr/local/share/maknae/defaults/authz.yaml" \
                "./usr/local/share/maknae/defaults/bindings.yaml" \
                "./usr/local/share/maknae/defaults/maknae.yaml" \
                "./usr/local/share/maknae/defaults/sensitive.yaml" \
                "./usr/local/share/maknae/defaults/proxy.yaml" \
                "./usr/local/share/maknae/defaults/external.yaml" \
                "./usr/local/share/maknae/tools-homelab.yaml" \
                "./usr/local/share/maknae/grammars" \
                "./usr/local/share/maknae/grammars/gh.yaml" \
                "./usr/local/share/maknae/tools.d" \
                "./usr/local/share/maknae/tools.d/gh.yaml" | sort > "$x/want"
            lsbom -s "$bom" \
              | sed -e 's|^\.$||' -e 's|libaws_lc_fips_.*_crypto\.dylib|FIPSDYLIB|' \
              | grep -v '^$' | sort > "$x/got"
            if diff -u "$x/want" "$x/got" > "$x/d"; then
                ok "daemon payload is EXACTLY the expected path set"
            else
                fail "daemon payload differs from the expected set:"; sed 's/^/        /' "$x/d"
            fi
        else
            fail "no Bom in the expanded daemon component"
        fi
        local payload="$x/exp/maknae-daemon.pkg/Payload" staged=""
        if [ -f "$payload" ]; then
            mkdir -p "$x/pay"
            ( cd "$x/pay" && gzip -dc "$payload" | cpio -i --quiet ./usr/local/share/maknae/defaults/maknae.yaml ) 2>/dev/null
            staged="$x/pay/usr/local/share/maknae/defaults/maknae.yaml"
        fi
        if [ -f "$staged" ] \
            && [ "$(grep -c '^deployment:' "$staged")" -eq 1 ] \
            && [ "$(grep -c '^  mode: ' "$staged")" -eq 1 ] \
            && grep -q '^  mode: macos-host$' "$staged"; then
            ok "the packaged maknae.yaml carries one deployment.mode: macos-host"
        else
            fail "the packaged maknae.yaml does not carry exactly one deployment.mode: macos-host"
        fi
        local cbom="$x/exp/maknae-cli.pkg/Bom"
        if [ -f "$cbom" ]; then
            printf '%s\n' "./usr" "./usr/local" "./usr/local/bin" "./usr/local/bin/maknae" \
                | sort > "$x/wantc"
            lsbom -s "$cbom" | sed 's|^\.$||' | grep -v '^$' | sort > "$x/gotc"
            diff -u "$x/wantc" "$x/gotc" >/dev/null \
                && ok "cli payload is EXACTLY the expected path set" \
                || { fail "cli payload differs:"; diff -u "$x/wantc" "$x/gotc" | sed 's/^/        /'; }
        else
            fail "no Bom in the expanded cli component"
        fi
        rm -rf "$x"
    else
        fail "no package in dist/ — run build-pkg.sh <version> first"
    fi

    echo "== phase 1: $fails failure(s) =="
    [ "$fails" -eq 0 ]
}

phase2() {
    if [ "$(id -u)" -ne 0 ]; then
        cat >&2 <<'REFUSE'
REFUSED: phase 2 requires root.

This phase installs a package, creates service accounts, bootstraps a launchd
daemon and observes its exit status. None of that is observable unprivileged, and
reporting "ok" for checks that did not run is the exact ok-on-nothing failure this
suite exists to prevent.

Run:  sudo packaging/macos/smoke.sh phase2
REFUSE
        exit 2
    fi

    echo "== phase 2 (root) =="
    [ -n "$PKG" ] || { echo "no package in dist/" >&2; exit 2; }
    /usr/bin/python3 -V >/dev/null 2>&1 \
        || { echo "REFUSED: /usr/bin/python3 unavailable (install Command Line Tools); D1 cannot be attested." >&2; exit 2; }

    # BAK is a CONSTANT, not a `local`: bash pops the function frame BEFORE running
    # an EXIT trap, so a `local` is already gone when the trap fires — and under
    # `set -u` the trap body then dies on the unset expansion and restores nothing.
    # Measured on both an early `return` and SIGINT. What that would cost: a Ctrl-C
    # during either `sleep 3` leaves `audit.siem` injected in the live config, and
    # the daemon then fail-closes at exit 4 forever with no message saying why.
    restore() {
        [ -f /etc/maknae/maknae.yaml.smoke-bak ] \
            && mv -f /etc/maknae/maknae.yaml.smoke-bak /etc/maknae/maknae.yaml
        return 0
    }
    trap restore EXIT INT TERM

    installer -pkg "$PKG" -target / >/dev/null && ok "installer -pkg" \
        || { fail "installer -pkg"; return 1; }

    local R="/usr/local/var/db/maknae/install-receipt.plist"
    [ -f "$R" ] && ok "receipt written" || fail "receipt MISSING"
    for pair in "_maknae:MaknaeUID" "_maknae-egress:MaknaeEgressUID" "_maknae-proxy:MaknaeProxyUID"; do
        local n="${pair%%:*}" k="${pair#*:}" have want
        have="$(dscl . -read "/Users/$n" UniqueID 2>/dev/null | awk '{print $2}')"
        want="$(plutil -extract "$k" raw -o - "$R" 2>/dev/null)"
        [ -n "$have" ] && [ "$have" = "$want" ] \
            && ok "$n uid $have matches receipt" || fail "$n uid '$have' != receipt '$want'"
    done
    dscl . -read /Groups/maknae >/dev/null 2>&1 && ok "operator group exists" || fail "operator group MISSING"
    dscl . -read /Groups/maknae-agents >/dev/null 2>&1 && ok "agents group exists" || fail "agents group MISSING"

    # --- PROVENANCE LIFECYCLE: install -> upgrade -> REPLACEMENT -> uninstall --
    # PR #287 review, blocking findings 1 and 3. Two distinct failures, opposite in
    # direction, and both invisible on a first install:
    #   (1) an ordinary upgrade must NOT forget that we created these records, or
    #       uninstall orphans them forever;
    #   (2) stickiness must NOT survive a re-numbering, or an administrator's
    #       replacement account inherits our ownership claim and uninstall DELETES
    #       IT. Fix (1) naively introduces (2), which is why both are tested.
    # All FIVE flags are covered — two users and three groups — not just the users.
    local FLAGS="MaknaeUIDCreatedByUs MaknaeGIDCreatedByUs MaknaeEgressUIDCreatedByUs MaknaeEgressGIDCreatedByUs MaknaeAgentsGIDCreatedByUs"
    for k in $FLAGS; do
        [ "$(plutil -extract "$k" raw -o - "$R" 2>/dev/null)" = "true" ] \
            && ok "fresh install: $k = true" || fail "fresh install: $k is not true"
    done

    rm -f /usr/local/var/log/maknae/maknaed.err /usr/local/var/log/maknae-egress/maknae-egress.err
    touch /usr/local/var/log/maknae/maknaed.err
    ln -s /nonexistent /usr/local/var/log/maknae-egress/maknae-egress.err
    [ "$(stat -f '%HT %u' /usr/local/var/log/maknae/maknaed.err 2>/dev/null)" = "Regular File 0" ] \
        && [ -L /usr/local/var/log/maknae-egress/maknae-egress.err ] \
        && ok "planted a root-owned maknaed.err and a symlinked maknae-egress.err" \
        || fail "could not plant the .err fixtures, so the upgrade cleanup is untested"
    installer -pkg "$PKG" -target / >/dev/null && ok "upgrade install (2nd pass) succeeded" \
                                               || fail "upgrade install failed"
    for f in /usr/local/var/log/maknae/maknaed.err /usr/local/var/log/maknae-egress/maknae-egress.err; do
        [ ! -e "$f" ] && [ ! -L "$f" ] && ok "upgrade removed the planted $f" \
                      || fail "upgrade left the planted $f — launchd could not open it as the job user"
    done
    for k in $FLAGS; do
        [ "$(plutil -extract "$k" raw -o - "$R" 2>/dev/null)" = "true" ] \
            && ok "after ordinary upgrade: $k still true (provenance preserved)" \
            || fail "after ordinary upgrade: $k became false — uninstall would orphan the record"
    done
    dis2="$(launchctl print-disabled system 2>/dev/null)"
    case "$dis2" in
        *"\"$LABEL\" => disabled"*) ok "upgrade left the job disabled" ;;
        *) fail "the job is NOT disabled after an ordinary upgrade" ;;
    esac
    case "$dis2" in
        *'"io.maknae.maknae-egress" => disabled'*) ok "upgrade left the deputy job disabled" ;;
        *) fail "the deputy job is NOT disabled after an ordinary upgrade" ;;
    esac
    launchctl enable system/io.maknae.maknae-egress 2>/dev/null || :
    case "$(launchctl print-disabled system 2>/dev/null)" in
        *'"io.maknae.maknae-egress" => enabled'*) ok "the deputy job was enabled before the no-deputy upgrade" ;;
        *) fail "launchctl enable did not take — the no-deputy upgrade leg cannot prove its disable" ;;
    esac
    rm -f /Library/LaunchDaemons/io.maknae.maknae-egress.plist
    [ ! -e /Library/LaunchDaemons/io.maknae.maknae-egress.plist ] \
        && ok "the deputy plist is absent before the no-deputy upgrade" \
        || fail "the deputy plist is still present — the no-deputy upgrade leg is not exercised"
    installer -pkg "$PKG" -target / >/dev/null && ok "upgrade from a package without the deputy succeeded" \
                                               || fail "upgrade from a package without the deputy failed"
    [ -e /Library/LaunchDaemons/io.maknae.maknae-egress.plist ] \
        && ok "the no-deputy upgrade installed the deputy plist" \
        || fail "the no-deputy upgrade did not install the deputy plist"
    case "$(launchctl print-disabled system 2>/dev/null)" in
        *'"io.maknae.maknae-egress" => disabled'*) ok "upgrade from a package without the deputy disabled it" ;;
        *) fail "upgrade from a package without the deputy left it enabled — it would start unenrolled at boot" ;;
    esac

    # REPLACEMENT: delete the installer-created _maknae-egress and recreate it under
    # the same name with a DIFFERENT uid, exactly as an administrator might. The
    # upgrade must then DECLINE the ownership claim, and uninstall must leave the
    # replacement alone. 398 is deliberately outside the installer's 400-499 range.
    local repl_uid=398 egid
    egid="$(plutil -extract MaknaeEgressGID raw -o - "$R" 2>/dev/null)"
    dscl . -delete /Users/_maknae-egress 2>/dev/null || :
    dscl . -create /Users/_maknae-egress
    dscl . -create /Users/_maknae-egress UniqueID "$repl_uid"
    dscl . -create /Users/_maknae-egress PrimaryGroupID "$egid"
    dscl . -create /Users/_maknae-egress RealName "Administrator replacement"
    installer -pkg "$PKG" -target / >/dev/null && ok "upgrade over a replaced account succeeded" \
                                               || fail "upgrade over a replaced account failed"
    [ "$(plutil -extract MaknaeEgressUIDCreatedByUs raw -o - "$R" 2>/dev/null)" = "false" ] \
        && ok "REPLACEMENT: ownership claim DECLINED (flag false) — admin account is safe" \
        || fail "REPLACEMENT: flag stayed true — uninstall would delete the ADMIN's account"
    # The three untouched records must keep their claim; declining must be per-record.
    for k in MaknaeUIDCreatedByUs MaknaeGIDCreatedByUs MaknaeEgressGIDCreatedByUs MaknaeAgentsGIDCreatedByUs; do
        [ "$(plutil -extract "$k" raw -o - "$R" 2>/dev/null)" = "true" ] \
            && ok "REPLACEMENT: $k unaffected (still true)" \
            || fail "REPLACEMENT: $k was collaterally dropped — declining must be per-record"
    done

    check_mode() {
        local want="$1" path="$2" got
        got="$(stat -f '%Sp %Su %Sg' "$path" 2>/dev/null || echo MISSING)"
        [ "$got" = "$want" ] && ok "$path = $got" || fail "$path = $got (want $want)"
    }
    check_mode "drwxr-x--- root _maknae"    /etc/maknae
    check_mode "-rw-r----- root _maknae"    /etc/maknae/bindings.yaml
    check_mode "-rw-r----- root _maknae"    /etc/maknae/sensitive.yaml
    check_mode "drwxr-xr-x root wheel"      /etc/maknae-external
    check_mode "-rw-r--r-- root wheel"      /etc/maknae-external/external.yaml
    check_mode "drwx------ _maknae _maknae" /var/log/maknae
    [ "$(ls -led /var/log/maknae | wc -l)" -eq 1 ] \
        && ok "a reader-free install leaves no ACE on /var/log/maknae" \
        || fail "/var/log/maknae carries an ACE after a reader-free install"
    check_mode "drwxr-x--- _maknae maknae"  /usr/local/var/run/maknae
    check_mode "drwxr-x--- _maknae-egress _maknae" /usr/local/var/run/maknae-egress
    check_mode "drwxr-x--- _maknae _maknae-proxy" /usr/local/var/run/maknae-proxy
    check_mode "drwxr-x--- _maknae-proxy _maknae" /usr/local/var/run/maknae-proxy-control
    check_mode "drwxr-x--x _maknae _maknae" /usr/local/var/run/maknae-issue
    check_mode "drwxr-x--- _maknae-proxy _maknae-proxy" /usr/local/var/log/maknae-proxy
    check_mode "drwxr-x--- _maknae maknae-agents" /usr/local/var/run/maknae-agent
    check_mode "drwxr-x--- _maknae _maknae"  /usr/local/var/log/maknae
    check_mode "drwxr-x--- _maknae-egress _maknae-egress" /usr/local/var/log/maknae-egress

    # The INSTALLED binary must actually run — the property no build-host check can
    # establish, because cargo injects DYLD_* and the installer does not.
    /usr/local/bin/maknae --help >/dev/null 2>&1 \
        && ok "installed maknae starts (FIPS dylib resolved)" \
        || fail "installed maknae does NOT start — check otool -L /usr/local/bin/maknae"

    # Format verified on macOS 26.6.2: rows read  "com.apple.ftpd" => disabled
    local dis; dis="$(launchctl print-disabled system 2>/dev/null)"
    case "$dis" in
        *"\"$LABEL\" => disabled"*) ok "job is disabled by default" ;;
        *) fail "job is NOT disabled — boot would respawn-loop it" ;;
    esac
    case "$dis" in
        *'"io.maknae.maknae-egress" => disabled'*) ok "deputy job is disabled by default" ;;
        *) fail "deputy job is NOT disabled — boot would respawn-loop it" ;;
    esac
    case "$dis" in
        *'"io.maknae.policy-sync" => disabled'*) ok "policy-sync job is disabled by default" ;;
        *) fail "policy-sync job is NOT disabled — the opt-in would be on by default" ;;
    esac

    echo "  -- chflags: uappnd is set; probing whether sappnd is survivable --"
    local adir=/var/log/maknae afile=/var/log/maknae/audit.jsonl aown
    aown="$(stat -f '%u:%g' "$adir")"
    if ! { chown 0:0 "$adir" && chmod -N "$adir" && chmod 0700 "$adir" \
        && [ "$(stat -f '%u %g %Lp' "$adir")" = "0 0 700" ] && [ "$(ls -led "$adir" | wc -l)" -eq 1 ]; }; then
        fail "$adir could not be held as root 0700 with no ACL; sappnd probe skipped, $adir left root-owned"
    elif [ -L "$afile" ] || [ ! -f "$afile" ] || [ "$(stat -f %l "$afile")" != 1 ]; then
        fail "$afile is not a regular, single-link file; sappnd probe skipped, $adir left root-owned"
    else
        ls -lO "$afile"
        if chflags sappnd "$afile" 2>/dev/null; then
            echo "  NOTE: sappnd ACCEPTED at securelevel 0 — record in the contract"
            chflags nosappnd "$afile" 2>/dev/null \
                || echo "  NOTE: and it could NOT be cleared — sappnd is NOT upgrade-survivable"
        else
            echo "  NOTE: sappnd REFUSED — uappnd is the flag the contract must name"
        fi
        chown -h "$aown" "$adir"
    fi

    # --- fail-closed boot refusal -------------------------------------------
    # Insert `siem:` UNDER the existing top-level `audit:` key. Appending a second
    # `audit:` block would make a duplicate top-level mapping, and the daemon would
    # exit 1 on a parse error (or silently lose jsonl_path) — either way the exit-4
    # assertion would measure the wrong thing.
    cp /etc/maknae/maknae.yaml /etc/maknae/maknae.yaml.smoke-bak
    grep -q '^audit:' /etc/maknae/maknae.yaml && ok "maknae.yaml has one audit: block to extend" \
                                              || fail "no audit: key — the injection would create a duplicate"
    /usr/bin/sed -i '' '/^  jsonl_path:/a\
  siem: "udp://127.0.0.1:514"
' /etc/maknae/maknae.yaml
    [ "$(grep -c '^audit:' /etc/maknae/maknae.yaml)" -eq 1 ] \
        && ok "still exactly one top-level audit: key" || fail "duplicate audit: key created"

    launchctl enable "system/$LABEL" 2>/dev/null || :
    launchctl bootstrap system "/Library/LaunchDaemons/${LABEL}.plist" 2>/dev/null || :
    sleep 3
    local code
    code="$(launchctl print "system/${LABEL}" 2>/dev/null | awk '/last exit code/ {print $NF}')"
    [ "$code" = "4" ] && ok "fail-closed boot refusal: last exit code = 4" \
                      || fail "last exit code = ${code:-<none>} (want 4)"

    # #222's stated assumption, discharged. /usr/bin/log EXPLICITLY: zsh has a `log`
    # builtin that silently eats `log show` (#222's recorded measurement hazard).
    local ulog
    ulog="$(/usr/bin/log show --last 2m --predicate 'process == "maknaed"' --info 2>/dev/null)"
    case "$ulog" in
        *audit.offload*) ok "AU-3 record reached the unified log under launchd (#222 discharged)" ;;
        *) fail "no AU-3 record in the unified log — #222's assumption NOT discharged" ;;
    esac

    launchctl bootout "system/${LABEL}" 2>/dev/null || :
    restore; trap - EXIT INT TERM
    [ "$(stat -f %Su /usr/local/var/log/maknae/maknaed.err 2>/dev/null)" = "_maknae" ] \
        && ok "launchd opened /usr/local/var/log/maknae/maknaed.err as _maknae" || fail "/usr/local/var/log/maknae/maknaed.err is not owned by _maknae"

    launchctl enable system/io.maknae.maknae-egress 2>/dev/null || :
    launchctl bootstrap system /Library/LaunchDaemons/io.maknae.maknae-egress.plist 2>/dev/null || :
    sleep 3
    [ "$(stat -f %Su /usr/local/var/log/maknae-egress/maknae-egress.err 2>/dev/null)" = "_maknae-egress" ] \
        && ok "launchd opened /usr/local/var/log/maknae-egress/maknae-egress.err as _maknae-egress" || fail "/usr/local/var/log/maknae-egress/maknae-egress.err is not owned by _maknae-egress"
    launchctl bootout system/io.maknae.maknae-egress 2>/dev/null || :
    launchctl disable system/io.maknae.maknae-egress 2>/dev/null || :
    # Assert the PROPERTY, not a file comparison. `cmp -s ... || ok` printed ok on
    # BOTH paths — after a successful restore the backup is gone so cmp exits 2, and
    # after a FAILED restore the files differ so cmp exits 1. Nothing could fail it.
    grep -q '^  siem:' /etc/maknae/maknae.yaml \
        && fail "config NOT restored — siem: is still present" \
        || ok "config restored (no siem: key remains)"

    # --- D1's CENTRAL CLAIM, on the real tree -------------------------------
    # NOT via the daemon. maknaed cannot reach its bind site on an unenrolled host:
    # run.rs refuses a missing `principal` section with exit 3 (principal_from_section,
    # authz_boot_gate), and a Vault mint sits between that and the only bind call,
    # PlaneListener::bind. The shipped
    # skeleton deliberately has no `principal`, so an unenrolled daemon exits 3 and
    # NO socket is ever created — an assertion routed through the daemon could only
    # ever FAIL. Prove the property directly, as the daemon's own uid, applying
    # exactly what socket.rs:111/:119 apply.
    local mgid; mgid="$(dscl . -read /Groups/maknae PrimaryGroupID | awk '{print $2}')"
    (cd / && sudo -u _maknae /usr/bin/python3 - "$mgid") <<'PROBE'
import os, socket, sys
os.chdir("/usr/local/var/run/maknae")   # AF_UNIX paths cap at 104 bytes
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind("d1probe.sock"); s.listen(1)
os.chown("d1probe.sock", -1, int(sys.argv[1]))   # the socket.rs:111 call
os.chmod("d1probe.sock", 0o660)                  # the socket.rs:119 call
PROBE
    local sgot
    sgot="$(stat -f '%Sp %Su %Sg' /usr/local/var/run/maknae/d1probe.sock 2>/dev/null || echo ABSENT)"
    [ "$sgot" = "srw-rw---- _maknae maknae" ] \
        && ok "socket born+owned srw-rw---- _maknae:maknae as _maknae — D1 PROVEN" \
        || fail "probe socket = $sgot (want 'srw-rw---- _maknae maknae') — D1 UNPROVEN"
    rm -f /usr/local/var/run/maknae/d1probe.sock

    # Not proof that maknaed binds control.sock.
    local agid; agid="$(dscl . -read /Groups/maknae-agents PrimaryGroupID | awk '{print $2}')"
    (cd / && sudo -u _maknae /usr/bin/python3 - "$agid") <<'PROBE'
import os, socket, sys
os.chdir("/usr/local/var/run/maknae-agent")
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind("ctlprobe.sock"); s.listen(1)
os.chown("ctlprobe.sock", -1, int(sys.argv[1]))
os.chmod("ctlprobe.sock", 0o660)
PROBE
    sgot="$(stat -f '%Sp %Su %Sg' /usr/local/var/run/maknae-agent/ctlprobe.sock 2>/dev/null || echo ABSENT)"
    [ "$sgot" = "srw-rw---- _maknae maknae-agents" ] \
        && ok "agent runtime dir admits a srw-rw---- _maknae:maknae-agents socket born as _maknae (control.sock's mode)" \
        || fail "agent probe socket = $sgot (want 'srw-rw---- _maknae maknae-agents')"
    rm -f /usr/local/var/run/maknae-agent/ctlprobe.sock
    launchctl disable "system/$LABEL" 2>/dev/null || :

    # --- uninstall, asserted --------------------------------------------------
    # Planted: phase 2 never enrolls, so an absence check would pass on nothing.
    local svc app
    for svc in io.maknae.maknaed io.maknae.maknae-egress io.maknae.maknae-egress.identity-key io.maknae.maknae-proxy.identity-key io.maknae.maknaed.issuer io.maknae.maknae.root-ca-key io.maknae.maknae.client-issuer-key; do
        app="${svc#io.maknae.}"
        security add-generic-password -U -a secret-id -s "$svc" -T "/usr/local/bin/${app%%.*}" \
            -w smoke-sentinel /Library/Keychains/System.keychain \
            && ok "planted $svc keychain item" || fail "could not plant $svc keychain item"
    done
    security add-generic-password -U -a secret-id-2 -s io.maknae.maknae-egress -T /usr/local/bin/maknae-egress \
        -w smoke-sentinel /Library/Keychains/System.keychain \
        && ok "planted the seal key's second keychain item" || fail "could not plant the seal key's second keychain item"
    security add-generic-password -U -a secret-id-alternate -s io.maknae.maknaed -T /usr/local/bin/maknaed \
        -w smoke-sentinel /Library/Keychains/System.keychain \
        && ok "planted maknaed's second keychain item" || fail "could not plant maknaed's second keychain item"
    for svc in io.maknae.maknae-agentd io.maknae.maknae-agentd.identity-key; do
        security add-generic-password -U -a smoke-agent -s "$svc" -T /usr/local/bin/maknae-agentd \
            -w smoke-sentinel /Library/Keychains/System.keychain \
            && ok "planted $svc keychain item" || fail "could not plant $svc keychain item"
    done
    chmod -h +a "user:_maknae-egress allow list,search" /etc/maknae \
        && ok "planted the deputy's /etc/maknae ACE" || fail "could not plant the ACE"
    install -d -m 0755 "/Library/Application Support/Maknae/pki" \
        && install -m 0644 /dev/null "/Library/Application Support/Maknae/pki/seal.pub" \
        && ok "planted the published seal.pub" || fail "could not plant seal.pub"
    local agents_ours
    agents_ours="$(plutil -extract MaknaeAgentsGIDCreatedByUs raw -o - /usr/local/var/db/maknae/install-receipt.plist 2>/dev/null)"
    "$HERE/uninstall.sh" >/dev/null && ok "uninstall.sh ran" || fail "uninstall.sh failed"
    if dscl . -read /Groups/maknae-agents >/dev/null 2>&1; then
        [ "$agents_ours" != "true" ] && ok "agents group kept: the receipt does not record creating it"             || fail "agents group still present although the receipt records creating it"
    else
        [ "$agents_ours" = "true" ] && ok "agents group removed: the receipt records creating it"             || fail "agents group removed although the receipt does not record creating it"
    fi
    [ ! -e /usr/local/bin/maknaed ] && ok "binary removed" || fail "binary still present"
    [ ! -e "/Library/LaunchDaemons/${LABEL}.plist" ] && ok "plist removed" || fail "plist still present"
    [ ! -e /usr/local/lib/maknae ] && ok "FIPS dylib removed" || fail "FIPS dylib still present"
    local src
    for svc in io.maknae.maknaed io.maknae.maknae-egress io.maknae.maknae-egress.identity-key io.maknae.maknae-proxy.identity-key io.maknae.maknaed.issuer io.maknae.maknae.root-ca-key io.maknae.maknae.client-issuer-key; do
        src=0
        security find-generic-password -a secret-id -s "$svc" /Library/Keychains/System.keychain \
            >/dev/null 2>&1 || src=$?
        if [ ! -f /Library/Keychains/System.keychain ]; then
            fail "no System keychain file, so exit $src proves nothing about $svc"
        elif [ "$src" -eq 44 ]; then
            ok "$svc keychain item removed"
        else
            fail "$svc keychain item: find exited $src (want 44)"
        fi
    done
    src=0
    security find-generic-password -a secret-id-2 -s io.maknae.maknae-egress /Library/Keychains/System.keychain \
        >/dev/null 2>&1 || src=$?
    if [ ! -f /Library/Keychains/System.keychain ]; then
        fail "no System keychain file, so exit $src proves nothing about the seal key's second item"
    elif [ "$src" -eq 44 ]; then
        ok "the seal key's second keychain item removed"
    else
        fail "the seal key's second keychain item: find exited $src (want 44)"
    fi
    src=0
    security find-generic-password -a secret-id-alternate -s io.maknae.maknaed /Library/Keychains/System.keychain \
        >/dev/null 2>&1 || src=$?
    if [ ! -f /Library/Keychains/System.keychain ]; then
        fail "no System keychain file, so exit $src proves nothing about maknaed's second item"
    elif [ "$src" -eq 44 ]; then
        ok "maknaed's second keychain item removed"
    else
        fail "maknaed's second keychain item: find exited $src (want 44)"
    fi
    for svc in io.maknae.maknae-agentd io.maknae.maknae-agentd.identity-key; do
        src=0
        security find-generic-password -a smoke-agent -s "$svc" /Library/Keychains/System.keychain \
            >/dev/null 2>&1 || src=$?
        if [ ! -f /Library/Keychains/System.keychain ]; then
            fail "no System keychain file, so exit $src proves nothing about $svc"
        elif [ "$src" -eq 44 ]; then
            ok "$svc keychain item removed"
        else
            fail "$svc keychain item: find exited $src (want 44)"
        fi
    done
    [ -d /etc/maknae ] && ok "config RETAINED (correct)" || fail "uninstall removed /etc/maknae"
    [ -f /etc/maknae-external/external.yaml ] && ok "TLS settings RETAINED (correct)" \
        || fail "uninstall removed /etc/maknae-external/external.yaml"
    local led lrc=0
    led="$(ls -led /etc/maknae 2>/dev/null)" || lrc=$?
    if [ "$lrc" -ne 0 ]; then
        fail "ls -led /etc/maknae exited $lrc; the deputy's ACE cannot be checked"
    else
        case "$led" in
            *_maknae-egress*) fail "the deputy's ACE is still on /etc/maknae" ;;
            *) ok "the deputy's ACE is gone from /etc/maknae" ;;
        esac
    fi
    local gone
    for gone in /usr/local/bin/maknae-egress /usr/local/bin/maknae-proxy /usr/local/bin/maknae-agentd /Library/LaunchDaemons/io.maknae.maknae-egress.plist /Library/LaunchDaemons/io.maknae.maknae-proxy.plist \
                /usr/local/var/run/maknae-proxy /usr/local/var/run/maknae-proxy-control /usr/local/var/log/maknae-proxy \
                /Library/LaunchDaemons/io.maknae.policy-sync.plist /Library/Logs/maknae-policy-sync.log \
                /Library/LaunchDaemons/io.maknae.first-start.plist /Library/Logs/maknae-first-start.log /usr/local/var/run/maknae-issue \
                /usr/local/var/run/maknae-egress /usr/local/var/log/maknae-egress \
                /usr/local/var/run/maknae /usr/local/var/log/maknae /usr/local/var/run/maknae-agent \
                "/Library/Application Support/Maknae/pki"; do
        [ ! -e "$gone" ] && ok "removed $gone" || fail "still present: $gone"
    done
    local dis3; dis3="$(launchctl print-disabled system 2>/dev/null)"
    for svc in "$LABEL" io.maknae.maknae-egress io.maknae.policy-sync; do
        case "$dis3" in
            *"\"$svc\" => disabled"*) fail "$svc left disabled in the launchd database" ;;
            *) ok "$svc has no stale disable" ;;
        esac
    done
    # The administrator's replacement must SURVIVE uninstall — that is the whole
    # point of declining the ownership claim above.
    if dscl . -read /Users/_maknae-egress >/dev/null 2>&1; then
        ok "REPLACEMENT: admin-created _maknae-egress survived uninstall (correct)"
        dscl . -delete /Users/_maknae-egress 2>/dev/null || :   # test cleanup
    else
        fail "REPLACEMENT: uninstall DELETED the administrator's account"
    fi
    [ -d /var/log/maknae ] && ok "audit trail RETAINED (correct)" || fail "audit trail was destroyed"

    echo "== phase 2: $fails failure(s) =="
    [ "$fails" -eq 0 ]
}

case "${1:-}" in
    phase1) phase1 ;;
    phase2) phase2 ;;
    *) echo "usage: $0 phase1|phase2" >&2; exit 2 ;;
esac
