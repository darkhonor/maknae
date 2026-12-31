#!/bin/bash
# Remove a macOS Maknae install. macOS has no native pkg uninstall, so this ships as
# part of the product.
#
# RETAINS /var/log/maknae, /etc/maknae and the kernel graph store
# (/usr/local/var/db/maknae/state). The audit trail is not the installer's to
# destroy — an uninstall that erases it erases the evidence of everything that ran.
# The enrollment is NOT reusable: the plane System-keychain items, the host's CA keys,
# the published CA certificates and seal.pub are deleted, so a reinstall makes a new CA and
# needs `sudo maknae enroll`; so is every agent's job and SecretID item, so each agent
# needs `sudo maknae enroll agent`. The graph key's
# item (io.maknae.maknaed.graph) is RETAINED with the store: without it the store
# cannot be decrypted, and enroll never replaces an existing graph key.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "must run as root (sudo)" >&2; exit 1; }

RECEIPT="/usr/local/var/db/maknae/install-receipt.plist"

print_rc() { local rc=0; launchctl print "system/$1" >/dev/null 2>&1 || rc=$?; echo "$rc"; }

# Every per-agent job `maknae enroll agent` wrote, and any launchd still holds.
agent_labels() {
    local f l services
    services="$(launchctl print system)" || return 1
    {
        for f in "$1"/io.maknae.maknae-agentd.*.plist; do
            [ -e "$f" ] || continue
            f="${f##*/}"
            echo "${f%.plist}"
        done
        awk 'NF == 3 { print $3 }' <<<"$services"
    } | while IFS= read -r l; do
        if [[ $l =~ ^io\.maknae\.maknae-agentd\.[a-z0-9_][a-z0-9._-]*$ ]]; then echo "$l"; fi
    done | sort -u
}
AGENT_LABELS="$(agent_labels /Library/LaunchDaemons)" || {
    echo "maknae: cannot list launchd's system services — refusing to uninstall" >&2
    exit 1
}

launchctl bootout system/io.maknae.first-start 2>/dev/null || :
rm -f /Library/LaunchDaemons/io.maknae.first-start.plist

# Agents first: each revokes its login through a live kernel and Vault.
for LABEL in $AGENT_LABELS io.maknae.policy-sync io.maknae.maknaed io.maknae.maknae-egress io.maknae.maknae-proxy; do
    rc="$(print_rc "$LABEL")"
    case "$rc" in
        113) continue ;;
        0) : ;;
        *) echo "maknae: cannot tell whether $LABEL is loaded (launchctl print exit $rc) — refusing to uninstall" >&2
           exit 1 ;;
    esac
    launchctl bootout "system/${LABEL}" || :
    polls=10
    case "$LABEL" in io.maknae.maknae-agentd.*) polls=282 ;; esac
    for _ in $(seq "$polls"); do
        sleep 0.5
        rc="$(print_rc "$LABEL")"
        [ "$rc" != 113 ] || break
    done
    [ "$rc" = 113 ] || {
        echo "maknae: $LABEL is still loaded after bootout (launchctl print exit $rc) — refusing to uninstall" >&2
        exit 1
    }
done

# Clear our own `launchctl disable` so the external disabled database is not left
# holding an entry for a label we removed — it survives reboots and would silently
# suppress a later reinstall.
for LABEL in $AGENT_LABELS io.maknae.policy-sync io.maknae.maknaed io.maknae.maknae-egress io.maknae.maknae-proxy; do
    launchctl enable "system/${LABEL}" 2>/dev/null || :
    rm -f "/Library/LaunchDaemons/${LABEL}.plist"
done

rm -f /usr/local/bin/maknaed /usr/local/bin/maknae /usr/local/bin/maknae-egress /usr/local/bin/maknae-proxy /usr/local/bin/maknae-agentd
rm -rf /usr/local/var/run/maknae /usr/local/var/log/maknae /usr/local/share/maknae
rm -rf /usr/local/var/run/maknae-egress /usr/local/var/log/maknae-egress
rm -rf /usr/local/var/run/maknae-proxy /usr/local/var/run/maknae-proxy-control /usr/local/var/log/maknae-proxy
rm -rf /usr/local/var/run/maknae-agent /usr/local/var/log/maknae-agent
rm -rf /usr/local/var/run/maknae-issue
rm -f /Library/Logs/maknae-policy-sync.log /Library/Logs/maknae-first-start.log
rm -rf /usr/local/lib/maknae

# Before the accounts go: the ACEs name _maknae-egress and _maknae-proxy and must still resolve.
chmod -h -a "user:_maknae-egress allow list,search" /etc/maknae 2>/dev/null || :
chmod -h -a "user:_maknae-proxy allow list,search" /etc/maknae 2>/dev/null || :
ace_left=false
if [ -e /etc/maknae ]; then
    if ! led="$(ls -led /etc/maknae)"; then
        ace_left=true
    elif grep -Eqx ' *[0-9]+: user:_maknae-egress allow list,search' <<<"$led"; then
        ace_left=true
    elif grep -Eqx ' *[0-9]+: user:_maknae-proxy allow list,search' <<<"$led"; then
        ace_left=true
    elif grep -Eq '^ *[0-9]+: user:[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12} ' <<<"$led"; then
        ace_left=true
    fi
fi

kc_left=""
for s in io.maknae.maknaed io.maknae.maknae-egress io.maknae.maknae-egress.identity-key io.maknae.maknae-proxy.identity-key io.maknae.maknaed.issuer io.maknae.maknae.root-ca-key io.maknae.maknae.client-issuer-key; do
    rc=0
    security delete-generic-password -a secret-id -s "$s" /Library/Keychains/System.keychain >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 44 ] || [ -f /Library/Keychains/System.keychain ] || rc="44, no System keychain file"
    case "$rc" in
        0|44) : ;;
        *) echo "WARNING: could not delete the $s keychain item (exit $rc)" >&2
           kc_left="$kc_left $s" ;;
    esac
done
rc=0
security delete-generic-password -a secret-id-2 -s io.maknae.maknae-egress /Library/Keychains/System.keychain >/dev/null 2>&1 || rc=$?
[ "$rc" -ne 44 ] || [ -f /Library/Keychains/System.keychain ] || rc="44, no System keychain file"
case "$rc" in
    0|44) : ;;
    *) echo "WARNING: could not delete the io.maknae.maknae-egress secret-id-2 keychain item (exit $rc)" >&2
       kc_left="$kc_left io.maknae.maknae-egress(secret-id-2)" ;;
esac
rc=0
security delete-generic-password -a secret-id-alternate -s io.maknae.maknaed /Library/Keychains/System.keychain >/dev/null 2>&1 || rc=$?
[ "$rc" -ne 44 ] || [ -f /Library/Keychains/System.keychain ] || rc="44, no System keychain file"
case "$rc" in
    0|44) : ;;
    *) echo "WARNING: could not delete the io.maknae.maknaed secret-id-alternate keychain item (exit $rc)" >&2
       kc_left="$kc_left io.maknae.maknaed(secret-id-alternate)" ;;
esac

# One item per agent under each service; each delete removes the first match.
delete_agent_items() {
    local rc=0
    for _ in $(seq 1000); do
        rc=0
        security delete-generic-password -s "$1" "$2" >/dev/null 2>&1 || rc=$?
        [ "$rc" -eq 0 ] || break
    done
    [ "$rc" -eq 44 ] && [ -f "$2" ]
}
for s in io.maknae.maknae-agentd io.maknae.maknae-agentd.identity-key; do
    delete_agent_items "$s" /Library/Keychains/System.keychain || kc_left="$kc_left $s"
done

PKI_DIR="/Library/Application Support/Maknae/pki"
rm -f "$PKI_DIR/seal.pub" "$PKI_DIR/maknae-root-ca.crt" "$PKI_DIR/maknae-int-ca.crt" "$PKI_DIR/maknae-client-ca.crt" 2>/dev/null || :
rmdir "$PKI_DIR" "${PKI_DIR%/pki}" 2>/dev/null || :
pki_left=false
[ ! -e "$PKI_DIR" ] || pki_left=true

# --- accounts: only the ones WE created ------------------------------------
# TWO conditions, not one. An id match alone is NOT proof the account is ours:
# preinstall's ensure_* returns the EXISTING id when the record was already present,
# so the receipt would record an id merely OBSERVED and the id would match — and we
# would delete a pre-existing `_maknae` this installer never created. The
# CreatedByUs booleans are the actual record of what we allocated.
receipt_val() { plutil -extract "$1" raw -o - "$RECEIPT" 2>/dev/null; }
if [ -f "$RECEIPT" ]; then
    for quad in "_maknae:MaknaeUID:MaknaeGID:Maknae" \
                "_maknae-egress:MaknaeEgressUID:MaknaeEgressGID:MaknaeEgress" \
                "_maknae-proxy:MaknaeProxyUID:MaknaeProxyGID:MaknaeProxy"; do
        name="${quad%%:*}"; r="${quad#*:}"; ukey="${r%%:*}"; r="${r#*:}"
        gkey="${r%%:*}"; pfx="${r#*:}"
        # `plutil -extract <missing-key>` exits 1. Without these fallbacks a receipt
        # from an older build would abort under `set -e` AFTER the plist, binaries
        # and /usr/local/share were removed but BEFORE accounts and pkgutil
        # --forget. Half-torn-down is worse than either end state.
        want_u="$(receipt_val "$ukey" || true)";  want_g="$(receipt_val "$gkey" || true)"
        mine_u="$(receipt_val "${pfx}UIDCreatedByUs" || echo false)"
        mine_g="$(receipt_val "${pfx}GIDCreatedByUs" || echo false)"
        have_u="$(dscl . -read "/Users/$name" UniqueID 2>/dev/null | awk '{print $2}')" || true
        have_g="$(dscl . -read "/Groups/$name" PrimaryGroupID 2>/dev/null | awk '{print $2}')" || true
        if [ "$mine_u" != "true" ]; then
            echo "KEEP: /Users/$name pre-existed this install — not ours to delete" >&2
        elif [ -n "${have_u:-}" ] && [ "$have_u" = "$want_u" ]; then
            dscl . -delete "/Users/$name" || :
        elif [ -n "${have_u:-}" ]; then
            echo "KEEP: /Users/$name has uid $have_u, receipt says $want_u — re-numbered, leaving it" >&2
        fi
        if [ "$mine_g" != "true" ]; then
            echo "KEEP: /Groups/$name pre-existed this install — not ours to delete" >&2
        elif [ -n "${have_g:-}" ] && [ "$have_g" = "$want_g" ]; then
            dscl . -delete "/Groups/$name" || :
        elif [ -n "${have_g:-}" ]; then
            echo "KEEP: /Groups/$name has gid $have_g, receipt says $want_g — re-numbered, leaving it" >&2
        fi
    done
    want_g="$(receipt_val MaknaeAgentsGID || true)"
    mine_g="$(receipt_val MaknaeAgentsGIDCreatedByUs || echo false)"
    have_g="$(dscl . -read /Groups/maknae-agents PrimaryGroupID 2>/dev/null | awk '{print $2}')" || true
    if [ "$mine_g" != "true" ]; then
        echo "KEEP: /Groups/maknae-agents pre-existed this install — not ours to delete" >&2
    elif [ -n "${have_g:-}" ] && [ "$have_g" = "$want_g" ]; then
        dscl . -delete /Groups/maknae-agents || :
    elif [ -n "${have_g:-}" ]; then
        echo "KEEP: /Groups/maknae-agents has gid $have_g, receipt says $want_g — re-numbered, leaving it" >&2
    fi
    # The `maknae` OPERATOR group is deliberately left alone: an operator may have
    # been added to it by hand and other tooling may rely on it.
    rm -f "$RECEIPT"; rmdir /usr/local/var/db/maknae 2>/dev/null || :
else
    echo "WARNING: no receipt at $RECEIPT — accounts NOT removed (cannot prove they are ours)." >&2
fi

for pkgid in io.maknae.daemon io.maknae.cli; do
    pkgutil --pkgs | grep -qx "$pkgid" && pkgutil --forget "$pkgid" || :
done

# Clear append-only so the operator CAN remove the trail if they choose to. The
# directory stays root-held: its account may be gone, and root acts on its entry.
AUDIT=/var/log/maknae/audit.jsonl
audit_left=false
if [ -d /var/log/maknae ] && [ ! -L /var/log/maknae ]; then
    if ! { chown 0:0 /var/log/maknae && chmod -N /var/log/maknae && chmod 0700 /var/log/maknae \
        && [ "$(stat -f '%u %g %Lp' /var/log/maknae)" = "0 0 700" ] \
        && [ "$(ls -led /var/log/maknae | wc -l)" -eq 1 ]; }; then
        audit_left=true
    elif [ -f "$AUDIT" ] && [ ! -L "$AUDIT" ] && [ "$(stat -f %l "$AUDIT")" = 1 ]; then
        chflags nouappnd "$AUDIT" 2>/dev/null || :
    elif [ -e "$AUDIT" ] || [ -L "$AUDIT" ]; then
        echo "WARNING: $AUDIT is not a regular, single-link file; append-only not cleared." >&2
    fi
fi

echo "DELETED: the host's CA keys and the published CA certificates; a reinstall makes a new CA, and every enrollment must be redone."
echo "RETAINED: /var/log/maknae, /etc/maknae and /etc/maknae-external; remove by hand for a full teardown."
echo "NOT REVOKED: each SecretID enroll minted stays valid in Vault until destroyed there; destroy the accessors recorded in /etc/maknae/private/*enroll-state.yaml (vault write auth/<mount>/role/<role>/secret-id-accessor/destroy secret_id_accessor=<accessor>)."
echo "RETAINED: the kernel graph state, conversation store, task store and board store at /usr/local/var/db/maknae/state and the graph key, System-keychain item io.maknae.maknaed.graph; remove both by hand for a full teardown."
[ "$ace_left" = false ] || echo "FAILED: /etc/maknae still carries, or could not be read back for, the deputy's ACE or an orphaned user:<UUID> ACE" >&2
[ -z "$kc_left" ] || echo "FAILED: System-keychain item(s) remain:$kc_left" >&2
[ "$pki_left" = false ] || echo "FAILED: $PKI_DIR remains" >&2
[ "$audit_left" = false ] || echo "FAILED: /var/log/maknae could not be held as root 0700 with no ACL; append-only not cleared" >&2
if [ -n "$kc_left" ] || [ "$ace_left" != false ] || [ "$pki_left" != false ] || [ "$audit_left" != false ]; then
    exit 1
fi
echo "Removed."
