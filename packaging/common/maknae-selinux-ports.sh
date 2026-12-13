#!/bin/bash
# Label the operator's Vault TCP port with maknae_vault_port_t so maknaed_t may
# name_connect to it under SELinux enforcement. Without this the daemon's
# connect to Vault is denied and it cannot AppRole-auth.
#
# With `proxy` as the third argument it labels a maknae-proxy listen port with
# maknae_proxy_port_t instead, so maknae_proxy_t may name_bind to it; with
# `relay`, the launch relay's port with maknae_relay_port_t.
#
#   maknae-selinux-ports.sh add    <port> [vault|proxy|relay]   (default 8200, vault)
#   maknae-selinux-ports.sh remove <port> [vault|proxy|relay]
set -euo pipefail
action="${1:-add}"
port="${2:-8200}"
case "${3:-vault}" in
    vault) type=maknae_vault_port_t ;;
    proxy) type=maknae_proxy_port_t ;;
    relay) type=maknae_relay_port_t ;;
    *) echo "usage: $0 {add|remove} <port> [vault|proxy|relay]" >&2; exit 2 ;;
esac
command -v semanage >/dev/null || {
    echo "semanage not found (install policycoreutils-python-utils)" >&2
    exit 1
}
ours() {
    semanage port -l -C | awk -v p="$port" -v ty="$type" '$1==ty && $2=="tcp" { for (i = 3; i <= NF; i++) { t = $i; sub(",", "", t); if (t == p) f = 1 } } END { exit !f }'
}
case "$action" in
    add)
        # Try to add; if the port is already defined, only MODIFY it when it is
        # unlabeled-by-us — never clobber a foreign policy's label on that port
        # (e.g. a base type on 443). `semanage port -m` keys on (proto,port) and
        # ignores the current -t, so an unconditional -m would reassign it.
        if semanage port -a -t "$type" -p tcp "$port" 2>/dev/null; then
            :
        elif ours; then
            :  # already ours — idempotent no-op
        else
            owner=$(semanage port -l | awk -v p="$port" '$2=="tcp" { n=split($3,a,", "); for(i=1;i<=n;i++) if(a[i]==p) print $1 }' | head -1)
            echo "ERROR: tcp/$port is already labeled '${owner:-unknown}', not $type." >&2
            echo "       Refusing to reassign a foreign label. Choose an unlabeled port." >&2
            exit 3
        fi
        ;;
    remove)
        # is-ours guard: `semanage port -d` keys on (proto,port) and ignores -t,
        # so only delete if the label is actually $type — never
        # clobber a foreign local customization on the same port.
        if ours; then
            semanage port -d -t "$type" -p tcp "$port"
        else
            echo "port $port not labeled $type; leaving untouched" >&2
        fi
        ;;
    *)
        echo "usage: $0 {add|remove} <port>" >&2
        exit 2
        ;;
esac
