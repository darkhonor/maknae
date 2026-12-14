#!/usr/bin/env bash
# Drives label_vault_port from the rendered RPM %post (#839) with a stub
# `maknae vault-port` and a recording port helper over one case table; then
# proves the table fails a copy whose port check is removed.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../../.." && pwd)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/maknae-vault-port.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT INT TERM

pass_n=0; fail_n=0
ok()  { printf 'fixture-ok: %s\n' "$1"; pass_n=$((pass_n+1)); }
bad() { printf 'FIXTURE-FAIL: %s\n' "$1"; fail_n=$((fail_n+1)); }

extract() {
  awk '/^label_vault_port\(\) \{$/ {on=1} on {print} on && /^}$/ {exit}' "$1"
}
render_rpm() {
  sed -e 's/%%/%/g' -e 's#%{_bindir}#/usr/bin#g' -e 's#%{_libexecdir}#/usr/libexec#g'
}

printf '#!/bin/sh\nprintf "%%s" "$MK_OUT"\nexit "$MK_RC"\n' >"$scratch/maknae"
printf '#!/bin/sh\necho "$*" >>"$LABELED"\nexit "$MK_LABEL"\n' >"$scratch/ports"
chmod 0755 "$scratch/maknae" "$scratch/ports"

# $1=function $2=vault-port stdout $3=its exit $4=helper exit $5=timeout exit (0 = none)
run_case() {
  local fn="${1//\/usr\/bin\/maknae/$scratch/maknae}"
  fn="${fn//\/usr\/libexec\/maknae\/maknae-selinux-ports.sh/$scratch/ports}"
  rm -f "$scratch/labeled" "$scratch/err"
  MK_OUT="$2" MK_RC="$3" MK_LABEL="$4" MK_TIMEOUT="$5" LABELED="$scratch/labeled" \
    sh -c "
      timeout() { [ \"\$MK_TIMEOUT\" = 0 ] || return \"\$MK_TIMEOUT\"; shift; \"\$@\"; }
      $fn
      export MK_OUT MK_RC MK_LABEL LABELED
      label_vault_port
    " 2>"$scratch/err"
}

table() {
  local l="$1" fn="$2" rc
  for port in 8200 8201 443 65535; do
    rc=0; run_case "$fn" "$port" 0 0 0 || rc=$?
    [ "$rc" -eq 0 ] && [ "$(cat "$scratch/labeled" 2>/dev/null)" = "add $port vault" ] && [ ! -s "$scratch/err" ] \
      && ok "$l: $port is labeled vault" || bad "$l: $port -> rc=$rc labeled='$(cat "$scratch/labeled" 2>/dev/null)'"
  done
  for out in '' '82a0' '-1' '8200 x' '$(id)' ' 8200' 'add'; do
    rc=0; run_case "$fn" "$out" 0 0 0 || rc=$?
    [ "$rc" -eq 0 ] && [ ! -e "$scratch/labeled" ] && grep -q 'vault.addr could not be read' "$scratch/err" \
      && ok "$l: $(printf '%q' "$out") labels nothing and says so" || bad "$l: $(printf '%q' "$out") -> rc=$rc labeled='$(cat "$scratch/labeled" 2>/dev/null)'"
  done
  rc=0; run_case "$fn" 8200 1 0 0 || rc=$?
  [ "$rc" -eq 0 ] && [ ! -e "$scratch/labeled" ] && grep -q 'exit 1' "$scratch/err" \
    && ok "$l: a failed vault-port labels nothing and never fails %post" || bad "$l: vault-port exit 1 -> rc=$rc"
  rc=0; run_case "$fn" 8200 0 0 124 || rc=$?
  [ "$rc" -eq 0 ] && [ ! -e "$scratch/labeled" ] && grep -q 'exit 124' "$scratch/err" \
    && ok "$l: a vault-port that times out labels nothing" || bad "$l: timeout -> rc=$rc"
  rc=0; run_case "$fn" 8200 0 3 0 || rc=$?
  [ "$rc" -eq 0 ] && grep -q 'tcp/8200 is not labeled maknae_vault_port_t (exit 3)' "$scratch/err" \
    && ok "$l: a foreign label warns and never fails %post" || bad "$l: helper exit 3 -> rc=$rc"
}

rpm="$(extract "$repo/packaging/rpm/maknae.spec" | render_rpm)"
[ -n "$rpm" ] || { echo "ABORT: no label_vault_port found in the spec" >&2; exit 1; }
grep -q 'timeout 60 /usr/bin/maknae vault-port' <<<"$rpm" || bad "rpm: vault-port is not bounded"
grep -qx 'label_vault_port' "$repo/packaging/rpm/maknae.spec" && ok "rpm: %post calls label_vault_port" \
  || bad "rpm: %post never calls label_vault_port"

table rpm "$rpm"

unchecked="$(sed 's/0:|0:\*\[!0-9\]\*|\[!0\]\*)/[!0]*)/' <<<"$rpm")"
[ "$unchecked" != "$rpm" ] || { echo "ABORT: the port check was not found to remove" >&2; exit 1; }
before=$fail_n; passed=$pass_n
table rpm-unchecked "$unchecked" >/dev/null
if [ "$fail_n" -gt "$before" ]; then
  fail_n=$before; pass_n=$passed; ok "the table fails a %post whose port check is removed"
else
  bad "the table passed a %post whose port check is removed"
fi

echo "vault-port-label: $pass_n ok, $fail_n failed"
[ "$fail_n" -eq 0 ]
