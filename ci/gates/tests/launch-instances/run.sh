#!/usr/bin/env bash
# The launch package stops every maknae-launch@ instance on erase and aborts while one still
# runs (#809): the rendered RPM %preun -n maknae-launch and the DEB prerm, over a stub systemctl.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../../.." && pwd)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/maknae-launch-instances.XXXXXXXX")"
trap 'rm -rf -- "${scratch:?}"' EXIT INT TERM

pass_n=0; fail_n=0
ok()  { printf 'fixture-ok: %s\n' "$1"; pass_n=$((pass_n+1)); }
bad() { printf 'FIXTURE-FAIL: %s\n' "$1"; fail_n=$((fail_n+1)); }

mkdir "$scratch/bin"
# SC_FAIL lists the argument strings that fail, as a|b. list-units prints SC_LEFT.
cat >"$scratch/bin/systemctl" <<'STUB'
#!/bin/sh
echo "systemctl $*" >>"$CALLS"
case "|${SC_FAIL:-}|" in *"|$*|"*) echo "stub systemctl: $* failed" >&2; exit 1 ;; esac
[ "$1" != list-units ] || printf '%b' "${SC_LEFT:-}"
exit 0
STUB
chmod 0755 "$scratch/bin/systemctl"

rpm_preun() { # $1=spec: %preun -n maknae-launch, rendered
  awk '$0 == "%preun -n maknae-launch" {on=1; next}
       on && /^%(package|description|pre|post|preun|postun|pretrans|posttrans|files|changelog)([ \t]|$)/ {exit}
       on {print}' "$1" | sed 's/%%/%/g'
}

# $1=script text $2..=its arguments
run() {
  local body="$1"; shift
  : >"$scratch/calls"
  CALLS="$scratch/calls" PATH="$scratch/bin:$PATH" bash -c "$body" _ "$@" >/dev/null 2>"$scratch/err"
}
calls() { tr '\n' ';' <"$scratch/calls"; }
err() { tr '\n' ' ' <"$scratch/err"; }
stopped() { grep -qxF "systemctl stop maknae-launch@*.service" "$scratch/calls"; }

left=$'maknae-launch@1000.service loaded deactivating stop-sigterm Maknae launch helper for uid 1000\n'
list='list-units --plain --no-legend --state=active,activating,deactivating,reloading maknae-launch@*.service'

table() { # $1=label $2=erase script text $3=its erase argument $4=its upgrade argument
  local l="$1" s="$2" erase="$3" upgrade="$4" rc
  rc=0; run "$s" "$erase" || rc=$?
  [ -n "$s" ] && [ "$rc" -eq 0 ] && stopped && grep -qxF "systemctl $list" "$scratch/calls" \
    && ok "$l: erase stops every maknae-launch@ instance and checks none is left" \
    || bad "$l: erase -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; SC_FAIL='stop maknae-launch@*.service' run "$s" "$erase" || rc=$?
  [ "$rc" -ne 0 ] && grep -q 'did not stop' "$scratch/err" \
    && ok "$l: a failed stop aborts the erase" \
    || bad "$l: failed stop -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; SC_LEFT="$left" run "$s" "$erase" || rc=$?
  [ "$rc" -ne 0 ] && grep -q 'maknae-launch@1000.service' "$scratch/err" \
    && ok "$l: an instance still running aborts the erase and is named" \
    || bad "$l: instance left -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; SC_FAIL="$list" run "$s" "$erase" || rc=$?
  [ "$rc" -ne 0 ] && grep -q 'did not stop' "$scratch/err" \
    && ok "$l: a listing that cannot answer aborts the erase" \
    || bad "$l: failed listing -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; run "$s" "$upgrade" || rc=$?
  [ "$rc" -eq 0 ] && [ ! -s "$scratch/calls" ] \
    && ok "$l: an upgrade stops nothing" \
    || bad "$l: upgrade -> rc=$rc calls='$(calls)'"
}

both() { # $1=label $2=spec $3=prerm
  table "$1 rpm" "$(rpm_preun "$2")" 0 1
  table "$1 deb" "$(cat "$3")" remove upgrade
}

spec="$repo/packaging/rpm/maknae.spec"
prerm="$repo/packaging/launch/deb/prerm"
both shipped "$spec" "$prerm"
[ "$fail_n" -eq 0 ] || { echo "FAIL: launch-instances: $fail_n case(s) failed"; exit 1; }
cases=$pass_n

mutant() { # $1=label $2=sed expression applied to both scripts $3=the case its failure must name
  local out
  sed "$2" "$spec" >"$scratch/m.spec"; sed "$2" "$prerm" >"$scratch/m.prerm"
  cmp -s "$scratch/m.spec" "$spec" && cmp -s "$scratch/m.prerm" "$prerm" \
    && { echo "FAIL: launch-instances: mutant $1 changed nothing"; exit 1; }
  out="$(both "mutant-$1" "$scratch/m.spec" "$scratch/m.prerm")"
  printf '%s\n' "$out" | grep -q "^FIXTURE-FAIL: mutant-$1 rpm: $3" && printf '%s\n' "$out" | grep -q "^FIXTURE-FAIL: mutant-$1 deb: $3" \
    && echo "mutant-ok: $1 fails '$3'" \
    || { echo "FAIL: launch-instances: mutant $1 did not fail '$3' in both packages"; exit 1; }
  muts=$((muts+1))
}
muts=0
mutant no-stop '/systemctl stop .maknae-launch@\*\.service./d' 'erase ->'
mutant swallowed-stop "s/systemctl stop 'maknae-launch@\*\.service' || rc=1/systemctl stop 'maknae-launch@*.service' || :/" 'failed stop'
mutant no-left-check 's/\[ -n "\$left" \]/false/' 'instance left'
mutant swallowed-listing 's/reloading .maknae-launch@\*\.service.)" || rc=1/reloading '"'"'maknae-launch@*.service'"'"')" || :/' 'failed listing'

echo "PASS: launch-instances: $cases cases, and $muts mutants each fail their own case"
