#!/usr/bin/env bash
# The launch package masks the helper template on erase, aborts when the mask does not reach it,
# and only then stops every helper; it aborts while one still runs (lifting the mask), lifts the
# mask once the payload is gone, restarts every running helper onto the new binary on upgrade, and a DEB purge removes the helpers' state (#809):
# the rendered RPM %preun and %postun -n maknae-launch, and the DEB prerm, postinst and postrm,
# over stub systemctl, semanage, semodule and selinuxenabled.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../../.." && pwd)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/maknae-launch-instances.XXXXXXXX")"
trap 'rm -rf -- "${scratch:?}"' EXIT INT TERM

pass_n=0; fail_n=0
ok()  { printf 'fixture-ok: %s\n' "$1"; pass_n=$((pass_n+1)); }
bad() { printf 'FIXTURE-FAIL: %s\n' "$1"; fail_n=$((fail_n+1)); }

mkdir "$scratch/bin"
# SC_FAIL lists the argument strings that fail, as a|b. list-units prints SC_LEFT; show prints
# SC_LOADSTATE (masked when unset).
cat >"$scratch/bin/systemctl" <<'STUB'
#!/bin/sh
echo "systemctl $*" >>"$CALLS"
case "|${SC_FAIL:-}|" in *"|$*|"*) echo "stub systemctl: $* failed" >&2; exit 1 ;; esac
[ "$1" != list-units ] || printf '%b' "${SC_LEFT:-}"
[ "$1" != show ] || printf '%s\n' "${SC_LOADSTATE-masked}"
exit 0
STUB
for tool in semanage semodule; do printf '#!/bin/sh\nexit 0\n' >"$scratch/bin/$tool"; done
# BSD rm has no --one-file-system; every path it is given here is under scratch.
cat >"$scratch/bin/rm" <<'STUB'
#!/bin/sh
for a; do shift; [ "$a" = --one-file-system ] || set -- "$@" "$a"; done
exec /bin/rm "$@"
STUB
printf '#!/bin/sh\nexit 1\n' >"$scratch/bin/selinuxenabled"
chmod 0755 "$scratch/bin/"*

rpm_section() { # $1=spec $2=section header: its body, rendered, with its macro lines dropped
  awk -v h="$2" '$0 == h {on=1; next}
       on && /^%(package|description|pre|post|preun|postun|pretrans|posttrans|files|changelog)([ \t]|$)/ {exit}
       on && /^%/ {next}
       on {print}' "$1" | sed -e 's/%{_libexecdir}/\/usr\/libexec/g' -e 's/%{selinuxtype}/targeted/g' -e 's/%%/%/g'
}

root="${scratch:?}/root"
rooted() { sed -E "s#/(var|run)/#$root/\1/#g"; }

# $1=script text $2..=its arguments. Every /var and /run path is moved into scratch first, and a
# text that still names one is never run.
run() {
  local body; body="$(printf '%s\n' "$1" | rooted)"; shift
  if printf '%s\n' "$body" | sed "s#$root/##g" | grep -Eq '/(var|run)/'; then
    echo "FAIL: launch-instances: a script still names /var or /run after the rewrite; not run" >&2
    exit 1
  fi
  : >"$scratch/calls"
  CALLS="$scratch/calls" PATH="$scratch/bin:$PATH" bash -c "$body" _ "$@" >/dev/null 2>"$scratch/err"
}
calls() { tr '\n' ';' <"$scratch/calls"; }
err() { tr '\n' ' ' <"$scratch/err"; }
called() { grep -qxF "systemctl $1" "$scratch/calls"; }
stopped() { grep -q '^systemctl stop ' "$scratch/calls"; }
restarted() { called "try-restart maknae-launch@*.service"; }
mask='mask --runtime maknae-launch@.service'
unmask='unmask --runtime maknae-launch@.service'
probe='show -P LoadState maknae-launch@0.service'
line_of() { awk -v p="systemctl $1" 'index($0, p) == 1 {print NR; exit}' "$scratch/calls"; }
masks_or_unmasks() { grep -qE '^systemctl (un)?mask ' "$scratch/calls"; }

left=$'maknae-launch@1000.service loaded deactivating stop-sigterm Maknae launch helper for uid 1000\n'
rt_left=$'maknae-launch-runtime@1000.service loaded active exited Runtime folder of the Maknae launch helper for uid 1000\n'
list='list-units --plain --no-legend --state=active,activating,deactivating,reloading maknae-launch@*.service'
rt_list="$list maknae-launch-runtime@*.service"

# $1=label $2=erase-time script $3=its erase argument $4=its upgrade argument
# $5=after-install script $6..=its upgrade arguments (one string each, "-" for empty)
table() {
  local l="$1" s="$2" erase="$3" upgrade="$4" post="$5" rc; shift 5
  local up=(); for a in "$@"; do [ "$a" = - ] && up+=("") || up+=("$a"); done
  rc=0; run "$s" "$erase" || rc=$?
  [ -n "$s" ] && [ "$rc" -eq 0 ] && grep -q "^systemctl stop maknae-launch@\*\.service" "$scratch/calls" && grep -qF "systemctl $list" "$scratch/calls" \
    && ok "$l: erase stops every maknae-launch@ instance and checks none is left" \
    || bad "$l: erase -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; SC_FAIL="$(sed -n 's/^systemctl \(stop .*\)/\1/p' "$scratch/calls" | head -1)" run "$s" "$erase" || rc=$?
  [ "$rc" -ne 0 ] && grep -q 'did not stop' "$scratch/err" \
    && ok "$l: a failed stop aborts the erase" \
    || bad "$l: failed stop -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; SC_LEFT="$left" run "$s" "$erase" || rc=$?
  [ "$rc" -ne 0 ] && grep -q 'maknae-launch@1000.service' "$scratch/err" \
    && ok "$l: an instance still running aborts the erase and is named" \
    || bad "$l: instance left -> rc=$rc calls='$(calls)' err='$(err)'"
  run "$s" "$erase" || :
  rc=0; SC_FAIL="$(sed -n 's/^systemctl \(list-units .*\)/\1/p' "$scratch/calls" | head -1)" run "$s" "$erase" || rc=$?
  [ "$rc" -ne 0 ] && grep -q 'did not stop' "$scratch/err" \
    && ok "$l: a listing that cannot answer aborts the erase" \
    || bad "$l: failed listing -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; run "$s" "$upgrade" || rc=$?
  local pre_calls; pre_calls="$(calls)"
  local rc2=0; run "$post" "${up[@]}" || rc2=$?
  [ "$rc" -eq 0 ] && [ -z "$pre_calls" ] && [ "$rc2" -eq 0 ] && restarted && ! stopped \
    && ok "$l: an upgrade stops nothing and try-restarts every running helper" \
    || bad "$l: upgrade -> rc=$rc/$rc2 before='$pre_calls' after='$(calls)' err='$(err)'"
  rc=0; SC_FAIL='try-restart maknae-launch@*.service' run "$post" "${up[@]}" || rc=$?
  [ "$rc" -eq 0 ] && grep -q 'did not restart' "$scratch/err" \
    && ok "$l: a failed try-restart is named and does not fail the upgrade" \
    || bad "$l: failed try-restart -> rc=$rc calls='$(calls)' err='$(err)'"
  local m st
  rc=0; run "$s" "$erase" || rc=$?
  m="$(line_of "$mask")"; st="$(line_of 'stop ')"
  [ "$rc" -eq 0 ] && [ -n "$m" ] && [ -n "$st" ] && [ "$m" -lt "$st" ] && ! called "$unmask" \
    && ok "$l: erase masks the template before it stops a helper, and keeps the mask" \
    || bad "$l: erase mask -> rc=$rc calls='$(calls)' err='$(err)'"
  local stop_args; stop_args="$(sed -n 's/^systemctl \(stop .*\)/\1/p' "$scratch/calls" | head -1)"
  local list_args; list_args="$(sed -n 's/^systemctl \(list-units .*\)/\1/p' "$scratch/calls" | head -1)"
  local p
  rc=0; run "$s" "$erase" || rc=$?
  m="$(line_of "$mask")"; p="$(line_of "$probe")"; st="$(line_of 'stop ')"
  [ "$rc" -eq 0 ] && [ -n "$m" ] && [ -n "$p" ] && [ -n "$st" ] && [ "$m" -lt "$p" ] && [ "$p" -lt "$st" ] \
    && ok "$l: erase reads the template's load state after the mask and before any stop" \
    || bad "$l: mask probe -> rc=$rc calls='$(calls)' err='$(err)'"
  local how why=""
  for how in mask loaded empty query; do
    rc=0
    case "$how" in
      mask) SC_FAIL="$mask" run "$s" "$erase" || rc=$? ;;
      loaded) SC_LOADSTATE=loaded run "$s" "$erase" || rc=$? ;;
      empty) SC_LOADSTATE= run "$s" "$erase" || rc=$? ;;
      query) SC_FAIL="$probe" run "$s" "$erase" || rc=$? ;;
    esac
    [ "$rc" -ne 0 ] && called "$unmask" && ! stopped && grep -q '/etc/systemd/system outranks the runtime mask' "$scratch/err" \
      || why="$why $how: rc=$rc calls='$(calls)' err='$(err)'"
  done
  [ -z "$why" ] \
    && ok "$l: a template the mask does not reach aborts the erase before any stop, lifts the mask and names the /etc copy" \
    || bad "$l: unmasked template ->$why"
  why=""
  for how in stop left listing; do
    rc=0
    case "$how" in
      stop) SC_FAIL="$stop_args" run "$s" "$erase" || rc=$? ;;
      left) SC_LEFT="$left" run "$s" "$erase" || rc=$? ;;
      listing) SC_FAIL="$list_args" run "$s" "$erase" || rc=$? ;;
    esac
    m="$(line_of "$unmask")"; st="$(line_of 'list-units ')"
    [ "$rc" -ne 0 ] && [ -n "$m" ] && [ -n "$st" ] && [ "$m" -gt "$st" ] || why="$why $how: rc=$rc calls='$(calls)'"
  done
  [ -z "$why" ] \
    && ok "$l: an aborted erase lifts the mask after its checks" \
    || bad "$l: aborted erase ->$why"
  rc=0; run "$s" "$erase" || rc=$?
  called "$mask" && why="" || why="erase did not mask"
  rc=0; run "$s" "$upgrade" || rc=$?; ! masks_or_unmasks || why="$why; before upgrade: $(calls)"
  rc=0; run "$post" "${up[@]}" || rc=$?; ! masks_or_unmasks || why="$why; after upgrade: $(calls)"
  [ -z "$why" ] \
    && ok "$l: only an erase masks the template; an upgrade neither masks nor unmasks" \
    || bad "$l: upgrade mask -> $why"
}

rpm_postun_erase() { # $1=label $2=%postun
  local rc=0; run "$2" 0 || rc=$?
  [ "$rc" -eq 0 ] && ! restarted \
    && ok "$1: an erase restarts nothing" \
    || bad "$1: postun erase -> rc=$rc calls='$(calls)' err='$(err)'"
  [ "$rc" -eq 0 ] && called "$unmask" \
    && ok "$1: an erase lifts the mask once the payload is gone" \
    || bad "$1: postun unmask -> rc=$rc calls='$(calls)' err='$(err)'"
}

deb_cases() { # $1=label $2=prerm $3=postinst $4=postrm
  local l="$1" rc
  rc=0; run "$2" remove || rc=$?
  [ "$rc" -eq 0 ] && grep -q "^systemctl stop .*maknae-launch-runtime@\*\.service" "$scratch/calls" && called "$rt_list" \
    && ok "$l: remove stops every maknae-launch-runtime@ instance and checks none is left" \
    || bad "$l: runtime remove -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; SC_LEFT="$rt_left" run "$2" remove || rc=$?
  [ "$rc" -ne 0 ] && grep -q 'maknae-launch-runtime@1000.service' "$scratch/err" \
    && ok "$l: a runtime instance still running aborts the removal and is named" \
    || bad "$l: runtime left -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; run "$3" configure "" || rc=$?
  [ "$rc" -eq 0 ] && ! restarted \
    && ok "$l: a first install restarts nothing" \
    || bad "$l: first install -> rc=$rc calls='$(calls)' err='$(err)'"
  rm -rf -- "${root:?}"; mkdir -p "$root/var/lib/maknae-launch/1000/storage" "$root/run/maknae-launch" "$root/var/lib/maknae"
  : >"$root/var/lib/maknae-launch/1000/storage/layer"; : >"$root/var/lib/maknae/keep"
  rc=0; run "$4" purge || rc=$?
  [ "$rc" -eq 0 ] && [ ! -e "$root/var/lib/maknae-launch" ] && [ ! -e "$root/run/maknae-launch" ] && [ -e "$root/var/lib/maknae/keep" ] \
    && ok "$l: a purge removes /var/lib/maknae-launch and the empty /run/maknae-launch, and nothing else" \
    || bad "$l: purge -> rc=$rc left='$(cd "$root" && find . | tr '\n' ' ')' err='$(err)'"
  rm -rf -- "${root:?}"; mkdir -p "$root/var/lib/maknae-launch/1000" "$root/run/maknae-launch/1000"
  rc=0; run "$4" purge || rc=$?
  [ "$rc" -eq 0 ] && [ ! -e "$root/var/lib/maknae-launch" ] && [ -d "$root/run/maknae-launch/1000" ] \
    && ok "$l: a purge leaves a /run/maknae-launch that is not empty" \
    || bad "$l: purge with a runtime dir -> rc=$rc left='$(cd "$root" && find . | tr '\n' ' ')' err='$(err)'"
  rm -rf -- "${root:?}"; mkdir -p "$root/var/lib/maknae-launch/1000" "$root/run/maknae-launch"
  rc=0; run "$4" remove || rc=$?
  [ "$rc" -eq 0 ] && [ -d "$root/var/lib/maknae-launch/1000" ] && [ -d "$root/run/maknae-launch" ] \
    && ok "$l: a remove keeps the helpers' state" \
    || bad "$l: remove -> rc=$rc left='$(cd "$root" && find . | tr '\n' ' ')' err='$(err)'"
  [ "$rc" -eq 0 ] && called "$unmask" \
    && ok "$l: an erase lifts the mask once the payload is gone" \
    || bad "$l: postrm unmask -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; run "$3" abort-remove || rc=$?
  [ "$rc" -eq 0 ] && called "$unmask" && ! restarted \
    && ok "$l: abort-remove lifts the mask" \
    || bad "$l: abort-remove -> rc=$rc calls='$(calls)' err='$(err)'"
  rm -rf -- "${root:?}"
}

both() { # $1=label $2=spec $3=prerm $4=postinst $5=postrm
  table "$1 rpm" "$(rpm_section "$2" '%preun -n maknae-launch')" 0 1 "$(rpm_section "$2" '%postun -n maknae-launch')" 1
  rpm_postun_erase "$1 rpm" "$(rpm_section "$2" '%postun -n maknae-launch')"
  table "$1 deb" "$(cat "$3")" remove upgrade "$(cat "$4")" configure 0.0.1-1
  deb_cases "$1 deb" "$(cat "$3")" "$(cat "$4")" "$(cat "$5")"
}

spec="$repo/packaging/rpm/maknae.spec"
prerm="$repo/packaging/launch/deb/prerm"
postinst="$repo/packaging/launch/deb/postinst"
postrm="$repo/packaging/launch/deb/postrm"
both shipped "$spec" "$prerm" "$postinst" "$postrm"
[ "$fail_n" -eq 0 ] || { echo "FAIL: launch-instances: $fail_n case(s) failed"; exit 1; }
cases=$pass_n

# $1=label $2=sed expression applied to every script $3=the case its failure must name
# $4=the packages that must fail it (rpm deb, or one of them)
mutant() {
  local out f p
  sed "$2" "$spec" >"$scratch/m.spec"
  for f in prerm postinst postrm; do sed "$2" "$repo/packaging/launch/deb/$f" >"$scratch/m.$f"; done
  cmp -s "$scratch/m.spec" "$spec" && cmp -s "$scratch/m.prerm" "$prerm" && cmp -s "$scratch/m.postinst" "$postinst" && cmp -s "$scratch/m.postrm" "$postrm" \
    && { echo "FAIL: launch-instances: mutant $1 changed nothing"; exit 1; }
  for f in m.prerm m.postinst m.postrm; do bash -n "$scratch/$f" || { echo "FAIL: launch-instances: mutant $1 is not valid shell ($f)"; exit 1; }; done
  out="$(both "mutant-$1" "$scratch/m.spec" "$scratch/m.prerm" "$scratch/m.postinst" "$scratch/m.postrm")"
  for p in ${4:-rpm deb}; do
    printf '%s\n' "$out" | grep -q "^FIXTURE-FAIL: mutant-$1 $p: $3" \
      || { echo "FAIL: launch-instances: mutant $1 did not fail '$3' in $p"; printf '%s\n' "$out" | grep FIXTURE-FAIL; exit 1; }
  done
  echo "mutant-ok: $1 fails '$3' in ${4:-rpm deb}"
  muts=$((muts+1))
}
muts=0
mutant no-stop "s/systemctl stop 'maknae-launch@\*\.service'/: stop/" 'erase ->'
mutant swallowed-stop "s/systemctl stop \('maknae-launch@\*\.service'[^|]*\)|| rc=1/systemctl stop \1|| :/" 'failed stop'
mutant no-left-check 's/\[ -n "\$left" \]/false/' 'instance left'
mutant swallowed-listing "s/\('maknae-launch@\*\.service'[^)]*)\"\) || rc=1/\1 || :/" 'failed listing'
mutant no-try-restart "s/systemctl try-restart 'maknae-launch@\*\.service'/: try-restart/" 'upgrade ->'
mutant restart-on-every-run 's/if \[ \$1 -ge 1 \]; then/if true; then/; s/if \[ -n "\${2:-}" \]; then/if true; then/' 'postun erase' rpm
mutant restart-on-first-install 's/if \[ -n "\${2:-}" \]; then/if true; then/' 'first install' deb
mutant failed-restart-fails "s/systemctl try-restart 'maknae-launch@\*\.service' || echo/systemctl try-restart 'maknae-launch@*.service' || exit 1; echo/" 'failed try-restart'
mutant silent-restart-failure "s/systemctl try-restart 'maknae-launch@\*\.service' || echo .*/systemctl try-restart 'maknae-launch@*.service' || :/" 'failed try-restart'
mutant no-runtime-stop "s/ 'maknae-launch-runtime@\*\.service' || rc=1/ || rc=1/" 'runtime remove' deb
mutant no-runtime-listing "s/ 'maknae-launch-runtime@\*\.service')\"/)\"/" 'runtime remove' deb
mutant runtime-left-unnamed 's/maknae-launch(-runtime)?@/maknae-launch@/' 'runtime left' deb
mutant no-state-purge 's#rm -rf --one-file-system /var/lib/maknae-launch#:#' 'purge ->' deb
mutant no-run-purge 's#rmdir /run/maknae-launch#:#' 'purge ->' deb
mutant run-purge-forced 's#rmdir /run/maknae-launch#rm -rf /run/maknae-launch#' 'purge with a runtime dir' deb
mutant state-purge-on-remove 's/^    purge)$/    remove | purge)/' 'remove ->' deb
mutant no-mask "/systemctl mask --runtime 'maknae-launch@\.service'/d" 'erase mask'
mutant mask-after-stop "/systemctl mask --runtime/d; s/^\( *\)\(systemctl stop 'maknae-launch@\*\.service'.*\)\$/\1\2; systemctl mask --runtime 'maknae-launch@.service' || rc=1/" 'erase mask'
mutant unmask-before-stop "s/^\( *\)\(systemctl stop 'maknae-launch@\*\.service'\)/\1systemctl unmask --runtime 'maknae-launch@.service'; \2/" 'erase mask'
mutant swallowed-mask "s/\(systemctl mask --runtime 'maknae-launch@\.service'\) || rc=1/\1 || :/" 'unmasked template'
mutant no-abort-unmask "s/systemctl unmask --runtime 'maknae-launch@\.service' || echo \"maknae-launch: the launch helpers stay masked: run/: || echo \"x/" 'aborted erase'
mutant unmask-before-checks "/systemctl unmask --runtime 'maknae-launch@\.service' || echo \"maknae-launch: the launch helpers stay masked: run/d; s/^\( *\)\(systemctl stop 'maknae-launch@\*\.service'.*\)\$/\1\2; [ \"\$rc\" -eq 0 ] || systemctl unmask --runtime 'maknae-launch@.service'/" 'aborted erase'
mutant mask-on-upgrade "s/^case \"\$1\" in\$/systemctl mask --runtime 'maknae-launch@.service'; &/; s/^if \[ \$1 -eq 0 \]; then\$/systemctl mask --runtime 'maknae-launch@.service'; &/" 'upgrade mask'
mutant no-removal-unmask "/stay masked until reboot/d" 'postun unmask' rpm
mutant unmask-on-upgrade "s/^    systemctl unmask --runtime 'maknae-launch@\.service' || echo \"maknae-launch: the launch helpers stay masked until reboot/    :; fi; if true; then &/" 'upgrade mask' rpm
mutant no-mask-check 's/\[ "\$loaded" != masked \]/false/' 'unmasked template'
mutant swallowed-mask-query 's/|| loaded=""/|| loaded=masked/' 'unmasked template'
mutant mask-check-after-stop "s/^\( *\)loaded=\"\$(systemctl show .*\$/\1loaded=masked/; s/^\( *\)\(systemctl stop 'maknae-launch@\*\.service'.*\)\$/\1\2; systemctl show -P LoadState 'maknae-launch@0.service' >\/dev\/null || :/" 'mask probe'
mutant no-unreached-unmask "/the template stays masked: run/d" 'unmasked template'
mutant no-removal-unmask-deb "/stay masked until reboot/d" 'postrm unmask' deb
mutant no-abort-remove 's/^    abort-remove)$/    abort-remove-never)/' 'abort-remove' deb

echo "PASS: launch-instances: $cases cases, and $muts mutants each fail their own case"
