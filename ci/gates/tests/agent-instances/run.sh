#!/usr/bin/env bash
# The packages stop every maknae-agent@ instance on erase and restart them on upgrade, and
# disable each instance and remove its drop-in, the Egress Daemon's and maknaed's Vault one, on purge and erase
# (#629): the deb prerm, postinst and postrm, and the rendered RPM %preun and %postun, over
# stub systemctl and apparmor_parser. A failed stop, profile load or restart is never reported as success.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../../.." && pwd)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/maknae-agent-instances.XXXXXXXX")"
trap 'rm -rf -- "${scratch:?}"' EXIT INT TERM

pass_n=0; fail_n=0
ok()  { printf 'fixture-ok: %s\n' "$1"; pass_n=$((pass_n+1)); }
bad() { printf 'FIXTURE-FAIL: %s\n' "$1"; fail_n=$((fail_n+1)); }

mkdir "$scratch/bin"
for tool in semanage semodule fapolicyd-cli; do
  printf '#!/bin/sh\necho "%s $*" >>"$CALLS"\n' "$tool" >"$scratch/bin/$tool"
done
# SC_FAIL and AA_FAIL list the argument strings that fail, as a|b. list-units prints SC_LIST,
# or SC_AFTER once an agent instance has been stopped.
cat >"$scratch/bin/systemctl" <<'STUB'
#!/bin/sh
echo "systemctl $*" >>"$CALLS"
case "|${SC_FAIL:-}|" in *"|$*|"*) echo "stub systemctl: $* failed" >&2; exit 1 ;; esac
if [ "$1" = list-units ]; then
  if grep -q '^systemctl stop maknae-agent@' "$CALLS"; then printf '%b' "${SC_AFTER:-}"; else printf '%b' "${SC_LIST:-}"; fi
fi
exit 0
STUB
cat >"$scratch/bin/apparmor_parser" <<'STUB'
#!/bin/sh
echo "apparmor_parser $*" >>"$CALLS"
case "|${AA_FAIL:-}|" in *"|$1|"*) echo "AA-DIAG: syntax error in profile" >&2; exit 1 ;; esac
exit 0
STUB
printf '#!/bin/sh\nexit 1\n' >"$scratch/bin/selinuxenabled"
chmod 0755 "$scratch/bin/"*

section() { # $1=spec $2=section name: its body, rendered
  awk -v s="%$2" '$0 == s {on=1; next} on && /^%[a-z_]+$/ {exit} on {print}' "$1" \
    | sed -e 's/^%systemd_preun /systemctl preun-macro /' -e 's/^%systemd_postun_with_restart .*/:/' \
          -e 's/^%systemd_postun .*/:/' -e 's/^%selinux_modules_uninstall .*/:/' -e 's/^%selinux_relabel_post .*/:/' \
          -e 's/%{selinuxtype}/targeted/g' -e 's/%%/%/g'
}
extract() { # $1=file $2=function name
  awk -v f="$2() {" '$0 == f {on=1} on {print} on && /^}$/ {exit}' "$1"
}

root="${scratch:?}/root"
units="$root/etc/systemd/system"
# One pass, so the scratch path (under /var on macOS) is never rewritten again.
rooted() { sed -E "s#/(etc|var|usr|run|Library|sys)/#$root/\1/#g"; }

# $1=script text $2..=its arguments. Every root path in the text is moved into scratch first,
# and a text that still names one is never run.
run() {
  local body; body="$(printf '%s\n' "$1" | rooted)"; shift
  if printf '%s\n' "$body" | sed "s#$root/##g" | grep -Eq '/(etc|var|usr|run|Library|sys)/'; then
    echo "FAIL: agent-instances: a script still names a root path after the rewrite; not run" >&2
    exit 1
  fi
  : >"$scratch/calls"
  CALLS="$scratch/calls" PATH="$scratch/bin:$PATH" bash -c "$body" _ "$@" >/dev/null 2>"$scratch/err"
}
calls() { tr '\n' ';' <"$scratch/calls"; }
err() { tr '\n' ' ' <"$scratch/err"; }
line_of() { grep -nxF "$1" "$scratch/calls" | head -1 | cut -d: -f1 || true; }
line_in() { grep -nxF -- "$2" "$1" | head -1 | cut -d: -f1 || true; }

plant() { # each enrolled instance's drop-in and link, and units that are not agents'
  rm -rf -- "${root:?}"; mkdir -p "$units/multi-user.target.wants" "$units/maknaed.service.d"
  mkdir "$units/maknae-agent@hobi.service.d" "$units/maknae-agent@jin.service.d"
  echo 'User=1001' >"$units/maknae-agent@hobi.service.d/account.conf"; : >"$units/maknaed.service.d/local.conf"
  echo 'User=1002' >"$units/maknae-agent@jin.service.d/account.conf"
  for u in maknae-agent@hobi maknae-agent@jin maknae-agent@suga maknaed; do
    ln -s "/usr/lib/systemd/system/$u.service" "$units/multi-user.target.wants/$u.service"
  done
  mkdir -p "$units/nftables.service.wants" "$units/user@1001.service.d" "$units/user@1002.service.d"
  for u in hobi jin; do
    mkdir "$units/maknae-agent-fence@$u.service.d"; : >"$units/maknae-agent-fence@$u.service.d/rules.conf"
    for w in multi-user.target nftables.service; do
      ln -s "/usr/lib/systemd/system/maknae-agent-fence@.service" "$units/$w.wants/maknae-agent-fence@$u.service"
    done
  done
  : >"$units/user@1001.service.d/maknae-fence-hobi.conf"; : >"$units/user@1001.service.d/local.conf"
  : >"$units/user@1002.service.d/maknae-fence-jin.conf"
  mkdir "$units/maknae-egress.service.d"; : >"$units/maknae-egress.service.d/50-minting.conf"
  : >"$units/maknaed.service.d/50-vault-ca.conf"
  mkdir -p "$root/sys/module/apparmor/parameters"
  echo Y >"$root/sys/module/apparmor/parameters/enabled"
}
planted() { (cd "$units" && find . -mindepth 1 | LC_ALL=C sort | tr '\n' ' '); }
cleared='./maknaed.service.d ./maknaed.service.d/local.conf ./multi-user.target.wants ./multi-user.target.wants/maknaed.service ./nftables.service.wants ./user@1001.service.d ./user@1001.service.d/local.conf '
no_user_fence() { ! find "$units" -name 'maknae-fence-*' | grep -q .; }
fence_calls='systemctl stop maknae-agent-fence@hobi.service;systemctl disable maknae-agent-fence@hobi.service;systemctl stop maknae-agent-fence@jin.service;systemctl disable maknae-agent-fence@jin.service;'
disabled="systemctl disable maknae-agent@hobi.service;systemctl disable maknae-agent@jin.service;systemctl disable maknae-agent@suga.service;$fence_calls"
no_user_dropin() { rm -f -- "$units/user@1001.service.d/maknae-fence-hobi.conf"; }
unfenced() { rm -f -- "$units/maknae-agent-fence@hobi.service.d/rules.conf"; }
printf '[Unit]\nRequires=maknae-agent-fence@hobi.service\nAfter=maknae-agent-fence@hobi.service\n' >"$scratch/held-hobi"
held() { # hobi's user manager requires its fence, systemd reloaded before it stopped, and no other manager stopped
  local r s
  r="$(line_of "systemctl daemon-reload")"; s="$(line_of "systemctl stop user@1001.service")"
  cmp -s "$scratch/held-hobi" "$units/user@1001.service.d/maknae-fence-hobi.conf" && [ -n "$r" ] && [ -n "$s" ] && [ "$r" -lt "$s" ] \
    && [ "$(grep -c '^systemctl stop user@' "$scratch/calls")" -eq 1 ] \
    && grep -qF "maknae: agent hobi's user manager, user@1001.service, is stopped and cannot start until maknae enroll agent hobi --refresh-access loads its fence" "$scratch/err"
}
not_held() { [ ! -s "$units/user@1001.service.d/maknae-fence-hobi.conf" ] && ! grep -q '^systemctl stop user@' "$scratch/calls"; }
no_fence_left() { ! find "$units" -name 'maknae-agent-fence@*' -o -name 'maknae-fence-*' | grep -q .; }
two='maknae-agent@hobi.service loaded active running x\nmaknae-agent@jin.service loaded active running x\n'
hobi='maknae-agent@hobi.service loaded active running x\n'
unloads_agentd() { grep -q '^apparmor_parser -R .*/etc/apparmor.d/usr.bin.maknae-agentd$' "$scratch/calls"; }

table() { # $1=label $2=prerm $3=postinst $4=spec $5=postrm
  local l="$1" prerm="$2" postinst="$3" spec="$4" postrm="$5" rc a m h before how
  plant
  rc=0; SC_LIST="$hobi" run "$(cat "$prerm")" remove || rc=$?
  a="$(line_of "systemctl stop maknae-agent@hobi.service")"; m="$(line_of "systemctl stop maknaed.service")"
  [ "$rc" -eq 0 ] && [ -n "$a" ] && [ -n "$m" ] && [ "$a" -lt "$m" ] && unloads_agentd \
    && ok "$l: deb remove stops every agent instance before maknaed and unloads the agent profile" \
    || bad "$l: deb remove -> rc=$rc calls='$(calls)'"
  rc=0; SC_LIST="$hobi" SC_FAIL='stop maknae-agent@hobi.service' run "$(cat "$prerm")" remove || rc=$?
  [ "$rc" -ne 0 ] && ! unloads_agentd && ! grep -qxF "systemctl stop maknaed.service" "$scratch/calls" \
    && grep -q '(maknae-agent@hobi.service); removal is aborted' "$scratch/err" \
    && ok "$l: deb remove with a failed stop aborts with the agent profile loaded" \
    || bad "$l: deb remove with a failed stop -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; SC_LIST="$hobi" SC_AFTER="$hobi" run "$(cat "$prerm")" remove || rc=$?
  [ "$rc" -ne 0 ] && ! unloads_agentd && grep -q '(maknae-agent@hobi.service); removal is aborted' "$scratch/err" \
    && ok "$l: deb remove with an instance still running aborts, naming it" \
    || bad "$l: deb remove with a running instance -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; run "$(cat "$prerm")" remove || rc=$?
  [ "$rc" -eq 0 ] && ! grep -q '^systemctl stop maknae-agent@' "$scratch/calls" && unloads_agentd \
    && ok "$l: deb remove with no instance stops none and proceeds" \
    || bad "$l: deb remove with no instance -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; run "$(cat "$prerm")" upgrade 1.0 || rc=$?
  [ "$rc" -eq 0 ] && [ ! -s "$scratch/calls" ] && ok "$l: deb upgrade stops nothing" \
    || bad "$l: deb upgrade -> rc=$rc calls='$(calls)'"

  rc=0; SC_LIST="$two" run "$(extract "$postinst" restart_agent_instances); restart_agent_instances" || rc=$?
  [ "$rc" -eq 0 ] && [ "$(grep -c '^systemctl try-restart maknae-agent@' "$scratch/calls")" -eq 2 ] \
    && grep -qxF "systemctl try-restart maknae-agent@jin.service" "$scratch/calls" \
    && ok "$l: deb restart_agent_instances try-restarts every running instance" \
    || bad "$l: deb restart_agent_instances -> rc=$rc calls='$(calls)'"
  rc=0; SC_LIST="$two" SC_FAIL='try-restart maknae-agent@jin.service' \
    run "$(extract "$postinst" restart_agent_instances); restart_agent_instances" || rc=$?
  [ "$rc" -ne 0 ] && grep -qxF "systemctl try-restart maknae-agent@hobi.service" "$scratch/calls" \
    && grep -q 'did not restart onto the new binary: maknae-agent@jin.service' "$scratch/err" \
    && ok "$l: deb restart_agent_instances fails, naming the instance that did not restart" \
    || bad "$l: deb restart_agent_instances failure -> rc=$rc calls='$(calls)' err='$(err)'"
  a="$(line_in "$postinst" '            load_agent_profile || exit 1')"; m="$(line_in "$postinst" '            restart_agent_instances || exit 1')"
  h="$(line_in "$postinst" '            hold_unfenced_agents || exit 1')"
  [ -n "$a" ] && [ -n "$m" ] && [ "$a" -lt "$m" ] && [ -n "$h" ] && [ "$h" -lt "$m" ] \
    && [ "$(grep -c 'load_agent_profile || exit 1$' "$postinst")" -eq 1 ] \
    && [ "$(grep -c 'hold_unfenced_agents' "$postinst")" -eq 2 ] \
    && [ "$(grep -c 'restart_agent_instances || exit 1$' "$postinst")" -eq 1 ] \
    && awk '/if \[ -n "\$\{2:-\}" \]; then/ {on=1} on && /restart_agent_instances \|\| exit 1$/ {f=1} on && /^        fi$/ {exit} END {exit !f}' "$postinst" \
    && ok "$l: deb postinst fails on the agent profile and holds unfenced user managers before any restart, and restarts only on upgrade" \
    || bad "$l: deb postinst wiring -> load=$a hold=$h restart=$m"
  plant; rc=0; AA_FAIL=-r run "$(extract "$postinst" load_agent_profile); load_agent_profile" || rc=$?
  [ "$rc" -ne 0 ] && grep -q 'did not load, so no agent instance is restarted: AA-DIAG' "$scratch/err" \
    && ok "$l: deb load_agent_profile fails with the parser's diagnostic" \
    || bad "$l: deb load_agent_profile failure -> rc=$rc calls='$(calls)' err='$(err)'"
  plant; rc=0; run "$(extract "$postinst" load_agent_profile); load_agent_profile" || rc=$?
  a="$(calls)"; echo N >"$root/sys/module/apparmor/parameters/enabled"
  m=0; run "$(extract "$postinst" load_agent_profile); load_agent_profile" || m=$?
  [ "$rc" -eq 0 ] && [ "$m" -eq 0 ] && [ "$a" = "apparmor_parser -r $root/etc/apparmor.d/usr.bin.maknae-agentd;" ] \
    && [ ! -s "$scratch/calls" ] \
    && ok "$l: deb load_agent_profile loads the profile, and skips a kernel without AppArmor" \
    || bad "$l: deb load_agent_profile -> rc=$rc/$m calls='$a' then '$(calls)'"

  plant; rc=0; SC_LIST="$hobi" run "$(section "$spec" preun)" 0 || rc=$?
  a="$(line_of "systemctl stop maknae-agent@hobi.service")"; m="$(grep -n '^systemctl preun-macro maknaed.service' "$scratch/calls" | cut -d: -f1 || true)"
  [ "$rc" -eq 0 ] && [ -n "$a" ] && [ -n "$m" ] && [ "$a" -lt "$m" ] \
    && ok "$l: rpm erase stops every agent instance before maknaed" || bad "$l: rpm %preun 0 -> rc=$rc calls='$(calls)'"
  plant; before="$(planted)"; rc=0; SC_LIST="$hobi" SC_FAIL='stop maknae-agent@hobi.service' run "$(section "$spec" preun)" 0 || rc=$?
  [ "$rc" -ne 0 ] && [ "$(planted)" = "$before" ] && ! grep -q '^systemctl \(disable\|preun-macro\)' "$scratch/calls" \
    && grep -q '(maknae-agent@hobi.service); the erase is aborted' "$scratch/err" \
    && ok "$l: rpm erase with a failed stop aborts before disabling anything" \
    || bad "$l: rpm %preun 0 failed stop -> rc=$rc calls='$(calls)' err='$(err)'"
  plant; before="$(planted)"; rc=0; SC_LIST="$hobi" SC_AFTER="$hobi" run "$(section "$spec" preun)" 0 || rc=$?
  [ "$rc" -ne 0 ] && [ "$(planted)" = "$before" ] && ! grep -q '^systemctl \(disable\|preun-macro\)' "$scratch/calls" \
    && grep -q '(maknae-agent@hobi.service); the erase is aborted' "$scratch/err" \
    && ok "$l: rpm erase with an instance still running aborts, naming it" \
    || bad "$l: rpm %preun 0 running instance -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; run "$(section "$spec" preun)" 1 || rc=$?
  [ "$rc" -eq 0 ] && ! grep -q 'maknae-agent@' "$scratch/calls" \
    && ok "$l: rpm upgrade %preun stops no agent instance" || bad "$l: rpm %preun 1 -> rc=$rc calls='$(calls)'"
  plant; rc=0; SC_LIST="$two" run "$(section "$spec" posttrans)" || rc=$?
  a="$(line_of "systemctl daemon-reload")"; m="$(line_of "systemctl try-restart maknae-agent@hobi.service")"
  [ "$rc" -eq 0 ] && [ "$(grep -c '^systemctl try-restart maknae-agent@' "$scratch/calls")" -eq 2 ] \
    && [ -n "$a" ] && [ -n "$m" ] && [ "$a" -lt "$m" ] \
    && ok "$l: rpm %posttrans reloads systemd, then try-restarts every running agent instance" || bad "$l: rpm %posttrans -> rc=$rc calls='$(calls)'"
  rc=0; SC_LIST="$two" run "$(section "$spec" postun)" 1 || rc=$?
  [ "$rc" -eq 0 ] && ! grep -q 'maknae-agent@' "$scratch/calls" \
    && ok "$l: rpm upgrade %postun restarts no agent instance" || bad "$l: rpm %postun 1 -> rc=$rc calls='$(calls)'"
  rm -rf -- "${root:?}"; rc=0; SC_LIST="$two" run "$(section "$spec" posttrans)" || rc=$?
  [ "$rc" -eq 0 ] && [ ! -s "$scratch/calls" ] && [ ! -s "$scratch/err" ] \
    && ok "$l: rpm %posttrans does nothing on a fresh install with no instance" || bad "$l: rpm %posttrans fresh -> rc=$rc calls='$(calls)'"
  plant; rc=0; SC_LIST="$two" SC_FAIL='try-restart maknae-agent@hobi.service' run "$(section "$spec" posttrans)" || rc=$?
  [ "$rc" -eq 0 ] && grep -qxF "systemctl try-restart maknae-agent@jin.service" "$scratch/calls" \
    && grep -q 'maknae: maknae-agent@hobi.service did not restart onto the new binary' "$scratch/err" \
    && ok "$l: rpm %posttrans warns of each instance that did not restart, and goes on" \
    || bad "$l: rpm %posttrans failed restart -> rc=$rc calls='$(calls)' err='$(err)'"
  rc=0; run "$(section "$spec" postun)" 0 || rc=$?
  [ "$rc" -eq 0 ] && ! grep -q 'maknae-agent@' "$scratch/calls" \
    && ok "$l: rpm erase %postun restarts no agent instance" || bad "$l: rpm %postun 0 -> rc=$rc calls='$(calls)'"

  plant; rc=0; run "$(extract "$postrm" disable_agent_instances); $(extract "$postrm" remove_fence_user_dropins); disable_agent_instances; remove_fence_user_dropins" || rc=$?
  [ "$rc" -eq 0 ] && [ "$(calls)" = "$disabled" ] && [ "$(planted)" = "$cleared" ] && no_fence_left \
    && ok "$l: deb disable_agent_instances disables every instance and removes its drop-in and link, and both kinds of fence drop-in and link" \
    || bad "$l: deb disable_agent_instances -> rc=$rc calls='$(calls)' left='$(planted)'"
  awk '/^    purge\)$/ {on=1} on && /^        disable_agent_instances$/ {f=1} on && /^        ;;$/ {exit} END {exit !f}' "$postrm" \
    && [ "$(grep -c '^ *disable_agent_instances$' "$postrm")" -eq 1 ] \
    && ok "$l: deb purge, and only purge, calls disable_agent_instances" \
    || bad "$l: deb postrm purge wiring -> $(grep -n 'disable_agent_instances' "$postrm" | tr '\n' ';')"
  plant; before="$(planted)"; rc=0; run "$(cat "$postrm")" upgrade || rc=$?
  [ "$rc" -eq 0 ] && ! grep -q 'maknae-agent@' "$scratch/calls" && [ "$(planted)" = "$before" ] \
    && ok "$l: deb postrm upgrade leaves every instance enabled with its drop-in" \
    || bad "$l: deb postrm upgrade -> rc=$rc calls='$(calls)' left='$(planted)'"
  plant; before="$(planted)"; rc=0; run "$(cat "$postrm")" remove || rc=$?
  [ "$rc" -eq 0 ] && ! grep -q 'maknae-agent@' "$scratch/calls" && no_user_fence && grep -qxF "systemctl daemon-reload" "$scratch/calls" \
    && [ "$(planted | sed 's#\./user@1002.service.d ##; s#\./user@1001.service.d/maknae-fence-hobi.conf ##; s#\./user@1002.service.d/maknae-fence-jin.conf ##')" = "$(printf '%s' "$before" | sed 's#\./user@1002.service.d ##; s#\./user@1001.service.d/maknae-fence-hobi.conf ##; s#\./user@1002.service.d/maknae-fence-jin.conf ##')" ] \
    && ok "$l: deb postrm remove leaves every instance enabled but no fence drop-in under any user@ unit" \
    || bad "$l: deb postrm remove -> rc=$rc calls='$(calls)' left='$(planted)'"
  plant; rc=0; SC_LIST="$hobi" run "$(section "$spec" preun)" 0 || rc=$?
  a="$(line_of "systemctl stop maknae-agent@hobi.service")"; m="$(line_of "systemctl disable maknae-agent@hobi.service")"
  [ "$rc" -eq 0 ] && [ -n "$a" ] && [ -n "$m" ] && [ "$a" -lt "$m" ] && [ "$(planted)" = "$cleared" ] \
    && grep -qxF "systemctl daemon-reload" "$scratch/calls" \
    && [ "$(grep -c '^systemctl disable maknae-agent@' "$scratch/calls")" -eq 3 ] && no_fence_left \
    && [ "$(grep -c '^systemctl stop maknae-agent-fence@' "$scratch/calls")" -eq 2 ] \
    && ok "$l: rpm erase disables every stopped instance and removes its drop-in and link, and both kinds of fence drop-in and link" \
    || bad "$l: rpm %preun 0 disable -> rc=$rc calls='$(calls)' left='$(planted)'"
  plant; unfenced; rc=0; SC_LIST="$two" run "$(section "$spec" posttrans)" || rc=$?
  a="$(line_of "systemctl stop user@1001.service")"; m="$(line_of "systemctl try-restart maknae-agent@hobi.service")"
  [ "$rc" -eq 0 ] && grep -q 'maknae enroll agent hobi --refresh-access' "$scratch/err" && ! grep -q 'agent jin' "$scratch/err" \
    && held && [ -n "$m" ] && [ "$a" -lt "$m" ] \
    && ok "$l: rpm %posttrans holds and stops the user manager of an instance without rules.conf before any restart" \
    || bad "$l: rpm %posttrans unfenced -> rc=$rc calls='$(calls)' err='$(err)'"
  plant; unfenced; rc=0; run "$(extract "$postinst" hold_unfenced_agents); hold_unfenced_agents" || rc=$?
  [ "$rc" -eq 0 ] && grep -q 'maknae enroll agent hobi --refresh-access' "$scratch/err" && ! grep -q 'agent jin' "$scratch/err" && held \
    && ok "$l: deb hold_unfenced_agents holds and stops the user manager of an instance without rules.conf" \
    || bad "$l: deb hold_unfenced_agents -> rc=$rc calls='$(calls)' err='$(err)'"
  plant; no_user_dropin; rc=0; run "$(section "$spec" posttrans)" || rc=$?
  [ "$rc" -eq 0 ] && grep -q 'maknae enroll agent hobi --refresh-access' "$scratch/err" && ! grep -q 'agent jin' "$scratch/err" && held \
    && ok "$l: rpm %posttrans holds and stops the user manager of an instance with rules.conf but no user@ drop-in" \
    || bad "$l: rpm %posttrans no user@ drop-in -> rc=$rc calls='$(calls)' err='$(err)'"
  plant; no_user_dropin; rc=0; run "$(extract "$postinst" hold_unfenced_agents); hold_unfenced_agents" || rc=$?
  [ "$rc" -eq 0 ] && grep -q 'maknae enroll agent hobi --refresh-access' "$scratch/err" && ! grep -q 'agent jin' "$scratch/err" && held \
    && ok "$l: deb hold_unfenced_agents holds and stops the user manager of an instance with rules.conf but no user@ drop-in" \
    || bad "$l: deb hold_unfenced_agents no user@ drop-in -> rc=$rc calls='$(calls)' err='$(err)'"
  plant; rc=0; run "$(section "$spec" posttrans)" || rc=$?
  [ "$rc" -eq 0 ] && ! grep -q 'refresh-access' "$scratch/err" && not_held \
    && ok "$l: rpm %posttrans prints nothing and stops no user manager for an instance with both fence drop-ins" \
    || bad "$l: rpm %posttrans fenced -> rc=$rc calls='$(calls)' err='$(err)'"
  plant; rc=0; run "$(extract "$postinst" hold_unfenced_agents); hold_unfenced_agents" || rc=$?
  [ "$rc" -eq 0 ] && ! grep -q 'refresh-access' "$scratch/err" && not_held && [ ! -s "$scratch/calls" ] \
    && ok "$l: deb hold_unfenced_agents prints nothing and runs nothing for an instance with both fence drop-ins" \
    || bad "$l: deb hold_unfenced_agents fenced -> rc=$rc calls='$(calls)' err='$(err)'"
  for how in missing non-numeric; do
    plant; unfenced
    if [ "$how" = missing ]; then rm -f -- "$units/maknae-agent@hobi.service.d/account.conf"
    else echo 'User=_maknae-agent-hobi' >"$units/maknae-agent@hobi.service.d/account.conf"; fi
    rc=0; run "$(section "$spec" posttrans)" || rc=$?
    [ "$rc" -eq 0 ] && grep -q 'maknae enroll agent hobi --refresh-access' "$scratch/err" && not_held \
      && grep -q "maknae: warning: .*maknae-agent@hobi.service.d/account.conf has no numeric User=, so agent hobi's user manager is left as it is" "$scratch/err" \
      && ok "$l: rpm %posttrans only warns for an unfenced instance with a $how User=" \
      || bad "$l: rpm %posttrans $how User= -> rc=$rc calls='$(calls)' err='$(err)'"
    rc=0; run "$(extract "$postinst" hold_unfenced_agents); hold_unfenced_agents" || rc=$?
    [ "$rc" -eq 0 ] && grep -q 'maknae enroll agent hobi --refresh-access' "$scratch/err" && not_held \
      && grep -q "maknae: warning: .*maknae-agent@hobi.service.d/account.conf has no numeric User=, so agent hobi's user manager is left as it is" "$scratch/err" \
      && ok "$l: deb hold_unfenced_agents only warns for an unfenced instance with a $how User=" \
      || bad "$l: deb hold_unfenced_agents $how User= -> rc=$rc calls='$(calls)' err='$(err)'"
  done
  plant; unfenced; rc=0; SC_FAIL='stop user@1001.service' run "$(section "$spec" posttrans)" || rc=$?
  [ "$rc" -eq 0 ] && grep -qF "maknae: user@1001.service did not stop, so agent hobi's processes keep their network access: run systemctl stop user@1001.service" "$scratch/err" \
    && ok "$l: rpm %posttrans names a user manager that did not stop" \
    || bad "$l: rpm %posttrans failed user stop -> rc=$rc calls='$(calls)' err='$(err)'"
  plant; unfenced; rc=0; SC_FAIL='stop user@1001.service' run "$(extract "$postinst" hold_unfenced_agents); hold_unfenced_agents" || rc=$?
  [ "$rc" -ne 0 ] && grep -qF "maknae: user@1001.service did not stop, so agent hobi's processes keep their network access: run systemctl stop user@1001.service" "$scratch/err" \
    && ok "$l: deb hold_unfenced_agents fails, naming a user manager that did not stop" \
    || bad "$l: deb hold_unfenced_agents failed user stop -> rc=$rc calls='$(calls)' err='$(err)'"
  plant; unfenced; rc=0; SC_LIST="$two" SC_FAIL='try-restart maknae-agent@hobi.service' run "$(extract "$postinst" restart_agent_instances); restart_agent_instances" || rc=$?
  [ "$rc" -eq 0 ] && ! grep -q 'did not restart' "$scratch/err" \
    && ok "$l: deb restart of an instance its missing fence stops is not a package failure" \
    || bad "$l: deb restart_agent_instances unfenced -> rc=$rc err='$(err)'"
  plant; before="$(planted)"; rc=0; run "$(section "$spec" preun)" 1 || rc=$?
  [ "$rc" -eq 0 ] && [ "$(planted)" = "$before" ] && ! grep -q '^systemctl disable maknae-agent@' "$scratch/calls" \
    && ok "$l: rpm upgrade %preun leaves every instance enabled with its drop-in" \
    || bad "$l: rpm %preun 1 disable -> rc=$rc calls='$(calls)' left='$(planted)'"
}

spec_sources() { # $1=spec: every SourceN is declared once and every %{SOURCEn} used is declared
  awk '/^Source[0-9]+:/ {n=$1; sub(/^Source/, "", n); sub(/:$/, "", n); seen[n]++}
       {while (match($0, /%\{SOURCE[0-9]+\}/)) {u=substr($0, RSTART+8, RLENGTH-9); used[u]=1; $0=substr($0, RSTART+RLENGTH)}}
       END {for (n in seen) if (seen[n] > 1) {print "duplicate Source" n; bad=1}
            for (u in used) if (!(u in seen)) {print "undeclared %{SOURCE" u "}"; bad=1}
            exit bad}' "$1"
}
spec_sources "$repo/packaging/rpm/maknae.spec" >"$scratch/sources.out" 2>&1 \
  && ok "spec: every SourceN is unique and every %{SOURCEn} used is declared" \
  || bad "spec: sources -> $(tr '\n' ' ' <"$scratch/sources.out")"
table shipped "$repo/packaging/deb/prerm" "$repo/packaging/deb/postinst" "$repo/packaging/rpm/maknae.spec" "$repo/packaging/deb/postrm"
[ "$fail_n" -eq 0 ] || { echo "FAIL: agent-instances: $fail_n case(s) failed"; exit 1; }
cases=$pass_n
sed 's/^Source26:/Source25:/' "$repo/packaging/rpm/maknae.spec" >"$scratch/spec.dupsource"
! spec_sources "$scratch/spec.dupsource" >/dev/null 2>&1 || { echo "FAIL: agent-instances: a duplicate SourceN passed the sources check"; exit 1; }
sed 's/^Source26:/Source27:/' "$repo/packaging/rpm/maknae.spec" >"$scratch/spec.undeclared"
! spec_sources "$scratch/spec.undeclared" >/dev/null 2>&1 || { echo "FAIL: agent-instances: an undeclared %{SOURCEn} passed the sources check"; exit 1; }

# Each mutant stays valid shell and fails its own named case.
mutant() { # $1=label $2=prerm $3=postinst $4=spec $5=postrm $6=the case its failure must name
  local out
  for f in "$2" "$3" "$5"; do bash -n "$f" || { echo "FAIL: agent-instances: mutant $1 is not valid shell ($f)"; exit 1; }; done
  for sec in preun postun posttrans; do
    bash -n <(section "$4" "$sec") || { echo "FAIL: agent-instances: mutant $1's %$sec is not valid shell"; exit 1; }
  done
  out="$(table "$1" "$2" "$3" "$4" "$5" || true)"
  printf '%s\n' "$out" | grep -qF "FIXTURE-FAIL: $1: $6 ->" \
    || { echo "FAIL: agent-instances: mutant $1 did not fail '$6'"; printf '%s\n' "$out"; exit 1; }
  echo "mutant-ok: $1 fails '$6'"
  mutants=$((mutants+1))
}
mutants=0
prerm="$repo/packaging/deb/prerm"; postinst="$repo/packaging/deb/postinst"; spec="$repo/packaging/rpm/maknae.spec"
postrm="$repo/packaging/deb/postrm"
stub() { # $1=source $2=out $3=the exact line to replace with `:` [$4=the exact line it follows]
  L="$3" ST="${4:-}" awk 'ENVIRON["ST"] == "" || (!n && $0 == ENVIRON["ST"]) {on=1} on && $0 == ENVIRON["L"] {sub(/[^ ].*/, ":"); n++; on=0} {print} END {exit n != 1}' "$1" >"$2" \
    || { echo "FAIL: agent-instances: no single line '$3' to stub in $1"; exit 1; }
}

stop_line="    printf '%s\\n' \"\$units\" | xargs -r systemctl stop || rc=1"
spec_stop_line="    printf '%%s\\n' \"\$units\" | xargs -r systemctl stop || rc=1"
units_line="    units=\"\$(systemctl list-units --plain --no-legend 'maknae-agent@*.service')\" || rc=1"
list_line="    left=\"\$(systemctl list-units --plain --no-legend --state=active,activating,deactivating,reloading 'maknae-agent@*.service')\" || rc=1"
stub "$prerm" "$scratch/prerm.nostop" "$stop_line"
mutant prerm-nostop "$scratch/prerm.nostop" "$postinst" "$spec" "$postrm" "deb remove"
swallow() { # $1=source $2=out $3=line: the same line with its failure discarded
  L="$3" awk '$0 == ENVIRON["L"] {sub(/\|\| rc=1$/, "|| :"); n++} {print} END {exit n != 1}' "$1" >"$2" \
    || { echo "FAIL: agent-instances: no single line '$3' to swallow in $1"; exit 1; }
}
swallow "$prerm" "$scratch/prerm.stopswallow" "$stop_line"
mutant prerm-stopfail-ignored "$scratch/prerm.stopswallow" "$postinst" "$spec" "$postrm" "deb remove with a failed stop"
stub "$prerm" "$scratch/prerm.nolist" "$list_line"
mutant prerm-nolist "$scratch/prerm.nolist" "$postinst" "$spec" "$postrm" "deb remove with a running instance"
stub "$prerm" "$scratch/prerm.nounits" "$units_line"
mutant prerm-nounits "$scratch/prerm.nounits" "$postinst" "$spec" "$postrm" "deb remove"
awk '/^        stop_agent_instances \|\| exit 1$/ {next} {print} /^        systemctl stop maknaed.service/ {print "        stop_agent_instances || exit 1"}' "$prerm" >"$scratch/prerm.late"
grep -qx '        stop_agent_instances || exit 1' "$scratch/prerm.late" || { echo "FAIL: agent-instances: late-stop mutant lost the call"; exit 1; }
mutant prerm-late "$scratch/prerm.late" "$postinst" "$spec" "$postrm" "deb remove"

restart_line='        systemctl try-restart "$u" || [ ! -e "/etc/systemd/system/maknae-agent-fence@$id.service.d/rules.conf" ] || failed="$failed $u"'
stub "$postinst" "$scratch/postinst.norestart" "$restart_line"
mutant postinst-norestart "$prerm" "$scratch/postinst.norestart" "$spec" "$postrm" "deb restart_agent_instances"
L="$restart_line" awk '$0 == ENVIRON["L"] {print "        systemctl try-restart \"$u\" || :"; next} {print}' "$postinst" >"$scratch/postinst.swallow"
cmp -s "$postinst" "$scratch/postinst.swallow" && { echo "FAIL: agent-instances: swallow mutant changed nothing"; exit 1; }
mutant postinst-swallow "$prerm" "$scratch/postinst.swallow" "$spec" "$postrm" "deb restart_agent_instances failure"
stub "$postinst" "$scratch/postinst.noload" '            load_agent_profile || exit 1'
mutant postinst-noload "$prerm" "$scratch/postinst.noload" "$spec" "$postrm" "deb postinst wiring"
stub "$postinst" "$scratch/postinst.norestartcall" '            restart_agent_instances || exit 1'
mutant postinst-norestartcall "$prerm" "$scratch/postinst.norestartcall" "$spec" "$postrm" "deb postinst wiring"
stub "$postinst" "$scratch/postinst.loadswallow" '    return 1' 'load_agent_profile() {'
mutant postinst-loadswallow "$prerm" "$scratch/postinst.loadswallow" "$spec" "$postrm" "deb load_agent_profile failure"
stub "$postinst" "$scratch/postinst.noskip" '    [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] || return 0'
mutant postinst-noskip "$prerm" "$scratch/postinst.noskip" "$spec" "$postrm" "deb load_agent_profile"

stub "$spec" "$scratch/spec.nostop" "$spec_stop_line"
mutant spec-nostop "$prerm" "$postinst" "$scratch/spec.nostop" "$postrm" "rpm %preun 0"
swallow "$spec" "$scratch/spec.stopswallow" "$spec_stop_line"
mutant spec-stopfail-ignored "$prerm" "$postinst" "$scratch/spec.stopswallow" "$postrm" "rpm %preun 0 failed stop"
stub "$spec" "$scratch/spec.nolist" "$list_line"
mutant spec-nolist "$prerm" "$postinst" "$scratch/spec.nolist" "$postrm" "rpm %preun 0 running instance"
stub "$spec" "$scratch/spec.nounits" "$units_line"
mutant spec-nounits "$prerm" "$postinst" "$scratch/spec.nounits" "$postrm" "rpm %preun 0"
stub "$spec" "$scratch/spec.noabort" '        exit 1' '    if [ "$rc" -ne 0 ] || [ -n "$left" ]; then'
mutant spec-noabort "$prerm" "$postinst" "$scratch/spec.noabort" "$postrm" "rpm %preun 0 failed stop"
spec_restart='        systemctl try-restart "$u" || [ ! -e "/etc/systemd/system/maknae-agent-fence@$id.service.d/rules.conf" ] || echo "maknae: $u did not restart onto the new binary: run systemctl restart $u" >&2'
stub "$spec" "$scratch/spec.norestart" "$spec_restart"
mutant spec-norestart "$prerm" "$postinst" "$scratch/spec.norestart" "$postrm" "rpm %posttrans"
mutant spec-restart-unwarned "$prerm" "$postinst" "$scratch/spec.norestart" "$postrm" "rpm %posttrans failed restart"
STOP="$spec_stop_line" awk '/^%preun$/ {on=1} on && $0 == ENVIRON["STOP"] {print "    :"; next} {print} on && /^%systemd_preun / {print "if [ $1 -eq 0 ]; then"; print ENVIRON["STOP"]; print "fi"; on=0}' "$spec" >"$scratch/spec.late"
[ "$(grep -cxF -- "$spec_stop_line" "$scratch/spec.late")" -eq 1 ] && grep -qx '    :' "$scratch/spec.late" || { echo "FAIL: agent-instances: late-stop %preun mutant lost the call"; exit 1; }
mutant spec-late "$prerm" "$postinst" "$scratch/spec.late" "$postrm" "rpm %preun 0"

disable_line='        systemctl disable "$u" 2>/dev/null || :'
stub "$postrm" "$scratch/postrm.nodisable" "$disable_line" '        u="${u%.d}"'
mutant postrm-nodisable "$prerm" "$postinst" "$spec" "$scratch/postrm.nodisable" "deb disable_agent_instances"
stub "$postrm" "$scratch/postrm.keepdropin" '        rm -rf "/etc/systemd/system/$u.d"' '        rm -f "/etc/systemd/system/multi-user.target.wants/$u"'
mutant postrm-keepdropin "$prerm" "$postinst" "$spec" "$scratch/postrm.keepdropin" "deb disable_agent_instances"
stub "$postrm" "$scratch/postrm.nopurgecall" '        disable_agent_instances'
mutant postrm-nopurgecall "$prerm" "$postinst" "$spec" "$scratch/postrm.nopurgecall" "deb postrm purge wiring"
awk '{print} /^    remove\)$/ {print "        disable_agent_instances"}' "$postrm" >"$scratch/postrm.onremove"
mutant postrm-onremove "$prerm" "$postinst" "$spec" "$scratch/postrm.onremove" "deb postrm remove"
stub "$spec" "$scratch/spec.nodisable" "$disable_line" '        u="${u%%.d}"'
mutant spec-nodisable "$prerm" "$postinst" "$scratch/spec.nodisable" "$postrm" "rpm %preun 0 disable"
stub "$spec" "$scratch/spec.keeplink" '        rm -f "/etc/systemd/system/multi-user.target.wants/$u" || exit 1'
mutant spec-keeplink "$prerm" "$postinst" "$scratch/spec.keeplink" "$postrm" "rpm %preun 0 disable"
awk '/^%preun$/ {on=1} on && /^    for d in / {print "fi"; print "if :; then"} {print} /^%postun$/ {on=0}' "$spec" >"$scratch/spec.onupgrade"
stub "$spec" "$scratch/spec.keepuser" '        rm -f "$c" || exit 1'
mutant spec-keepuser "$prerm" "$postinst" "$scratch/spec.keepuser" "$postrm" "rpm %preun 0 disable"
stub "$postrm" "$scratch/postrm.keepuser" '        rm -f "$c"'
mutant postrm-keepuser "$prerm" "$postinst" "$spec" "$scratch/postrm.keepuser" "deb disable_agent_instances"
stub "$postrm" "$scratch/postrm.keepwants" '        rm -f "/etc/systemd/system/multi-user.target.wants/$u" "/etc/systemd/system/nftables.service.wants/$u"'
mutant postrm-keepfencelinks "$prerm" "$postinst" "$spec" "$scratch/postrm.keepwants" "deb disable_agent_instances"
fenced_chk='        [ -e "/etc/systemd/system/maknae-agent-fence@$id.service.d/rules.conf" ] && ( set -- /etc/systemd/system/user@*.service.d/maknae-fence-"$id".conf; [ -e "$1" ] ) && continue'
stub "$postinst" "$scratch/postinst.nofencedchk" "$fenced_chk"
mutant postinst-nofencedchk "$prerm" "$scratch/postinst.nofencedchk" "$spec" "$postrm" "deb hold_unfenced_agents fenced"
stub "$spec" "$scratch/spec.nofencedchk" "$fenced_chk"
mutant spec-nofencedchk "$prerm" "$postinst" "$scratch/spec.nofencedchk" "$postrm" "rpm %posttrans fenced"
# Each new behaviour of the hold, in both packages: the dependency, the reload, the stop, the numeric guard, a failed stop.
replace() { # $1=source $2=out $3=text $4=its replacement: exactly one line changes
  F="$3" T="$4" awk '{i = index($0, ENVIRON["F"]); if (i) {$0 = substr($0, 1, i-1) ENVIRON["T"] substr($0, i+length(ENVIRON["F"])); n++} print} END {exit n != 1}' "$1" >"$2" \
    || { echo "FAIL: agent-instances: no single '$3' to replace in $1"; exit 1; }
}
replace "$postinst" "$scratch/postinst.wants" 'Requires=maknae-agent-fence@%s' 'Wants=maknae-agent-fence@%s'
mutant postinst-wants "$prerm" "$scratch/postinst.wants" "$spec" "$postrm" "deb hold_unfenced_agents"
replace "$spec" "$scratch/spec.wants" 'Requires=maknae-agent-fence@%%s' 'Wants=maknae-agent-fence@%%s'
mutant spec-wants "$prerm" "$postinst" "$scratch/spec.wants" "$postrm" "rpm %posttrans unfenced"
stub "$postinst" "$scratch/postinst.noholdreload" '    systemctl daemon-reload || { echo "maknae: systemctl daemon-reload failed, so a user manager stopped here can start unfenced: run it by hand" >&2; rc=1; }'
mutant postinst-noholdreload "$prerm" "$scratch/postinst.noholdreload" "$spec" "$postrm" "deb hold_unfenced_agents"
replace "$postinst" "$scratch/postinst.nouserstop" 'if systemctl stop "user@$uid.service"; then' 'if :; then'
mutant postinst-nouserstop "$prerm" "$scratch/postinst.nouserstop" "$spec" "$postrm" "deb hold_unfenced_agents"
replace "$spec" "$scratch/spec.nouserstop" 'if systemctl stop "user@$uid.service"; then' 'if :; then'
mutant spec-nouserstop "$prerm" "$postinst" "$scratch/spec.nouserstop" "$postrm" "rpm %posttrans unfenced"
replace "$postinst" "$scratch/postinst.guess" '"" | *[!0-9]*)' '"")'
mutant postinst-guess "$prerm" "$scratch/postinst.guess" "$spec" "$postrm" "deb hold_unfenced_agents non-numeric User="
replace "$spec" "$scratch/spec.guess" '"" | *[!0-9]*)' '"")'
mutant spec-guess "$prerm" "$postinst" "$scratch/spec.guess" "$postrm" "rpm %posttrans non-numeric User="
stub "$postinst" "$scratch/postinst.userstopswallow" '            rc=1' "            echo \"maknae: user@\$uid.service did not stop, so agent \$id's processes keep their network access: run systemctl stop user@\$uid.service\" >&2"
mutant postinst-userstopswallow "$prerm" "$scratch/postinst.userstopswallow" "$spec" "$postrm" "deb hold_unfenced_agents failed user stop"
replace "$spec" "$scratch/spec.userstopunwarned" "run systemctl stop user@\$uid.service" "run it by hand"
mutant spec-userstopunwarned "$prerm" "$postinst" "$scratch/spec.userstopunwarned" "$postrm" "rpm %posttrans failed user stop"
stub "$postinst" "$scratch/postinst.noholdcall" '            hold_unfenced_agents || exit 1'
mutant postinst-noholdcall "$prerm" "$scratch/postinst.noholdcall" "$spec" "$postrm" "deb postinst wiring"
awk '/^    remove\)$/ {on=1} on && /^        remove_fence_user_dropins$/ {on=0; next} {print}' "$postrm" >"$scratch/postrm.removekeeps"
mutant postrm-removekeepsuser "$prerm" "$postinst" "$spec" "$scratch/postrm.removekeeps" "deb postrm remove"
stub "$spec" "$scratch/spec.noreload" '    systemctl daemon-reload || echo "maknae: systemctl daemon-reload failed; run it by hand" >&2' '%posttrans'
user_chk='( set -- /etc/systemd/system/user@*.service.d/maknae-fence-"$id".conf; [ -e "$1" ] )'
nochk() { U="$user_chk" awk '{i = index($0, ENVIRON["U"]); if (i) {$0 = substr($0, 1, i-1) ":" substr($0, i+length(ENVIRON["U"])); n++} print} END {exit n != 1}' "$1" >"$2" \
  || { echo "FAIL: agent-instances: no single user@ check in $1"; exit 1; }; }
nochk "$spec" "$scratch/spec.nouserchk"
mutant spec-nouserchk "$prerm" "$postinst" "$scratch/spec.nouserchk" "$postrm" "rpm %posttrans no user@ drop-in"
nochk "$postinst" "$scratch/postinst.nouserchk"
mutant postinst-nouserchk "$prerm" "$scratch/postinst.nouserchk" "$spec" "$postrm" "deb hold_unfenced_agents no user@ drop-in"
mutant spec-noreload "$prerm" "$postinst" "$scratch/spec.noreload" "$postrm" "rpm %posttrans"
mutant spec-onupgrade "$prerm" "$postinst" "$scratch/spec.onupgrade" "$postrm" "rpm %preun 1 disable"

echo "PASS: agent-instances: $cases cases, and $mutants mutants each fail their own case"
