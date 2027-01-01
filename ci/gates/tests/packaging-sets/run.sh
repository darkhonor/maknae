#!/usr/bin/env bash
# package_set_check (#809): each package ships exactly its own manifest's binaries and its own
# asset directory's units, and a DEB ships every file of its DEB-only asset directory.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../../.." && pwd)"
. "$repo/ci/gates/lib.sh"
. "$repo/ci/gates/packaged-binaries.sh"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/maknae-packaging-sets.XXXXXXXX")"
trap 'rm -rf -- "${scratch:?}"' EXIT INT TERM

pass_n=0; fail_n=0
ok()  { printf 'fixture-ok: %s\n' "$1"; pass_n=$((pass_n+1)); }
bad() { printf 'FIXTURE-FAIL: %s\n' "$1"; fail_n=$((fail_n+1)); }

t="$scratch/t"
tree() {
  rm -rf -- "${t:?}"; mkdir -p "$t/packaging"
  cp -R "$repo/packaging/common" "$repo/packaging/launch" "$repo/packaging/rpm" "$t/packaging/"
}
d="$scratch/deb"
deb_stage() { # the launch DEB payload as build-deb.sh stages it, in $d
  local l="$t/packaging/launch"
  rm -rf -- "${d:?}"; mkdir -p "$d/DEBIAN" "$d/usr/bin" "$d/usr/lib/systemd/system/user@.service.d" "$d/usr/lib/systemd/user" "$d/etc/maknae-launch/keys"
  sed -e 's/^Version:.*/Version: 9.9.9-1/' -e 's/maknae (= [^)]*)/maknae (= 9.9.9-1)/' "$l/deb/control" >"$d/DEBIAN/control"
  cp "$l/deb/postinst" "$l/deb/prerm" "$l/deb/postrm" "$d/DEBIAN/"
  echo /etc/maknae-launch/launch.yaml >"$d/DEBIAN/conffiles"
  : >"$d/usr/bin/maknae-launch"
  mkdir -p "$d/usr/libexec/maknae"; : >"$d/usr/libexec/maknae/maknae-confine"
  cp "$l/maknae-launch@.service" "$d/usr/lib/systemd/system/"
  mkdir -p "$d/usr/lib/systemd/system/maknae-launch@.service.d"
  cp "$l/deb/maknae-launch-runtime.conf" "$d/usr/lib/systemd/system/maknae-launch@.service.d/"
  cp "$l/deb/maknae-launch-runtime@.service" "$d/usr/lib/systemd/system/"
  cp "$l/user/maknae-launch.service" "$d/usr/lib/systemd/user/"
  cp "$l/user-delegate.conf" "$d/usr/lib/systemd/system/user@.service.d/50-maknae-launch.conf"
  cp "$l/deb/launch.yaml" "$d/etc/maknae-launch/launch.yaml"
  : >"$d/usr/libexec/maknae/maknae-tool-run"
  for u in maknae-tool-run maknae-tool-run-agent; do
    cp "$l/$u.socket" "$l/$u-relay.socket" "$l/$u.service" "$d/usr/lib/systemd/system/" 2>/dev/null || :
  done
  cp "$l/maknae-launch-order@.socket" "$l/maknae-launch-relay@.socket" "$d/usr/lib/systemd/system/" 2>/dev/null || :
  mkdir -p "$d/etc/apparmor.d"
  cp "$l/deb/apparmor/usr.libexec.maknae.maknae-tool-run" "$l/deb/apparmor/maknae-tool-relay" "$d/etc/apparmor.d/" 2>/dev/null || :
}
deb_list() { (cd "$d" && find . \( -type f -o -type l \) | sed 's|^\.||') >"$1"; }
main()   { package_set_check "$1" "$t/packaging/common" "$t/packaging/common/packaged-binaries.txt"; }
launch() { package_set_check "$1" "$t/packaging/launch" "$t/packaging/launch/packaged-binaries.txt" ${2:+"$2" "$d"}; }

# $1=label $2=pass|fail $3=text the output must contain, then the command
expect() {
  local l="$1" want="$2" text="$3" rc=0 out; shift 3
  out="$("$@" 2>&1)" || rc=$?
  if [ "$want" = pass ]; then
    [ "$rc" -eq 0 ] && [[ "$out" == *"$text"* ]] && ok "$l" || bad "$l -> rc=$rc out='$out'"
  else
    [ "$rc" -ne 0 ] && [[ "$out" == *"$text"* ]] && ok "$l" || bad "$l -> rc=$rc out='$out'"
  fi
}

tree
spec="$t/packaging/rpm/maknae.spec"
spec_files "$spec" "" >"$scratch/main.list"
spec_files "$spec" maknae-launch >"$scratch/launch.list"
deb_stage; deb_list "$scratch/deb.list"
expect "shipped: the main RPM matches packaging/common" pass "set check: maknae ships" main "$scratch/main.list"
expect "shipped: the launch RPM matches packaging/launch" pass "set check: maknae-launch ships" launch "$scratch/launch.list"
expect "shipped: the launch DEB matches packaging/launch and ships deb/" pass "set check: maknae-launch ships" launch "$scratch/deb.list" deb
expect "DEB-only: the RPM check does not ask for deb/launch.yaml's variant" pass "set check: maknae-launch ships" launch "$scratch/launch.list"

runner_units="maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket maknae-tool-run.service maknae-tool-run-agent.service"
for l in "$scratch/launch.list" "$scratch/deb.list"; do
  grep -qx /usr/libexec/maknae/maknae-tool-run "$l" && ok "${l##*/}: ships /usr/libexec/maknae/maknae-tool-run" \
    || bad "${l##*/}: no /usr/libexec/maknae/maknae-tool-run"
  grep -qx /usr/libexec/maknae/maknae-confine "$l" && ok "${l##*/}: ships /usr/libexec/maknae/maknae-confine" \
    || bad "${l##*/}: no /usr/libexec/maknae/maknae-confine"
  for u in $runner_units; do
    grep -qx "/usr/lib/systemd/system/$u" "$l" && ok "${l##*/}: ships $u" || bad "${l##*/}: no $u"
  done
done
for u in maknae-tool-run maknae-tool-run-agent; do
  grep -q "^/usr/lib/systemd/system/$u.service.d/" "$scratch/deb.list" \
    && bad "deb.list: $u.service takes a drop-in" || ok "deb.list: $u.service takes no drop-in"
done
for p in usr.libexec.maknae.maknae-tool-run maknae-tool-relay; do
  grep -qx "/etc/apparmor.d/$p" "$scratch/deb.list" \
    && ok "deb.list: ships the AppArmor profile $p" || bad "deb.list: no /etc/apparmor.d/$p"
done
grep -v '^%{_libexecdir}/maknae/maknae-tool-run$' "$spec" >"$scratch/spec.norunner"
spec_files "$scratch/spec.norunner" maknae-launch >"$scratch/launch.norunner.list"
expect "a launch %files without maknae-tool-run fails" fail "/usr/libexec/maknae/maknae-tool-run" launch "$scratch/launch.norunner.list"
for u in $runner_units; do
  grep -v "^%{_unitdir}/$u\$" "$spec" >"$scratch/spec.no-$u"
  spec_files "$scratch/spec.no-$u" maknae-launch >"$scratch/launch.no-$u.list"
  expect "a launch %files without $u fails" fail "$u" launch "$scratch/launch.no-$u.list"
  grep -vx "/usr/lib/systemd/system/$u" "$scratch/deb.list" >"$scratch/deb.no-$u.list"
  expect "a DEB without $u fails" fail "$u" launch "$scratch/deb.no-$u.list" deb
done

key() { # $1=unit file $2=Key=value line: present exactly once
  [ "$(grep -cxF -- "$2" "$1")" = 1 ] && [ "$(grep -c -- "^${2%%=*}=" "$1")" = 1 ] && ok "${1##*/}: $2" || bad "${1##*/}: not exactly one '$2'"
}
lt="$t/packaging/launch"
ct="$t/packaging/common"
member() { # $1=socket unit $2=path $3=fd name $4=service $5=directory mode: a member socket only the kernel's group reaches
  local line
  for line in "ListenStream=$2" "FileDescriptorName=$3" "Service=$4" SocketUser=root SocketGroup=_maknae SocketMode=0660 \
      "DirectoryMode=$5" RemoveOnStop=yes; do
    key "$1" "$line"
  done
  [ "$(grep -c '^ListenStream=' "$1")" = 1 ] && ok "${1##*/} listens on one socket" || bad "${1##*/} listens on more than one socket"
}
member "$lt/maknae-tool-run.socket" /run/maknae-tool/run.sock order maknae-tool-run.service 0755
member "$lt/maknae-tool-run-relay.socket" /run/maknae-tool/relay.sock relay maknae-tool-run.service 0755
member "$lt/maknae-tool-run-agent.socket" /run/maknae-tool/run-agents.sock order maknae-tool-run-agent.service 0755
member "$lt/maknae-tool-run-agent-relay.socket" /run/maknae-tool/relay-agents.sock relay maknae-tool-run-agent.service 0755
member "$lt/maknae-launch-order@.socket" /run/maknae-launch-order/%i.sock order maknae-launch@%i.service 0755
member "$lt/maknae-launch-relay@.socket" /run/maknae-launch-order/%i-relay.sock relay maknae-launch@%i.service 0755
member "$ct/maknae-egress-control.socket" /run/maknae-egress/control.sock control maknae-egress.service 0751
for u in maknae-tool-run maknae-tool-run-relay maknae-tool-run-agent maknae-tool-run-agent-relay; do
  for line in Accept=no WantedBy=sockets.target; do key "$lt/$u.socket" "$line"; done
done
for u in maknae-launch-order@ maknae-launch-relay@; do
  key "$lt/$u.socket" "PartOf=maknae-launch@%i.service"
  grep -q '^WantedBy=' "$lt/$u.socket" && bad "$u.socket is enabled on its own" || ok "$u.socket starts only with an agent's helper"
done
for line in "Sockets=maknae-launch-order@%i.socket maknae-launch-relay@%i.socket" \
    "Requires=maknae-first-start.service maknae-launch-order@%i.socket maknae-launch-relay@%i.socket"; do
  key "$lt/maknae-launch@.service" "$line"
done
for line in "Sockets=maknae-egress.socket maknae-egress-control.socket" \
    "Requires=maknae-first-start.service maknae-egress.socket maknae-egress-control.socket" \
    "LoadCredentialEncrypted=maknae-egress-identity-key:/etc/maknae/private/maknae-egress-identity-key.cred"; do
  [ "$(grep -cxF -- "$line" "$ct/maknae-egress.service")" = 1 ] && ok "maknae-egress.service: $line" || bad "maknae-egress.service: not exactly one '$line'"
done
grep -q 'secret-id' "$ct/maknae-egress.service" && bad "maknae-egress.service loads a SecretID: a host that does not mint has none" \
  || ok "maknae-egress.service loads no SecretID; enroll's drop-in adds it where minting is configured"
for line in Type=oneshot RemainAfterExit=yes "ExecStart=/usr/bin/maknae first-start" SuccessExitStatus=10 After=tpm2.target; do
  key "$ct/maknae-first-start.service" "$line"
done
grep -q '^Wants=' "$ct/maknae-first-start.service" && bad "maknae-first-start.service pulls a unit in" || ok "maknae-first-start.service pulls in nothing, tpm2.target included"
[ "$(grep -cxF 'enable maknae-first-start.service' "$ct/80-maknae.preset")" = 1 ] \
  && ok "the preset enables maknae-first-start.service" || bad "the preset does not enable maknae-first-start.service once"
for u in "$ct/maknaed.service" "$ct/maknae-egress.service" "$ct/maknae-proxy.service" "$ct/maknae-agent@.service" \
    "$lt/maknae-launch@.service" "$lt/maknae-tool-run.service" "$lt/maknae-tool-run-agent.service"; do
  for k in Requires After; do
    [ "$(grep -c "^$k=" "$u")" = 1 ] && grep -q "^$k=\(.* \)\?maknae-first-start.service\( \|$\)" "$u" \
      && ok "${u##*/}: $k= names maknae-first-start.service" || bad "${u##*/}: $k= does not name maknae-first-start.service"
  done
done
for line in "RuntimeDirectory=maknae maknae-agent maknae-issue" RuntimeDirectoryMode=0751; do
  key "$ct/maknaed.service" "$line"
done
line="LoadCredentialEncrypted=maknae-internal-issuer-key:/etc/maknae/private/maknae-internal-issuer-key.cred"
[ "$(grep -cxF -- "$line" "$ct/maknaed.service")" = 1 ] && ok "maknaed.service: $line" || bad "maknaed.service: not exactly one '$line'"
grep -q 'maknaed-secret-id' "$ct/maknaed.service" && bad "maknaed.service still loads a SecretID" || ok "maknaed.service loads no SecretID"
key "$ct/maknae-egress-control.socket" BindsTo=maknae-egress.socket
key "$ct/maknae-egress.socket" Wants=maknae-egress-control.socket
grep -q '^WantedBy=' "$ct/maknae-egress-control.socket" && bad "maknae-egress-control.socket is enabled on its own" \
  || ok "maknae-egress-control.socket starts with maknae-egress.socket"
member "$ct/maknae-proxy-control.socket" /run/maknae-proxy/control.sock control maknae-proxy.service 0751
for u in "$ct/maknae-egress.service" "$ct/maknae-proxy.service" "$lt/maknae-launch@.service" "$lt/maknae-tool-run.service" "$lt/maknae-tool-run-agent.service"; do
  key "$u" RestartSec=5s
done
for line in "Sockets=maknae-proxy-control.socket" "Requires=maknae-first-start.service maknae-proxy-control.socket" User=_maknae-proxy \
    "LoadCredentialEncrypted=maknae-proxy-identity-key:/etc/maknae/private/maknae-proxy-identity-key.cred" \
    MemoryDenyWriteExecute=yes "SystemCallFilter=~@privileged @resources"; do
  [ "$(grep -cxF -- "$line" "$ct/maknae-proxy.service")" = 1 ] && ok "maknae-proxy.service: $line" || bad "maknae-proxy.service: not exactly one '$line'"
done
grep -q '^\[Install\]' "$ct/maknae-proxy-control.socket" && bad "maknae-proxy-control.socket can be enabled on its own" \
  || ok "maknae-proxy-control.socket starts only with maknae-proxy.service"
key "$ct/maknae-proxy-control.socket" PartOf=maknae-proxy.service
starts_proxy() { # $1=script: any line that enables, starts or restarts the proxy's units outright
  grep -nE '(^|[^-])\b(systemctl|deb-systemd-invoke|deb-systemd-helper)\b.*[[:space:]](enable|start|restart|reenable|reload-or-restart)[[:space:]].*maknae-proxy|%systemd_post .*maknae-proxy-control' "$1" || :
}
for f in "$repo/packaging/deb/postinst" "$spec"; do
  got="$(starts_proxy "$f")"
  [ -z "$got" ] && ok "${f##*/} neither enables nor starts the proxy's socket or service" || bad "${f##*/} starts the proxy: $got"
done
printf '%s\n' 'systemctl enable --now maknae-proxy.service' >"$scratch/starts.proxy"
[ -n "$(starts_proxy "$scratch/starts.proxy")" ] && ok "a script that enables the proxy fails the check" || bad "a script that enables the proxy passes the check"
printf '%s\n' 'systemctl try-restart maknae-proxy-control.socket maknae-proxy.service' >"$scratch/restarts.proxy"
[ -z "$(starts_proxy "$scratch/restarts.proxy")" ] && ok "a try-restart of the proxy passes the check" || bad "a try-restart of the proxy fails the check"
for f in "$repo/packaging/deb/postinst" "$repo/packaging/deb/prerm" "$spec"; do
  grep -q 'maknae-proxy-control\.socket' "$f" && ok "${f##*/} names the proxy's control socket" || bad "${f##*/} never names maknae-proxy-control.socket"
done
grep -qx '%{_unitdir}/maknae-proxy-control.socket' "$spec" && ok "the main RPM ships maknae-proxy-control.socket" || bad "the main RPM does not ship maknae-proxy-control.socket"
grep -qF '"$COMMON/maknae-proxy-control.socket"' "$repo/packaging/deb/build-deb.sh" && ok "the DEB ships maknae-proxy-control.socket" || bad "build-deb.sh does not ship maknae-proxy-control.socket"
gone="$(grep -rlE '/run/maknae-tool/agent\.sock|/run/maknae-agent/component\.sock|maknae-agent/component\\\.sock' "$repo/packaging" || :)"
[ -z "$gone" ] && ok "no unit, script or policy names /run/maknae-tool/agent.sock or the agents' component socket" \
  || bad "still named in: $gone"
for pair in "maknae-tool-run:people" "maknae-tool-run-agent:agents"; do
  IFS=: read -r u aud <<<"$pair"
  for line in "ExecStart=/usr/libexec/maknae/maknae-tool-run --audience $aud" Type=notify \
      "Requires=maknae-first-start.service $u.socket $u-relay.socket" "Sockets=$u.socket $u-relay.socket" \
      "LoadCredentialEncrypted=maknae-tool-run-$aud-identity-key:/etc/maknae/private/maknae-tool-run-$aud-identity-key.cred" \
      ProtectSystem=full PrivateTmp=yes NoNewPrivileges=yes LimitCORE=0 \
      "StateDirectory=maknae-tool-run/$aud" StateDirectoryMode=0711 "RuntimeDirectory=maknae-tool-run/$aud" \
      RuntimeDirectoryMode=0711 RuntimeDirectoryPreserve=yes Delegate=yes Restart=always \
      OOMPolicy=continue TasksMax=infinity MemoryMax=infinity MemorySwapMax=0; do
    key "$lt/$u.service" "$line"
  done
  grep -qE '^(User|DynamicUser)=' "$lt/$u.service" && bad "$u.service sets a User=: the runner is root" || ok "$u.service runs as root"
  grep -q '^RestrictSUIDSGID=' "$lt/$u.service" && bad "$u.service sets RestrictSUIDSGID: an image with a setgid directory cannot be unpacked" \
    || ok "$u.service leaves RestrictSUIDSGID unset"
done
for u in "$lt/maknae-launch@.service" "$lt/user/maknae-launch.service"; do
  for line in MemoryMax=4G MemorySwapMax=0 CPUQuota=200% TasksMax=4096 Delegate=yes; do
    key "$u" "$line"
  done
done
requirements() { # $1=requirements page: its per-uid table names each bound the helper units set, and the launch limit
  local page="$1" k v n
  for k in MemoryMax MemorySwapMax CPUQuota TasksMax; do
    v="$(awk -F= -v k="$k" '$1 == k { print $2; exit }' "$lt/maknae-launch@.service")"
    [ -n "$v" ] || { echo "the agents' unit sets no $k"; return 1; }
    grep -qF "| \`$k=$v\` |" "$page" || { echo "the requirements page does not state $k=$v"; return 1; }
  done
  n="$(sed -n 's/^pub const MAX_CONCURRENT_LAUNCHES: usize = \([0-9]*\);$/\1/p' "$repo/crates/maknae-launch-gate/src/lib.rs")"
  [ -n "$n" ] && grep -qF "| \`MAX_CONCURRENT_LAUNCHES\` ($n) |" "$page" || { echo "the requirements page does not state MAX_CONCURRENT_LAUNCHES ($n)"; return 1; }
}
why="$(requirements "$repo/docs/requirements.md")" && ok "the requirements page states the helper units' bounds and the launch limit" || bad "$why"
sed 's/`MemorySwapMax=0`/`MemorySwapMax=1G`/' "$repo/docs/requirements.md" >"$scratch/requirements.md"
requirements "$scratch/requirements.md" >/dev/null && bad "a requirements page with another swap bound passes" || ok "a requirements page with another swap bound fails"
[ -e "$lt/deb/maknae-tool-run-crun.conf" ] && bad "deb/maknae-tool-run-crun.conf still exists" || ok "no Debian runner drop-in"
px="$repo/packaging/deb/apparmor/usr.bin.maknae-proxy"
for line in '@{PROC}/@{pid}/net/' '@{PROC}/@{pid}/net/tcp' '@{PROC}/@{pid}/net/tcp6' \
    '/etc/maknae/proxy/' '/etc/maknae/proxy/**' '/etc/maknae-external/' '/etc/maknae-external/external.yaml' \
    '@{run}/credentials/maknae-proxy.service/' '@{run}/credentials/maknae-proxy.service/**'; do
  awk '{$1=$1};1' "$px" | grep -qxF "$line r," \
    && ok "the proxy's profile reads $line" || bad "$px does not grant '$line r'"
done
awk '{$1=$1};1' "$px" | grep -qxF 'deny /etc/maknae/proxy/** rwklx,' && bad "the proxy's profile denies its own login files" || ok "the proxy's profile does not deny /etc/maknae/proxy"
awk '{$1=$1};1' "$repo/packaging/deb/apparmor/usr.bin.maknaed" | grep -qxF '/run/maknae-proxy/control.sock rw,' \
  && ok "the kernel's profile reaches the proxy's control socket" || bad "usr.bin.maknaed does not grant '/run/maknae-proxy/control.sock rw'"
aa="$lt/deb/apparmor/usr.libexec.maknae.maknae-tool-run"
grep -qxF 'profile maknae-tool-run /usr/libexec/maknae/maknae-tool-run flags=(unconfined) {' "$aa" \
  && ok "the runner's profile attaches to the runner in unconfined mode" || bad "$aa does not attach maknae-tool-run in flags=(unconfined)"
grep -qxF 'profile maknae-tool-run /usr/libexec/maknae/maknae-tool-run flags=(unconfined) {' "$aa" && [ "$(grep -cvE '^(abi |include |profile |\}|$)' "$aa")" = 0 ] \
  && ok "the runner's profile grants nothing beyond unconfined mode" || bad "$aa holds rules besides its profile line"
ra="$lt/deb/apparmor/maknae-tool-relay"
grep -qxF 'profile maknae-tool-relay flags=(enforce) {' "$ra" \
  && ok "the relay's profile is named, unattached and enforced" || bad "$ra is not 'profile maknae-tool-relay flags=(enforce) {'"
relay_rules='/usr/bin/maknae-launch mr,
network inet stream,
unix (accept, receive, send, getattr, getopt, setopt, shutdown) type=stream,
signal (receive) set=(kill, term) peer=maknae-tool-run,
deny capability,
deny network inet6,
deny network inet dgram,
deny network inet raw,
deny /** w,
deny /** x,
deny ptrace,
deny mount,'
[ "$(grep -vE '^(abi <abi/4\.0>,|include <tunables/global>|profile maknae-tool-relay flags=\(enforce\) \{|  include <abstractions/base>|\})$|^$' "$ra" | sed 's/^  //')" = "$relay_rules" ] \
  && ok "maknae-tool-relay holds exactly its pinned rules" || bad "maknae-tool-relay's rules are not exactly the pinned set"
for p in usr.libexec.maknae.maknae-tool-run maknae-tool-relay; do
  for f in postinst prerm; do
    case "$f" in postinst) want="apparmor_parser -r /etc/apparmor.d/$p " ;; prerm) want="apparmor_parser -R /etc/apparmor.d/$p " ;; esac
    grep -qF "$want" "$lt/deb/$f" && ok "deb/$f: $want" || bad "deb/$f does not run $want"
  done
done
rootful_fn='rootful() { mode="$(/usr/libexec/maknae/maknae-tool-run --mode)" || mode=; [ "$mode" = rootful ]; }'
guarded() { # $1=script: the sockets are enabled only under rootful, and disabled otherwise
  awk -v fn="$rootful_fn" '
    { line = $0; sub(/^[[:space:]]+/, "", line) }
    $0 == fn { defined = 1 }
    line == "if rootful; then" { depth = 1; ind = index($0, "i"); branch = "yes"; next }
    depth && line == "else" && index($0, "e") == ind { branch = "no"; next }
    depth && line == "fi" && index($0, "f") == ind { depth = 0; branch = ""; next }
    /^[[:space:]]*(if )?systemctl enable .*maknae-tool-run/ { enables++; if (branch != "yes") stray = 1 }
    /^[[:space:]]*systemctl disable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket / { if (branch == "no") disables++ }
    END { exit !(defined && enables == 1 && !stray && disables == 1) }' "$1"
}
for f in "$lt/deb/postinst" "$spec"; do
  guarded "$f" && ok "${f##*/} enables the runner sockets only when runtime.mode is rootful, and disables them otherwise" \
    || bad "${f##*/} does not enable the runner sockets under rootful() alone and disable them otherwise"
done
upgrade_relay='if systemctl is-enabled --quiet "$r.socket" && ! systemctl is-enabled --quiet "$r-relay.socket"; then'
for f in "$lt/deb/postinst" "$spec"; do
  grep -q "^ *for r in maknae-tool-run maknae-tool-run-agent; do$" "$f" && grep -qF "$upgrade_relay" "$f" \
    && grep -qF 'systemctl enable --now "$r-relay.socket" || echo ' "$f" \
    && ok "${f##*/} enables a runner's relay socket on upgrade when its order socket is enabled" \
    || bad "${f##*/} does not enable a missing relay socket beside an enabled order socket"
done
sed 's/^\( *\)if rootful; then$/\1if true; then/' "$lt/deb/postinst" >"$scratch/postinst.unguarded"
guarded "$scratch/postinst.unguarded" && bad "an unguarded enable passes the guard check" || ok "an unguarded enable fails the guard check"
sed 's|^rootful() .*|rootful() { grep -q "mode: rootful" /etc/maknae-launch/launch.yaml; }|' "$lt/deb/postinst" >"$scratch/postinst.reader"
guarded "$scratch/postinst.reader" && bad "a rootful() that does not ask the runner passes the guard check" || ok "a rootful() that does not ask the runner fails the guard check"
disabled_reason() { # $1=script $2=--mode stub body, or absent; the else branch's message when disable fails
  local b="$scratch/branch" m="$scratch/branch/mode"
  rm -rf -- "${b:?}"; mkdir -p "$b/bin"
  printf '#!/bin/sh\nexit 1\n' >"$b/bin/systemctl"; printf '#!/bin/sh\n:\n' >"$b/bin/rm"
  if [ "$2" = absent ]; then m="$b/absent"; else printf '#!/bin/sh\n%s\n' "$2" >"$m"; chmod 0755 "$m"; fi
  chmod 0755 "$b/bin/systemctl" "$b/bin/rm"
  awk '/^ *rootful\(\) \{/ { print }
    /^ *if rootful; then$/ { on = 1; ind = index($0, "i") }
    on { print }
    on && /^ *fi$/ && index($0, "f") == ind { on = 0 }' "$1" | sed "s|/usr/libexec/maknae/maknae-tool-run|$m|" >"$b/run.sh"
  PATH="$b/bin:/usr/bin:/bin" bash "$b/run.sh" 2>&1 >/dev/null | grep '^maknae-launch:' || :
}
for f in "$lt/deb/postinst" "$spec"; do
  for c in "echo rootless|runtime.mode is rootless, but" \
           "echo refused >&2; exit 1|maknae-tool-run --mode gave no answer, but" \
           "absent|maknae-tool-run --mode gave no answer, but"; do
    got="$(disabled_reason "$f" "${c%%|*}")"
    [[ "$got" == "maknae-launch: ${c#*|}"* ]] && ok "${f##*/}: --mode '${c%%|*}' is reported as '${c#*|}'" \
      || bad "${f##*/}: --mode '${c%%|*}' is reported as '$got'"
  done
done

removal() { # $1=deb|rpm $2=stuck|stopped: run the launch removal script; print the runner calls and whether the marker is left
  local b="$scratch/removal" helpers=""
  rm -rf -- "${b:?}"; mkdir -p "$b/bin" "$b/state"
  [ "$2" = stuck ] && helpers='maknae-launch@1000.service loaded active running'
  : >"$b/state/sockets-enabled"
  cat >"$b/bin/systemctl" <<STUB
#!/bin/bash
echo "\$*" >>"$b/calls"
case "\$*" in
  "show -P LoadState maknae-launch@0.service") echo masked ;;
  *"list-units"*"maknae-launch@*.service"*) echo "$helpers" ;;
  *"list-units"*) : ;;
esac
STUB
  chmod 0755 "$b/bin/systemctl"
  case "$1" in
    deb) sed "s|/var/lib/maknae-tool-run/sockets-enabled|$b/state/sockets-enabled|g" "$lt/deb/prerm" >"$b/run.sh"; set -- remove ;;
    rpm) awk '$0 == "%preun -n maknae-launch" { on = 1; next } on && /^%(pre|post|preun|postun|posttrans|files|changelog|package|description)( |$)/ { on = 0 } on' "$spec" \
           | sed -e 's/%%/%/g' -e "s|/var/lib/maknae-tool-run/sockets-enabled|$b/state/sockets-enabled|g" >"$b/run.sh"; set -- 0 ;;
  esac
  PATH="$b/bin:/usr/bin:/bin" bash "$b/run.sh" "$@" >/dev/null 2>&1 && echo "exit 0" || echo "exit $?"
  grep 'maknae-tool-run' "$b/calls" || :
  [ -e "$b/state/sockets-enabled" ] && echo "marker left" || echo "marker gone"
}
for pkg in deb rpm; do
  got="$(removal "$pkg" stuck)"
  case "$got" in
    *"exit 1"*"marker left"*) grep -q '^disable --now maknae-tool-run' <<<"$got" \
        && bad "$pkg: an aborted removal disables the runner sockets: ${got//$'\n'/; }" \
        || ok "$pkg: an aborted removal leaves the runner sockets and their marker" ;;
    *) bad "$pkg: an aborted removal is not aborted with the marker left: ${got//$'\n'/; }" ;;
  esac
  got="$(removal "$pkg" stopped)"
  [[ "$got" == *"exit 0"*"disable --now maknae-tool-run.socket"*"marker gone"* ]] \
    && ok "$pkg: a removal whose helpers stop disables the runner sockets and removes the marker" \
    || bad "$pkg: a completed removal leaves the runner sockets: ${got//$'\n'/; }"
done
before_rootful() { # $1=script $2=the start of a line that must come before the rootful block
  W="$2" awk 'index($0, ENVIRON["W"]) == 1 && !at { at = NR } /^ *if rootful; then$/ && !seen { seen = NR } END { exit !(at && seen && at < seen) }' "$1"
}
post="$scratch/post.rpm"; awk '$0 == "%post -n maknae-launch" { on = 1; next } on && /^%(pre|post|preun|postun|posttrans|files|changelog|package|description)( |$)/ { on = 0 } on' "$spec" >"$post"
relabel='restorecon -R %{_sysconfdir}/maknae-launch /run/maknae-launch %{_localstatedir}/lib/maknae-launch %{_bindir}/maknae-launch %{_libexecdir}/maknae/maknae-confine %{_libexecdir}/maknae/maknae-tool-run /run/maknae-tool /run/maknae-tool-run %{_localstatedir}/lib/maknae-tool-run '
before_rootful "$post" "$relabel" && ok "the RPM relabels the runner and its trees before it can start the runner sockets" \
  || bad "the RPM's %post enables the runner sockets before restorecon relabels the runner"
W="$relabel" awk '$0 == "mkdir -p /var/lib/maknae-tool-run" && !m { m = NR } index($0, ENVIRON["W"]) == 1 && !r { r = NR } END { exit !(m && r && m < r) }' "$post" \
  && ok "the RPM makes the runner's state tree before restorecon labels it" || bad "the RPM's %post does not make /var/lib/maknae-tool-run before the relabel"
awk 'p && $0 ~ /^ *restorecon \/var\/lib\/maknae-tool-run\/sockets-enabled / { ok = 1 } { p = ($0 ~ /^ *: >\/var\/lib\/maknae-tool-run\/sockets-enabled$/) } END { exit !ok }' "$post" \
  && ok "the RPM labels the sockets-enabled record it writes after the relabel" || bad "the RPM's %post leaves sockets-enabled with its parent's type"
grep -q 'mkdir -p /var/lib/maknae-tool-run &&' "$post" && bad "the RPM still makes the state tree after the sockets start" \
  || ok "the RPM makes no runner tree after the sockets start"
el9='%if 0%{?rhel} == 9'
before_rootful "$post" "$el9" && grep -qx '    setsebool -P maknae_tool_run_tmpfs_credentials on || echo "maknae-launch: setsebool -P maknae_tool_run_tmpfs_credentials on failed; the root runners and the agent helpers cannot read their credentials until it is set" >&2' "$post" \
  && ok "an el9 RPM lets the root runners and the agent helpers read their tmpfs_t credentials before it can start the runner sockets" \
  || bad "the RPM's %post does not set maknae_tool_run_tmpfs_credentials on el9 before the rootful block"
before_rootful "$lt/deb/postinst" '            apparmor_parser -r /etc/apparmor.d/usr.libexec.maknae.maknae-tool-run ' \
  && ok "the DEB loads the runner's AppArmor profile before it can start the runner sockets" \
  || bad "the DEB's postinst enables the runner sockets before the runner's profile is loaded"
grep -vF "$relabel" "$post" >"$scratch/post.late"; grep -F "$relabel" "$post" >>"$scratch/post.late" || :
before_rootful "$scratch/post.late" "$relabel" \
  && bad "a restorecon after the rootful block passes the order check" || ok "a restorecon after the rootful block fails the order check"

: >"$t/packaging/launch/maknae-launch-extra.service"
expect "an extra launch unit the subpackage does not ship fails, naming the package" fail "package maknae-launch" launch "$scratch/launch.list"
expect "an extra launch unit fails the DEB too" fail "maknae-launch-extra.service" launch "$scratch/deb.list" deb
tree; deb_stage

awk '{print} $0 == "%files" {print "%{_unitdir}/maknae-launch@.service"}' "$spec" >"$scratch/spec.mainunit"
spec_files "$scratch/spec.mainunit" "" >"$scratch/main.unit.list"
expect "a launch unit in the main %files fails" fail "package maknae:" main "$scratch/main.unit.list"
awk '{print} $0 == "%files" {print "%{_bindir}/maknae-launch"}' "$spec" >"$scratch/spec.mainbin"
spec_files "$scratch/spec.mainbin" "" >"$scratch/main.bin.list"
expect "the launch binary in the main %files fails" fail "package maknae:" main "$scratch/main.bin.list"
grep -v '^%{_bindir}/maknae-launch$' "$spec" >"$scratch/spec.nobin"
spec_files "$scratch/spec.nobin" maknae-launch >"$scratch/launch.nobin.list"
expect "a launch %files without its binary fails" fail "package maknae-launch" launch "$scratch/launch.nobin.list"
grep -v '^%{_libexecdir}/maknae/maknae-confine$' "$spec" >"$scratch/spec.noconfine"
spec_files "$scratch/spec.noconfine" maknae-launch >"$scratch/launch.noconfine.list"
expect "a launch %files without maknae-confine fails" fail "/usr/libexec/maknae/maknae-confine" launch "$scratch/launch.noconfine.list"
sed 's|^%{_libexecdir}/maknae/maknae-confine$|%{_bindir}/maknae-confine|' "$spec" >"$scratch/spec.binconfine"
spec_files "$scratch/spec.binconfine" maknae-launch >"$scratch/launch.binconfine.list"
expect "maknae-confine shipped in /usr/bin fails" fail "/usr/bin/maknae-confine" launch "$scratch/launch.binconfine.list"
grep -v '^/usr/libexec/maknae/maknae-confine$' "$scratch/deb.list" >"$scratch/deb.noconfine.list"
expect "a DEB without maknae-confine fails" fail "/usr/libexec/maknae/maknae-confine" launch "$scratch/deb.noconfine.list" deb
grep -v '^%{_unitdir}/maknae-launch@.service$' "$spec" >"$scratch/spec.nounit"
spec_files "$scratch/spec.nounit" maknae-launch >"$scratch/launch.nounit.list"
expect "a launch %files without its unit fails" fail "maknae-launch@.service" launch "$scratch/launch.nounit.list"

grep -v '^%{_userunitdir}/maknae-launch.service$' "$spec" >"$scratch/spec.nouser"
spec_files "$scratch/spec.nouser" maknae-launch >"$scratch/launch.nouser.list"
expect "a launch %files without the person's user unit fails" fail "user/maknae-launch.service" launch "$scratch/launch.nouser.list"
sed 's|^%{_userunitdir}/maknae-launch.service$|%{_unitdir}/maknae-launch.service|' "$spec" >"$scratch/spec.sysuser"
spec_files "$scratch/spec.sysuser" maknae-launch >"$scratch/launch.sysuser.list"
expect "the person's unit shipped as a system unit fails" fail "user/maknae-launch.service" launch "$scratch/launch.sysuser.list"
grep -v '^/usr/lib/systemd/user/maknae-launch.service$' "$scratch/deb.list" >"$scratch/deb.nouser.list"
expect "a DEB without the person's user unit fails" fail "user/maknae-launch.service" launch "$scratch/deb.nouser.list" deb
for l in "$scratch/launch.list" "$scratch/deb.list"; do
  grep -qx '/usr/lib/systemd/system/user@.service.d/50-maknae-launch.conf' "$l" \
    && ok "${l##*/}: ships the user managers' delegation drop-in" || bad "${l##*/}: no user@.service.d/50-maknae-launch.conf"
done
grep -qx 'User=%i' "$t/packaging/launch/deb/maknae-launch-runtime@.service" \
  && ok "the Debian runtime-folder unit runs as the helper's uid, not root" || bad "maknae-launch-runtime@.service has no User=%i"
grep -qxF 'Delegate=cpu memory pids' "$t/packaging/launch/user-delegate.conf" \
  && ok "user managers delegate cpu, memory and pids" || bad "user-delegate.conf does not delegate cpu memory pids"

grep -v '^/etc/maknae-launch/launch.yaml$' "$scratch/deb.list" >"$scratch/deb.noyaml.list"
expect "deb/launch.yaml missing from the DEB staging fails" fail "deb/launch.yaml is not in its payload" launch "$scratch/deb.noyaml.list" deb
grep -v '^/usr/lib/systemd/system/maknae-launch-runtime@.service$' "$scratch/deb.list" >"$scratch/deb.nort.list"
expect "a DEB without deb/'s unit fails, naming it" fail "maknae-launch-runtime@.service" launch "$scratch/deb.nort.list" deb
cp "$t/packaging/launch/launch.yaml" "$d/etc/maknae-launch/launch.yaml"
expect "the RPM's launch.yaml staged in the DEB fails" fail "/etc/maknae-launch/launch.yaml is not deb/launch.yaml" launch "$scratch/deb.list" deb
deb_stage; printf 'exit 1\n' >>"$d/DEBIAN/prerm"
expect "a staged prerm that differs from deb/prerm fails" fail "/DEBIAN/prerm is not deb/prerm" launch "$scratch/deb.list" deb
deb_stage; sed 's/, uidmap$//' "$d/DEBIAN/control" >"$d/DEBIAN/c" && mv "$d/DEBIAN/c" "$d/DEBIAN/control"
expect "a staged control that drops a dependency fails" fail "/DEBIAN/control is not deb/control" launch "$scratch/deb.list" deb
deb_stage
expect "a stamped control is not a difference" pass "each matching its source" launch "$scratch/deb.list" deb

printf '%s\n' '%{_unknowndir}/x' >>"$scratch/launch.macro.list"; cat "$scratch/launch.list" >>"$scratch/launch.macro.list"
expect "an unexpanded macro fails" fail "unexpanded" launch "$scratch/launch.macro.list"
: >"$scratch/empty.list"
expect "an empty shipped list fails" fail "absent or empty" launch "$scratch/empty.list"
expect "an asset directory no package owns fails" fail "no package owns" \
  package_set_check "$scratch/launch.list" "$t/packaging/rpm" "$t/packaging/launch/packaged-binaries.txt"
expect "a %files section the spec does not have fails" fail "" spec_files "$spec" maknae-nothing
for pkg in "" maknae-launch; do
  expect "shipped: ${pkg:-maknae} owns /usr/libexec/maknae" pass "dir check:" libexec_dir_check "$spec" "$pkg"
done
grep -vx '%dir %{_libexecdir}/maknae' "$spec" >"$scratch/spec.nolibexecdir"
expect "a launch %files that ships maknae-confine without owning its directory fails" fail "without owning it" \
  libexec_dir_check "$scratch/spec.nolibexecdir" maknae-launch
expect "a main %files that ships the port helper without owning its directory fails" fail "without owning it" \
  libexec_dir_check "$scratch/spec.nolibexecdir" ""
expect "a %files section the spec does not have fails the dir check" fail "no %files" libexec_dir_check "$spec" maknae-nothing

m="$t/packaging/launch/packaged-binaries.txt"
[ "$(packaged_dir "$m" maknae-confine)" = /usr/libexec/maknae ] && [ "$(packaged_dir "$m" maknae-launch)" = /usr/bin ] \
  && ok "the manifest names each binary's install directory, /usr/bin by default" || bad "packaged_dir misreads $m"
expect "a binary the manifest does not name has no directory" fail "" packaged_dir "$m" sentinel-811-absent
for line in 'maknae-confine usr/libexec/maknae' 'maknae-confine /usr/libexec/maknae extra' 'maknae-confine /usr/../etc'; do
  printf '%s\n' "$line" >"$scratch/manifest.bad"
  expect "a manifest line '$line' is refused" fail "not '<binary> [<install directory>]'" packaged_binaries "$repo" "$scratch/manifest.bad"
done

for f in "$repo"/packaging/*/*.fapolicyd.trust; do
  expect "shipped: ${f#"$repo"/} is only comments and records" pass "trust check:" trust_fragment_check "$f"
done
printf '%s\n' '# a comment' '' "/usr/bin/x 12 $(printf '%064d' 0 | tr 0 a)" >"$scratch/trust.ok"
expect "a record and a comment pass the trust check" pass "trust check:" trust_fragment_check "$scratch/trust.ok"
printf '%s\n' '/usr/bin/maknae-launch is trusted through the rpmdb backend' >"$scratch/trust.prose"
expect "an uncommented prose line in a trust fragment fails" fail "not a comment" trust_fragment_check "$scratch/trust.prose"
printf '%s\n' '/usr/bin/maknae-launch' >"$scratch/trust.bare"
expect "a bare path in a trust fragment fails" fail "not a comment" trust_fragment_check "$scratch/trust.bare"
printf '%s\n' "/usr/bin/x 12 $(printf '%063d' 0)" >"$scratch/trust.short"
expect "a record whose hash is not 64 hex digits fails" fail "not a comment" trust_fragment_check "$scratch/trust.short"

[ "$fail_n" -eq 0 ] || { echo "FAIL: packaging-sets: $fail_n case(s) failed"; exit 1; }
echo "PASS: packaging-sets: $pass_n cases"
