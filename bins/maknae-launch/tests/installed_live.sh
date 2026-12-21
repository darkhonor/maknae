#!/usr/bin/env bash
# The host runner for installed_live.rs (#828). Test hosts only: it adds accounts, a
# registry, a trust anchor and a site key, and turns dontaudit off while it runs.
#   installed_live.sh up <test binary>   provision the host
#   installed_live.sh run [user...]      run the SELinux probe, then the suite as each person
#                                         (default: all three)
#   installed_live.sh down               remove everything up made
#   installed_live.sh selftest           prove the AVC check passes a silenced denial and fails another
set -euo pipefail
export LC_ALL=C

die() { echo "installed_live: $*" >&2; exit 1; }
say() { echo "installed_live: $*"; }
[ "$(id -u)" = 0 ] || die "run as root"

state=/var/lib/installed-live-828
libexec=/usr/local/libexec/installed-live-828
anchor=/etc/pki/ca-trust/source/anchors/installed-live-828.pem
site=/etc/maknae-launch/launch.yaml
key=/etc/maknae-launch/keys/installed-live-828.pub
kernel_socket=/run/maknae/proxy.sock
registry_name=installed-live-828-registry
registry_user=t828reg
registry_home=/var/lib/installed-live-828-registry
kernel_unit=installed-live-828-kernel
port=5443
people="t828u:unconfined_u:unconfined_t t828user:user_u:user_t t828staff:staff_u:staff_t"
registry_image=docker.io/library/registry@sha256:46faa9a1ae6813194b53921a370f2f4f8c5e1aae228a89bceafef5847a6a3278
curl_image=quay.io/curl/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c

lan_ip() { ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}'; }
reg() { systemd-run -q --machine="$registry_user@.host" --user --wait --pipe --collect /usr/bin/podman "$@"; }
policy_file() { ls /etc/selinux/targeted/policy/policy.* | sort -V | tail -1; }

cosign_flags() {
  local v major
  v="$(cosign version 2>/dev/null | awk '/GitVersion/ {print $2}')"
  major="$(sed -nE 's/^v?([0-9]+)\..*/\1/p' <<<"$v")"
  case "${major:-2}" in
    2) echo "--tlog-upload=false" ;;
    3) echo "--tlog-upload=false --use-signing-config=false --new-bundle-format=false" ;;
    *) die "cosign $v: no known signing flags" ;;
  esac
}

up() {
  local bin="${1:?usage: up <test binary>}" ip digest unsigned u se
  [ -x "$bin" ] || die "$bin is not an executable"
  [ "$(getenforce)" = Enforcing ] || die "SELinux is not enforcing"
  rpm -q maknae maknae-launch >/dev/null || die "maknae and maknae-launch are not installed"
  for t in podman cosign openssl semanage sesearch ausearch; do command -v "$t" >/dev/null || die "$t is not installed"; done
  [ ! -e "$state" ] && [ ! -e "$registry_home" ] || die "$state or $registry_home exists: run down first"
  install -d -m 0700 "$state" "$state/tls"
  ip="$(lan_ip)"; [ -n "$ip" ] || die "no LAN address"

  cp -a "$site" "$state/launch.yaml.orig"
  for s in maknaed maknae-proxy; do
    systemctl is-active --quiet "$s" && touch "$state/$s.was-active" || :
  done
  systemctl stop maknaed
  say "maknae units active during the run: $(systemctl list-units --state=active --no-legend 'maknae*' | awk '{print $1}' | tr '\n' ' ')"
  cosign version >/dev/null 2>&1 || die "cosign does not run (fapolicyd trust?)"

  openssl req -x509 -newkey rsa:3072 -nodes -days 2 -subj /CN=installed-live-828-ca \
    -keyout "$state/tls/ca.key" -out "$state/tls/ca.pem" 2>/dev/null
  openssl req -newkey rsa:3072 -nodes -subj "/CN=$ip" -keyout "$state/tls/leaf.key" -out "$state/tls/leaf.csr" 2>/dev/null
  printf 'subjectAltName=IP:%s\n' "$ip" >"$state/tls/ext"
  openssl x509 -req -in "$state/tls/leaf.csr" -CA "$state/tls/ca.pem" -CAkey "$state/tls/ca.key" -CAcreateserial \
    -days 2 -extfile "$state/tls/ext" -out "$state/tls/leaf.pem" 2>/dev/null
  chmod 0644 "$state/tls/leaf.pem" "$state/tls/leaf.key"
  install -m 0644 "$state/tls/ca.pem" "$anchor"
  update-ca-trust

  id "$registry_user" >/dev/null 2>&1 && die "$registry_user exists already"
  useradd -m -d "$registry_home" "$registry_user"
  echo "$registry_user" >>"$state/users"
  loginctl enable-linger "$registry_user"
  for _ in $(seq 50); do [ -d "/run/user/$(id -u "$registry_user")" ] && break; sleep 0.2; done
  install -d -o "$registry_user" -m 0700 "$registry_home/certs"
  install -o "$registry_user" -m 0600 "$state/tls/leaf.pem" "$state/tls/leaf.key" "$registry_home/certs/"
  for image in "$registry_image" "$curl_image"; do reg pull -q "$image" >/dev/null; done
  systemd-run -q --machine="$registry_user@.host" --user --unit="$registry_name" \
    /usr/bin/podman run --rm --name "$registry_name" -p "$ip:$port:5000" -v "$registry_home/certs:/certs:ro,Z" \
    -e REGISTRY_HTTP_TLS_CERTIFICATE=/certs/leaf.pem -e REGISTRY_HTTP_TLS_KEY=/certs/leaf.key \
    "$registry_image"
  for _ in $(seq 50); do curl -fsS --cacert "$state/tls/ca.pem" "https://$ip:$port/v2/" >/dev/null 2>&1 && break; sleep 0.2; done
  curl -fsS --cacert "$state/tls/ca.pem" "https://$ip:$port/v2/" >/dev/null || die "the registry does not answer"
  reg push -q --digestfile "$registry_home/signed.digest" "$curl_image" "$ip:$port/t828/curl:1"
  reg push -q --digestfile "$registry_home/unsigned.digest" "$curl_image" "$ip:$port/t828/unsigned:1"
  digest="$(cat "$registry_home/signed.digest")"; unsigned="$(cat "$registry_home/unsigned.digest")"

  (cd "$state" && COSIGN_PASSWORD='' cosign generate-key-pair --output-key-prefix cosign >/dev/null 2>&1)
  # shellcheck disable=SC2046
  COSIGN_PASSWORD='' cosign sign --yes --key "$state/cosign.key" $(cosign_flags) "$ip:$port/t828/curl@$digest" >/dev/null 2>&1 \
    || die "cosign could not sign $ip:$port/t828/curl@$digest"
  install -m 0644 "$state/cosign.pub" "$key"
  restorecon "$key"
  sed -e 's/^  sbom: true$/  sbom: false/' -e 's/^  allow_unencrypted: false$/  allow_unencrypted: true/' \
      -e "s|^  keys: \[\]\$|  keys:\n    - path: $key\n      format: cosign|" "$state/launch.yaml.orig" >"$site"
  grep -q "path: $key" "$site" || die "$site did not take the key"
  grep -q '^  allow_unencrypted: true$' "$site" || die "$site did not take swap.allow_unencrypted"
  say "the site file admits unencrypted swap for the run"
  restorecon "$site"

  getent passwd _maknae >/dev/null || die "the _maknae account does not exist"
  install -d -m 0755 "$libexec"
  install -m 0755 "$bin" "$libexec/installed_live"
  install -m 0755 "$bin" "$libexec/kernel"
  install -d -m 0700 "$libexec/probe" "$libexec/probe/rootfs"
  for b in podman conmon crun; do install -m 0755 "/usr/bin/$b" "$libexec/probe/$b"; done
  local c
  c="$(reg create -q "$curl_image")"
  reg export "$c" | tar -x -C "$libexec/probe/rootfs"
  reg rm -f "$c" >/dev/null
  restorecon -R "$libexec"
  chcon -R -t container_file_t "$libexec/probe/rootfs"
  chcon -t maknaed_exec_t "$libexec/kernel"
  if systemctl is-active --quiet fapolicyd; then
    fapolicyd-cli --file add "$libexec" --trust-file installed-live-828 && fapolicyd-cli --update
    touch "$state/fapolicyd"
  fi

  ssh-keygen -q -t ecdsa -b 384 -N '' -C installed-live-828 -f "$state/ssh"
  for p in $people; do
    IFS=: read -r u se _ <<<"$p"
    id "$u" >/dev/null 2>&1 && die "$u exists already"
    useradd -m -G maknae -Z "$se" "$u"
    echo "$u" >>"$state/users"
    install -d -m 0700 -o "$u" -g "$u" "/home/$u/.ssh"
    install -m 0600 -o "$u" -g "$u" "$state/ssh.pub" "/home/$u/.ssh/authorized_keys"
    restorecon -RF "/home/$u"
    loginctl enable-linger "$u"
  done

  systemd-run -q --unit="$kernel_unit" -p User=_maknae -p SupplementaryGroups=_maknae-proxy \
    -p RuntimeDirectory=maknae -p RuntimeDirectoryMode=0751 -p RuntimeDirectoryPreserve=yes \
    -E MAKNAE_828_KERNEL_SOCKET="$kernel_socket" -E MAKNAE_828_REGISTRY="$ip:$port" \
    -E MAKNAE_828_KERNEL_GID="$(getent group _maknae-proxy | cut -d: -f3)" \
    "$libexec/kernel" --ignored --exact serve_the_stand_in_kernel --nocapture --test-threads=1
  for _ in $(seq 50); do [ -S "$kernel_socket" ] && break; sleep 0.2; done
  [ -S "$kernel_socket" ] || die "the stand-in kernel did not bind $kernel_socket: $(journalctl -u "$kernel_unit" -n 20 --no-pager)"
  systemctl restart maknae-proxy
  for _ in $(seq 50); do ss -ltn 'sport = :9797' | grep -q 9797 && break; sleep 0.2; done
  ss -ltn 'sport = :9797' | grep -q 9797 || die "maknae-proxy is not listening: $(journalctl -u maknae-proxy -n 20 --no-pager)"

  {
    echo "MAKNAE_828_IMAGE=$ip:$port/t828/curl@$digest"
    echo "MAKNAE_828_UNSIGNED=$ip:$port/t828/unsigned@$unsigned"
    echo "MAKNAE_828_REGISTRY=$ip:$port"
    echo "MAKNAE_828_PROXY=127.0.0.1:9797"
  } >"$state/env"
  say "up: $(tr '\n' ' ' <"$state/env")"
}

# $1: one sesearch output line. True for a dontaudit that is unconditional, or whose
# single-boolean condition holds on this host.
rule_active() {
  local expr branch state
  [[ "$1" =~ ^dontaudit\  ]] || return 1
  [[ "$1" =~ \]:(True|False) ]] || return 0
  branch="${BASH_REMATCH[1]}"
  [[ "$1" =~ \[\ ([a-z0-9_]+)\ \]: ]] || return 1
  expr="${BASH_REMATCH[1]}"
  state="$(getsebool "$expr" 2>/dev/null | awk '{print $3}')"
  { [ "$branch" = True ] && [ "$state" = on ]; } || { [ "$branch" = False ] && [ "$state" = off ]; }
}

# stdin: audit records. Fails on a denial that touches a maknae type unless $1 dontaudits
# exactly that source, target, class and permission, or it is the direct-connection probe's
# refusal: a tool's own tcp_socket bind or name_connect, or the swapped workspace's symlink
# the runner is refused.
avc_check() {
  local pol="$1" fail=0 line st tt cls perms p rule out l
  while IFS= read -r line; do
    case "$line" in *denied*|*SELINUX_ERR*) ;; *) continue ;; esac
    st="$(sed -nE 's/.* scontext=[^:]+:[^:]+:([^: ]+).*/\1/p' <<<"$line")"
    tt="$(sed -nE 's/.* tcontext=[^:]+:[^:]+:([^: ]+).*/\1/p' <<<"$line")"
    cls="$(sed -nE 's/.* tclass=([^ ]+).*/\1/p' <<<"$line")"
    perms="$(sed -nE 's/.*denied +\{ ([^}]+) \}.*/\1/p' <<<"$line")"
    case "$line" in
      *SELINUX_ERR*) case "$line" in *maknae*) echo "DENIED: $line"; fail=1 ;; *) echo "other: $line" ;; esac; continue ;;
    esac
    if [ -z "$st" ] || [ -z "$tt" ] || [ -z "$cls" ] || [ -z "$perms" ]; then
      case "$line" in *maknae*) echo "DENIED: unparsed: $line"; fail=1 ;; *) echo "other: $line" ;; esac
      continue
    fi
    [ "$st" = maknaed_t ] && { echo "stand-in: $line"; continue; }
    case "$st $tt" in
      *maknae*) ;;
      *) echo "other: $line"; continue ;;
    esac
    for p in $perms; do
      if [ "$st $cls" = "maknae_tool_t tcp_socket" ] && { [ "$p" = bind ] || [ "$p" = name_connect ]; }; then
        echo "probe: $st $tt:$cls $p"
        continue
      fi
      if [ "$st $cls $p" = "maknae_tool_run_t lnk_file read" ] && { [ "$tt" = user_home_t ] || [ "$tt" = maknae_agent_home_t ]; } \
        && [[ "$line" =~ \ name=\"[0-9a-f]{32}\"\  ]]; then
        echo "swap: $st $tt:$cls $p"
        continue
      fi
      out="$(sesearch "$pol" --dontaudit -s "$st" -t "$tt" -c "$cls" -p "$p" 2>&1)" || {
        echo "DENIED: sesearch could not query $st $tt:$cls $p: $out"; fail=1; continue
      }
      rule=""
      while IFS= read -r l; do rule_active "$l" && { rule="$l"; break; }; done <<<"$out"
      if [ -n "$rule" ]; then
        echo "silenced: $st $tt:$cls $p by '$rule'"
      else
        echo "DENIED: $st $tt:$cls $p: $line"
        fail=1
      fi
    done
  done
  return "$fail"
}

# The tool's type with no maknae-confine, so Landlock is out of the way: a rootful run whose
# podman, conmon and crun are bin copies, so they stay unconfined_t, which may enter maknae_tool_t.
probe() { # $1=registry
  local p="$libexec/probe" rc=0
  echo | "$p/podman" --root "$p/storage" --runroot "$p/run" --tmpdir "$p/tmp" --cgroup-manager=cgroupfs \
    --runtime="$p/crun" --conmon="$p/conmon" run -i --rm --network=host \
    --security-opt label=type:maknae_tool_t --rootfs "$p/rootfs" \
    curl -sS --max-time 5 "https://$1/v2/" >/dev/null 2>&1 || rc=$?
  echo "$rc"
}

# stdin: avc_check's output for the probe's window. True when SELinux refused maknae_tool_t's
# name_connect.
probe_refused() { grep -qE '^probe: maknae_tool_t [a-z0-9_]+:tcp_socket name_connect$'; }

selftest() {
  local pol silenced loud
  pol="$(policy_file)"
  silenced='type=AVC msg=audit(1.0:1): avc:  denied  { read } for  pid=1 comm="x" scontext=system_u:system_r:maknae_launch_t:s0 tcontext=system_u:object_r:var_log_t:s0 tclass=dir permissive=0'
  loud='type=AVC msg=audit(1.0:2): avc:  denied  { write } for  pid=1 comm="x" scontext=system_u:system_r:maknae_launch_t:s0 tcontext=system_u:object_r:var_log_t:s0 tclass=dir permissive=0'
  avc_check "$pol" <<<"$silenced" >/dev/null || die "selftest: a denial the policy silences failed the check"
  if avc_check "$pol" <<<"$loud" >/dev/null; then die "selftest: a denial no rule silences passed the check"; fi
  avc_check "$pol" <<<"${loud//maknae_launch_t/maknaed_t}" >/dev/null || die "selftest: a stand-in denial failed the check"
  probe='type=AVC msg=audit(1.0:4): avc:  denied  { bind } for  pid=1 comm="nc" scontext=staff_u:staff_r:maknae_tool_t:s0:c1,c2 tcontext=staff_u:staff_r:maknae_tool_t:s0:c1,c2 tclass=tcp_socket permissive=0'
  avc_check "$pol" <<<"$probe" >/dev/null || die "selftest: the direct-connection probe's refusal failed the check"
  if avc_check "$pol" <<<"${probe/bind/listen}" >/dev/null; then die "selftest: a tool's tcp listen passed the check"; fi
  if avc_check "$pol" <<<"${probe//tclass=tcp_socket/tclass=udp_socket}" >/dev/null; then die "selftest: a tool's udp bind passed the check"; fi
  connect="${probe/\{ bind \}/\{ name_connect \}}"
  connect="${connect/tcontext=staff_u:staff_r:maknae_tool_t:s0:c1,c2/tcontext=system_u:object_r:unreserved_port_t:s0}"
  avc_check "$pol" <<<"$connect" | probe_refused || die "selftest: the probe's name_connect refusal was not seen"
  if avc_check "$pol" <<<"$probe" | probe_refused; then die "selftest: a bind refusal passed as the probe's name_connect"; fi
  if avc_check "$pol" <<<'type=AVC msg=audit(1.0:5): avc:  denied  for  pid=1 scontext=system_u:system_r:maknae_launch_t:s0' >/dev/null; then
    die "selftest: a denial naming maknae that the check cannot parse passed"
  fi
  if avc_check "$pol" <<<'type=SELINUX_ERR msg=audit(1.0:3): op=security_compute_sid invalid_context="staff_u:object_r:maknae_launch_t:s0"' >/dev/null; then
    die "selftest: a SELINUX_ERR naming maknae passed the check"
  fi
  if avc_check /nonexistent/policy <<<"$silenced" >/dev/null; then die "selftest: a policy sesearch cannot read silenced a denial"; fi
  rule_active 'dontaudit domain var_log_t:dir read;' || die "selftest: an unconditional dontaudit was not taken"
  rule_active 'Invalid policy: policy version not supported' && die "selftest: an error line was taken as a rule"
  local b on off
  b=domain_can_mmap_files
  if [ "$(getsebool "$b" | awk '{print $3}')" = on ]; then on=True off=False; else on=False off=True; fi
  rule_active "dontaudit domain var_log_t:dir write; [ $b ]:$on" || die "selftest: a dontaudit its boolean enables was not taken"
  rule_active "dontaudit domain var_log_t:dir write; [ $b ]:$off" && die "selftest: a dontaudit its boolean disables was taken"
  rule_active "dontaudit domain var_log_t:dir write; [ $b && $b ]:$on" && die "selftest: a compound condition was taken"
  window "13/45/2026 99:00:00" "$pol" >/dev/null && die "selftest: an unreadable window passed" || :
  window "$(date +%x) $(date +%T)" "$pol" >/dev/null || die "selftest: an empty window failed"
  say "selftest: pass"
}

# $1="<%x> <%T>" start, $2=saved policy. A window with no record passes; one ausearch cannot read fails.
window() {
  local out err rc
  err="$(mktemp)"
  # shellcheck disable=SC2086
  out="$(ausearch --input-logs -m AVC,USER_AVC,SELINUX_ERR -ts $1 2>"$err")" && rc=0 || rc=$?
  if [ "$rc" = 1 ] && grep -q '<no matches>' "$err"; then rm -f "$err"; echo "no denials"; return 0; fi
  [ "$rc" = 0 ] || { echo "DENIED: ausearch could not read the window ($rc): $(cat "$err")"; rm -f "$err"; return 1; }
  rm -f "$err"
  avc_check "$2" <<<"$out"
}

# A login of the person's own, so a confined person runs in their own SELinux domain and no
# descriptor of the runner's reaches them.
as_person() { # $1=user, rest: command
  local u="$1"; shift
  ssh -q -i "$state/ssh" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new \
    -o UserKnownHostsFile="$state/known_hosts" "$u@127.0.0.1" "$(printf '%q ' "$@")" </dev/null
}

run() {
  local pol u se dom uid rc=0 start since one failed="" registry seen
  [ -f "$state/env" ] || die "run up first"
  pol="$state/policy"
  cp "$(policy_file)" "$pol"
  trap 'semodule -B; say "dontaudit restored"' EXIT
  trap 'exit 130' INT TERM
  semodule -DB
  local envs=()
  while IFS= read -r line; do envs+=("$line"); done <"$state/env"
  registry="$(sed -n 's/^MAKNAE_828_REGISTRY=//p' "$state/env")"
  start="$(date +%x) $(date +%T)"
  one="$(probe "$registry")"
  seen="$(window "$start" "$pol")" || :
  echo "$seen"
  if [ "$one" = 0 ] || ! probe_refused <<<"$seen"; then
    say "== probe: FAIL: SELinux did not refuse maknae_tool_t's direct connection (curl exit $one)"; failed=" probe"; rc=1
  else
    say "== probe: SELinux refused maknae_tool_t's direct connection (curl exit $one)"
  fi
  if [ "$#" = 0 ]; then
    local all=() p
    for p in $people; do all+=("${p%%:*}"); done
    set -- "${all[@]}"
  fi
  for u in "$@"; do
    IFS=: read -r _ se dom <<<"$(tr ' ' '\n' <<<"$people" | grep "^$u:")"
    [ -n "$dom" ] || die "$u is not one of: $people"
    uid="$(id -u "$u")"
    systemctl start "user@$uid.service"
    as_person "$u" systemctl --user stop maknae-launch.service 2>/dev/null || :
    rm -rf "/run/user/$uid/maknae-launch" "/home/$u/.config/maknae-launch" "/home/$u/.local/state/maknae-launch" "/home/$u/installed-live-ws"
    start="$(date +%x) $(date +%T)"; since="$(date '+%Y-%m-%d %H:%M:%S')"
    say "== $u from $start"
    one=0
    as_person "$u" /usr/bin/env "${envs[@]}" MAKNAE_828_SEUSER="$se" MAKNAE_828_DOMAIN="$dom" "$libexec/installed_live" \
      --ignored --test-threads=1 --nocapture --exact a_cold_store_pulls_and_verifies_the_signed_image || one=1
    as_person "$u" /usr/bin/env "${envs[@]}" MAKNAE_828_SEUSER="$se" MAKNAE_828_DOMAIN="$dom" "$libexec/installed_live" \
      --ignored --test-threads=1 --nocapture --skip a_cold_store_pulls_and_verifies_the_signed_image \
      --skip serve_the_stand_in_kernel || one=1
    as_person "$u" systemctl --user stop maknae-launch.service 2>/dev/null || :
    sleep 2
    journalctl -u "$kernel_unit" --since "$since" --no-pager | grep -q "admit $registry for uid $uid identity 8280abcd" \
      || { say "the stand-in admitted no tool connection to $registry for uid $uid"; one=1; }
    seen="$(window "$start" "$pol")" || one=1
    echo "$seen"
    [ "$one" = 0 ] && say "== $u: pass" || { say "== $u: FAIL"; failed="$failed $u"; rc=1; }
  done
  [ "$rc" = 0 ] && say "run: pass" || say "run: FAIL:$failed"
  return "$rc"
}

down() {
  local u
  systemctl stop "$kernel_unit" 2>/dev/null || :
  rm -f "$kernel_socket"
  if [ -f "$state/maknae-proxy.was-active" ]; then systemctl restart maknae-proxy || :; else systemctl stop maknae-proxy || :; fi
  [ -f "$state/maknaed.was-active" ] && { systemctl start maknaed || say "maknaed did not start again"; }
  rm -f "$anchor"; update-ca-trust
  [ -f "$state/fapolicyd" ] && { fapolicyd-cli --file delete "$libexec" --trust-file installed-live-828 || :; fapolicyd-cli --update || :; }
  [ -f "$state/launch.yaml.orig" ] && { cp -a "$state/launch.yaml.orig" "$site"; restorecon "$site"; }
  rm -f "$key"
  if [ -f "$state/users" ]; then
    while IFS= read -r u; do
      find /tmp /var/tmp -maxdepth 1 -user "$u" -exec rm -rf {} + 2>/dev/null || :
      loginctl disable-linger "$u" || :
      loginctl terminate-user "$u" 2>/dev/null || :
      systemctl stop "user@$(id -u "$u").service" 2>/dev/null || :
      semanage login -d "$u" 2>/dev/null || :
      userdel -r "$u" 2>/dev/null || say "$u was not removed"
    done <"$state/users"
  fi
  rm -rf "$libexec" "$state"
  semodule -B
  say "down: done"
}

case "${1:-}" in
  up) shift; up "$@" ;;
  run) shift; run "$@" ;;
  down) down ;;
  selftest) selftest ;;
  *) die "usage: $0 up <test binary> | run [user...] | down | selftest" ;;
esac
