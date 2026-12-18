#!/usr/bin/env bash
# The host runner for installed_live.rs (#828). Test hosts only: it adds accounts, a
# registry, a trust anchor and a site key, and turns dontaudit off while it runs.
#   installed_live.sh up <test binary>   provision the host
#   installed_live.sh run [user...]      run the SELinux probe, then the suite as each person
#                                         (default: all three)
#   installed_live.sh down               remove everything up made
#   installed_live.sh selftest           prove the AVC check passes a silenced denial and fails another
#   installed_live.sh rootful-up <test binary>   provision the rootful runner's suite (#845)
#   installed_live.sh rootful-run [people|agents...]   run it as the person and as the agent
#                                         (MAKNAE_845_ONLY=<test filter> narrows it)
#   installed_live.sh rootful-down       remove everything rootful-up made and restore the host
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
      --skip serve_the_stand_in_kernel --skip rootful:: || one=1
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

r_state=/var/lib/installed-live-845
r_libexec=/usr/local/libexec/installed-live-845
r_run=/run/installed-live-845
r_exec_log=/run/maknae-tool-run/installed-live-845.exec
r_person="${MAKNAE_845_PERSON:-byeori}"
r_agent=hobi
r_other=t845o
r_reg_user=t845reg
r_reg_home=/var/lib/installed-live-845-registry
r_kernel_unit=installed-live-845-kernel
r_signer_unit=installed-live-845-signer
r_registry_unit=installed-live-845-registry
r_key=/etc/maknae-launch/keys/installed-live-845.pub
r_foreign="/home/$r_other/sentinel-845-private/target"
r_marker=installed-live-845
r_no_one=4000000000

el() { [ -f /etc/redhat-release ]; }
r_podman() { podman --root "$r_state/store" --runroot "$r_state/runroot" --tmpdir "$r_state/tmp" "$@"; }
r_anchor() { if el; then echo /etc/pki/ca-trust/source/anchors/installed-live-845.pem; else echo /usr/local/share/ca-certificates/installed-live-845.crt; fi; }
r_update_trust() { if el; then update-ca-trust; else update-ca-certificates >/dev/null; fi; }
r_runner() { case "$1" in people) echo maknae-tool-run.service ;; agents) echo maknae-tool-run-agent.service ;; *) die "no audience $1" ;; esac; }

# Logs each podman and cosign the runner starts, with the cgroup it runs in, then runs it.
r_exec_watch() {
  cat <<WATCH
#!/bin/sh
n="\${0##*/}"
line="\$(sed -n 's/^0:://p' /proc/self/cgroup)	\$n"
for a in "\$@"; do line="\$line \$a"; done
printf '%s\\n' "\$line" >>$r_exec_log
exec "$r_libexec/real-\$n" "\$@"
WATCH
}

r_observe() {
  cat <<OBS
#!/bin/bash
# The root side of the rootful suite's checks (#845): a fixed set of reads and acts, nothing else.
set -euo pipefail
cd /
export LC_ALL=C
other=$r_other
foreign=$r_foreign
person=$r_person
agent=$r_agent
OBS
  cat <<'OBS'
fail() { echo "observe: $*" >&2; exit 2; }
aud() { case "$1" in people) echo maknae-tool-run.service ;; agents) echo maknae-tool-run-agent.service ;; *) fail "no audience $1" ;; esac; }
num() { [[ "$1" =~ ^[0-9]+$ ]] || fail "not a number: $1"; }
caller_uid() { num "$1"; [ "$1" = "$(id -u "$person")" ] || [ "$1" = "$(id -u "$agent")" ] || fail "uid $1 is not the rig's person or agent"; }
under() {
  local p; p="$(realpath -m -- "$1")"
  case "$p" in /run/maknae-tool-run/*) echo "$p" ;; *) fail "$1 is not under /run/maknae-tool-run" ;; esac
}
as_other() { runuser -u "$other" -- "$@"; }
direct=/usr/local/libexec/installed-live-845/direct
helper_cg() {
  case "$1" in
    people) systemctl --user -M "$person@" show -p ControlGroup --value maknae-launch.service ;;
    agents) systemctl show -p ControlGroup --value "maknae-launch@$(id -u "$agent").service" ;;
  esac
}
case "${1:-}" in
  state)
    unit="$(aud "$2")"; caller_uid "$3"; [[ "$4" =~ ^[0-9a-f]{32}$ ]] || fail "not an invocation: $4"
    for pair in "run-dir:/run/maknae-tool-run/$2/$3/$4" "launch-root:/var/lib/maknae-tool-run/$2/$3/launches/$4"; do
      if [ -e "${pair#*:}" ]; then echo "${pair%%:*} present"; else echo "${pair%%:*} absent"; fi
    done
    cg="/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")/launches/$3/$4"
    if [ -d "$cg" ]; then
      echo "cgroup present"
      procs="$(find "$cg" -name cgroup.procs -exec cat {} + | tr '\n' ' ')"
      echo "processes ${procs:-none}"
    else
      echo "cgroup absent"; echo "processes none"
    fi ;;
  await-enabled)
    unit="$(aud "$2")"; caller_uid "$3"; [[ "${4:-}" =~ ^[0-9a-f]{32}$ ]] || fail "not an invocation: ${4:-}"
    cg="/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")/launches/$3/$4"
    end=$((SECONDS + 60))
    until [ -s "$cg/cgroup.subtree_control" ] || [ -n "$(cat "$cg/cgroup.subtree_control" 2>/dev/null)" ]; do
      [ "$SECONDS" -lt "$end" ] || fail "$cg never enabled its controllers"
    done ;;
  relays)
    caller_uid "$2"
    left="$(pgrep -u "$2" -a -f 'maknae-confine|maknae-launch relay' || :)"
    echo "${left:-none}" ;;
  pull-port)
    caller_uid "$2"
    for pid in $(pgrep -u "$2" -f 'maknae-launch relay --listen-stdin --upstream' || :); do
      ino="$(readlink "/proc/$pid/fd/0" 2>/dev/null | sed -n 's/^socket:\[\([0-9]*\)\]$/\1/p')"
      [ -n "$ino" ] || continue
      hexport="$(awk -v ino="$ino" '$4 == "0A" && $10 == ino { split($2, a, ":"); print a[2] }' /proc/net/tcp)"
      [ -z "$hexport" ] || echo $((16#$hexport))
    done ;;
  other-proxy)
    num "$2"; [[ "${3:-}" =~ ^[0-9.]+:[0-9]+$ ]] || fail "not an address: ${3:-}"
    as_other /usr/bin/python3 -I -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 10)
s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (sys.argv[2], sys.argv[2])).encode())
print(s.recv(4096).decode(errors="replace").splitlines()[0])' "$2" "$3" ;;
  witness)
    [ "$#" = 1 ] || fail "witness takes no arguments"
    ip="$(ip -4 route get 192.0.2.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')"
    case "$ip" in ""|127.*) fail "no default-route address: ${ip:-none}" ;; esac
    exec /usr/bin/timeout -s KILL 310 /usr/bin/python3 -I -c '
import os, select, socket, sys, time
s = socket.create_server((sys.argv[1], 9798))
socket.create_connection((sys.argv[1], 9798), 3).close()
print("%s:9798" % sys.argv[1], flush=True)
end = time.monotonic() + 300
while time.monotonic() < end:
    r = select.select([s, 0], [], [], 5)[0]
    if 0 in r:
        if not os.read(0, 1):
            break
        socket.create_connection((sys.argv[1], 9798), 3).close()
        print("alive", flush=True)
    if s in r:
        s.accept()[0].close()' "$ip" ;;
  other-connect)
    p="$(under "$2")"
    as_other /usr/bin/python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1]); print("connected")
except OSError as e:
    print(e)' "$p" ;;
  other-read) p="$(under "$2")"; as_other cat -- "$p" 2>&1 || : ;;
  ls) p="$(under "$2")"; ls -lanR -- "$p" ;;
  holds)
    aud "$2" >/dev/null; caller_uid "$3"; [[ "${4:-}" =~ ^sentinel-845-[a-z0-9-]+$ ]] || fail "not a sentinel: ${4:-}"
    for tree in "/var/lib/maknae-tool-run/$2/$3" "/run/maknae-tool-run/$2/$3"; do
      [ -d "$tree" ] && [ -r "$tree" ] || fail "holds: $tree is not a readable directory"
      grep -rlaF -- "$4" "$tree" || [ $? -eq 1 ] || fail "holds: $tree could not be searched"
    done ;;
  restart) systemctl restart "$(aud "$2")" ;;
  group)
    if [ "${3:-}" = "$person" ] && [ "${4:-}" = maknae ]; then :
    elif [ "${3:-}" = "$agent" ] && [ "${4:-}" = maknae-agents ]; then :
    else fail "group: only $person in maknae and $agent in maknae-agents"; fi
    case "$2" in del) gpasswd -d "$3" "$4" >/dev/null ;; add) gpasswd -a "$3" "$4" >/dev/null ;; *) fail "group del|add" ;; esac
    command -v sss_cache >/dev/null && sss_cache -E 2>/dev/null || : ;;
  journal) case "$2" in maknae-tool-run.service|maknae-tool-run-agent.service) ;; *) fail "no runner unit $2" ;; esac; num "$3"; journalctl -u "$2" --since "@$3" -o cat --no-pager ;;
  kernel) num "$2"; journalctl -u installed-live-845-kernel --since "@$2" -o cat --no-pager ;;
  adopt)
    [ "${2:-}" = people ] || fail "adopt people <pid>"; num "${3:-}"
    [ "${SUDO_UID:-}" = "$(id -u "$person")" ] || fail "adopt: only $person"
    [ "$(stat -c %u "/proc/$3")" = "$SUDO_UID" ] || fail "pid $3 is not uid $SUDO_UID's"
    [ "$(readlink "/proc/$3/exe")" = "$direct" ] || fail "pid $3 is not the direct client"
    echo "$3" >"/sys/fs/cgroup$(helper_cg people)/cgroup.procs" ;;
  direct|outside)
    [[ "${2:-}" =~ ^[0-9a-f]+$ && "${3:-}" =~ ^[0-9a-f]{32}$ ]] || fail "$1 <obligation hex> <id hex>"
    [ "${SUDO_UID:-}" = "$(id -u "$agent")" ] || fail "$1: only $agent"
    cg="$(helper_cg agents)"; [ -n "$cg" ] || fail "the agent's helper has no cgroup"
    unit="installed-live-845-$1-$3-$$"; props=(-p User="$SUDO_UID")
    if [ -e /sys/fs/selinux/enforce ]; then props+=(-p SELinuxContext=system_u:system_r:maknae_launch_t:s0)
    elif [ "$1" = outside ] && grep -q '^maknae-agentd ' /sys/kernel/security/apparmor/profiles 2>/dev/null; then props+=(-p AppArmorProfile=maknae-agentd); fi
    env=(-E MAKNAE_845_AUDIENCE=agents -E MAKNAE_845_DIRECT_OB="$2" -E MAKNAE_845_DIRECT_ID="$3")
    held="/system.slice/$unit.service/labelled"
    if [ "$1" = direct ]; then env+=(-E MAKNAE_845_DIRECT_IN="$cg"); else env+=(-E MAKNAE_845_DIRECT_HOLD="$held"); fi
    systemd-run --quiet --wait --pipe --collect --unit="$unit" "${props[@]}" "${env[@]}" \
      "$direct" --ignored --exact rootful::serve_the_direct_client --nocapture --test-threads=1 </dev/null &
    ran=$!
    pid=0
    for _ in $(seq 200); do
      pid="$(systemctl show -p MainPID --value "$unit" 2>/dev/null || echo 0)"
      [ "${pid:-0}" != 0 ] && [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$direct" ] && break
      kill -0 "$ran" 2>/dev/null || break
      sleep 0.05
    done
    [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$direct" ] || fail "the $1 client never started"
    echo "LABEL $(tr -d '\0' <"/proc/$pid/attr/current")"
    if [ "$1" = direct ]; then
      echo "$pid" >"/sys/fs/cgroup$cg/cgroup.procs"
    else
      [ "$(systemctl show -p ControlGroup --value "$unit")/labelled" = "$held" ] || fail "$unit is not in /system.slice"
      mkdir "/sys/fs/cgroup$held"; echo "$pid" >"/sys/fs/cgroup$held/cgroup.procs"
    fi
    wait "$ran" ;;
  bounds)
    unit="$(aud "$2")"; caller_uid "$3"
    cg="/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")/launches/$3"
    if [ -n "${4:-}" ]; then [[ "$4" =~ ^[0-9a-f]{32}$ ]] || fail "not an invocation: $4"; cg="$cg/$4"; fi
    for f in memory.max memory.swap.max cpu.max pids.max; do echo "$f $(cat "$cg/$f")"; done
    echo "oom_kill $(awk '$1 == "oom_kill" { print $2 }' "$cg/memory.events")" ;;
  uid-events)
    echo "host swap_total $(awk '$1 == "SwapTotal:" { print $2 }' /proc/meminfo)"
    for a in people agents; do
      top="/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$(aud "$a")")/launches"
      [ -d "$top" ] || continue
      for cg in "$top"/*/; do
        [ -f "$cg/memory.events.local" ] || continue
        k="$a/$(basename "$cg")"
        echo "$k oom_kill $(awk '$1 == "oom_kill" { print $2 }' "$cg/memory.events")"
        awk -v k="$k" '$1 == "max" || $1 == "oom" { print k, "local_" $1, $2 }' "$cg/memory.events.local"
        echo "$k swap_max $(cat "$cg/memory.swap.max")"
      done
    done ;;
  execlog) cat /run/maknae-tool-run/installed-live-845.exec ;;
  helper-swap)
    aud "$2" >/dev/null; cg="$(helper_cg "$2")"; [ -n "$cg" ] || fail "the $2 helper has no cgroup"
    cat "/sys/fs/cgroup$cg/memory.swap.max" ;;
  unit)
    unit="$(aud "$2")"
    echo "pid $(systemctl show -p MainPID --value "$unit")"
    echo "restarts $(systemctl show -p NRestarts --value "$unit")"
    echo "active $(systemctl is-active "$unit" || :)"
    ucg="/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")"
    for f in pids.max memory.max memory.swap.max; do echo "$f $(cat "$ucg/$f")"; done
    echo "oom_kill $(awk '$1 == "oom_kill" { print $2 }' "$ucg/memory.events")" ;;
  foreign) [ "$(ls -A "$foreign")" = foreign ] && cat "$foreign/foreign" || ls -lA "$foreign" ;;
  *) fail "unknown: ${1:-}" ;;
esac
OBS
}

r_up() {
  local bin="${1:?usage: rootful-up <test binary>}" ip digest u uid c site_orig agid
  [ -x "$bin" ] || die "$bin is not an executable"
  if el; then
    rpm -q maknae maknae-launch >/dev/null || die "maknae and maknae-launch are not installed"
    [ "$(getenforce)" = Enforcing ] || die "SELinux is not enforcing"
  else
    dpkg -s maknae maknae-launch >/dev/null 2>&1 || die "maknae and maknae-launch are not installed"
  fi
  for t in podman cosign openssl python3 setfacl ssh-keygen runuser; do command -v "$t" >/dev/null || die "$t is not installed"; done
  id "$r_person" >/dev/null || die "the person $r_person does not exist"
  [ ! -e "$r_state" ] || die "$r_state exists: run rootful-down first"
  install -d -m 0700 "$r_state" "$r_state/tls" "$r_state/signer" "$r_state/tmp"
  install -d -m 0755 "$r_run"
  sysctl -n user.max_user_namespaces >"$r_state/sysctl.before"
  if [ "$(cat "$r_state/sysctl.before")" != 0 ]; then sysctl -q -w user.max_user_namespaces=0; fi
  say "user.max_user_namespaces: $(cat "$r_state/sysctl.before") before, $(sysctl -n user.max_user_namespaces) for the run"
  ip="$(lan_ip)"; [ -n "$ip" ] || die "no LAN address"

  tar --acls --xattrs -cpf "$r_state/etc-maknae.tar" -C /etc maknae
  cp -a "$site" "$r_state/launch.yaml.orig"
  for s in maknaed maknae-proxy; do systemctl is-active --quiet "$s" && touch "$r_state/$s.was-active" || :; done
  systemctl stop maknaed
  id -nG "$r_person" | tr ' ' '\n' | grep -qx maknae && touch "$r_state/person-in-maknae"

  openssl req -x509 -newkey rsa:3072 -nodes -days 2 -subj /CN=installed-live-845-ca \
    -keyout "$r_state/tls/ca.key" -out "$r_state/tls/ca.pem" 2>/dev/null
  openssl req -newkey rsa:3072 -nodes -subj "/CN=$ip" -keyout "$r_state/tls/leaf.key" -out "$r_state/tls/leaf.csr" 2>/dev/null
  printf 'subjectAltName=IP:%s\n' "$ip" >"$r_state/tls/ext"
  openssl x509 -req -in "$r_state/tls/leaf.csr" -CA "$r_state/tls/ca.pem" -CAkey "$r_state/tls/ca.key" -CAcreateserial \
    -days 2 -extfile "$r_state/tls/ext" -out "$r_state/tls/leaf.pem" 2>/dev/null
  install -m 0644 "$r_state/tls/ca.pem" "$(r_anchor)"
  r_update_trust

  install -d -m 0755 "$r_libexec"
  install -m 0755 "$bin" "$r_libexec/installed_live"
  install -m 0755 "$bin" "$r_libexec/kernel"
  install -m 0755 "$bin" "$r_libexec/direct"
  r_observe >"$r_libexec/observe"; chmod 0755 "$r_libexec/observe"
  install -m 0755 /usr/bin/podman "$r_libexec/real-podman"
  install -m 0755 /usr/bin/cosign "$r_libexec/real-cosign"
  r_exec_watch >"$r_libexec/exec-watch"; chmod 0755 "$r_libexec/exec-watch"
  r_podman pull -q "$registry_image" >/dev/null
  r_podman pull -q "$curl_image" >/dev/null
  c="$(r_podman create -q "$registry_image")"
  r_podman export "$c" | tar -x -C "$r_state/tmp" bin/registry etc/docker/registry/config.yml
  r_podman rm -f "$c" >/dev/null
  install -m 0755 "$r_state/tmp/bin/registry" "$r_libexec/registry"
  install -m 0644 "$r_state/tmp/etc/docker/registry/config.yml" "$r_libexec/registry.yml"
  if el; then
    restorecon -R "$r_libexec"
    chcon -t maknaed_exec_t "$r_libexec/kernel"
    chcon -t maknae_launch_exec_t "$r_libexec/direct"
    chcon --reference=/usr/bin/podman "$r_libexec/real-podman"
    chcon --reference="$(readlink -f /usr/bin/cosign)" "$r_libexec/real-cosign"
    if systemctl is-active --quiet fapolicyd; then
      fapolicyd-cli --file add "$r_libexec" --trust-file installed-live-845 && fapolicyd-cli --update
      touch "$r_state/fapolicyd"
      trusted() { systemd-run -q --wait --collect -p User=nobody "$r_libexec/registry" --version >/dev/null 2>&1; }
      for _ in $(seq 30); do trusted && break; sleep 1; done
      trusted || die "fapolicyd does not trust $r_libexec yet"
    fi
  fi

  id "$r_reg_user" >/dev/null 2>&1 && die "$r_reg_user exists already"
  useradd -r -m -d "$r_reg_home" -s /usr/sbin/nologin "$r_reg_user"; echo "$r_reg_user" >>"$r_state/users"
  install -d -o "$r_reg_user" -m 0700 "$r_reg_home/data"
  install -o "$r_reg_user" -m 0600 "$r_state/tls/leaf.pem" "$r_state/tls/leaf.key" "$r_reg_home/"
  systemd-run -q --unit="$r_registry_unit" -p User="$r_reg_user" \
    -E REGISTRY_HTTP_ADDR="$ip:$port" -E REGISTRY_HTTP_TLS_CERTIFICATE="$r_reg_home/leaf.pem" \
    -E REGISTRY_HTTP_TLS_KEY="$r_reg_home/leaf.key" -E REGISTRY_STORAGE_FILESYSTEM_ROOTDIRECTORY="$r_reg_home/data" \
    "$r_libexec/registry" serve "$r_libexec/registry.yml"
  for _ in $(seq 50); do curl -fsS "https://$ip:$port/v2/" >/dev/null 2>&1 && break; sleep 0.2; done
  curl -fsS "https://$ip:$port/v2/" >/dev/null || die "the registry does not answer: $(journalctl -u "$r_registry_unit" -n 20 --no-pager)"
  r_podman push -q --digestfile "$r_state/signed.digest" "$curl_image" "$ip:$port/t845/curl:1"
  digest="$(cat "$r_state/signed.digest")"
  (cd "$r_state" && COSIGN_PASSWORD='' cosign generate-key-pair --output-key-prefix cosign >/dev/null 2>&1)
  # shellcheck disable=SC2046
  COSIGN_PASSWORD='' cosign sign --yes --key "$r_state/cosign.key" $(cosign_flags) "$ip:$port/t845/curl@$digest" >/dev/null 2>&1 \
    || die "cosign could not sign $ip:$port/t845/curl@$digest"
  install -m 0644 "$r_state/cosign.pub" "$r_key"

  agid="$(getent group maknae-agents | cut -d: -f3)"; [ -n "$agid" ] || die "the maknae-agents group does not exist"
  if ! id "$r_agent" >/dev/null 2>&1; then
    useradd --system -m -d "/var/lib/maknae-agents/$r_agent" -s /usr/sbin/nologin -c "Maknae agent $r_agent" "$r_agent"
    touch "$r_state/agent-created"
  fi
  id -nG "$r_agent" | tr ' ' '\n' | grep -qx maknae-agents || { gpasswd -a "$r_agent" maknae-agents >/dev/null; touch "$r_state/agent-added"; }
  uid="$(id -u "$r_agent")"
  getent passwd "$r_no_one" >/dev/null && die "uid $r_no_one has an account; the suite's foreign obligations name it"
  systemd-run -q --unit="$r_signer_unit" -E MAKNAE_845_SIGNER="$r_run/signer.sock" \
    -E MAKNAE_845_SIGNER_UIDS="$(id -u "$r_person") $uid" \
    -E MAKNAE_845_SIGNER_STATE="$r_state/signer" -E MAKNAE_845_CA_OUT="$r_run/ca.pem" \
    "$r_libexec/installed_live" --ignored --exact rootful::serve_the_rootful_signer --nocapture --test-threads=1
  for _ in $(seq 50); do [ -S "$r_run/signer.sock" ] && [ -s "$r_run/ca.pem" ] && break; sleep 0.2; done
  [ -S "$r_run/signer.sock" ] || die "the signer did not start: $(journalctl -u "$r_signer_unit" -n 20 --no-pager)"
  chmod 0644 "$r_run/ca.pem"
  install -d -m 0750 -o root -g _maknae /etc/maknae/tls
  for f in maknae-root-ca.crt maknae-int-ca.crt; do install -m 0640 -o root -g _maknae "$r_run/ca.pem" "/etc/maknae/tls/$f"; done
  sed -i -E 's/^(  deployment_id:).*/\1 d/' /etc/maknae/maknae.yaml
  grep -qx '  deployment_id: d' /etc/maknae/maknae.yaml || die "/etc/maknae/maknae.yaml did not take the deployment id"

  install -d -m 0750 -o root -g _maknae /etc/maknae/agents "/etc/maknae/agents/$r_agent"
  printf 'agent_id: %s\naccount: %s\nuid: %s\napprole_mount: maknae-agent-approle\nrole_name: agent-%s\nrole_id: 845845cc-8450-4845-8845-845845845845\nbind_cidrs:\n  - %s/32\nrole: user\nsource: tpm2\n' \
    "$r_agent" "$r_agent" "$uid" "$r_agent" "$ip" >"/etc/maknae/agents/$r_agent/enrollment.yaml"
  printf -- '---\nagent_id: %s\nvault:\n  addr: "https://vault.installed-live-845.invalid:8200"\n  approle_mount: maknae-agent-approle\n  role_id: 845845cc-8450-4845-8845-845845845845\n  pki_int_mount: maknae-pki-int\n  plane_key: ecdsa-p384-sha384\n  kv_mount: maknae-kv\n  agent_prefix: maknae/agents\ntrust_domain: d\nagent_socket_path: /run/maknae-agent/maknaed.sock\nprompt_max_bytes: 1048576\nprovider:\n  provider: openai\n  model: installed-live-845\n  key:\n    subpath: openai\n    field: api_key\n  context_tokens: 512000\npersona: admin\n' \
    "$r_agent" >"/etc/maknae/agents/$r_agent/agent.yaml"
  printf 'schema_version: 1\ntaskers: ["%s"]\nactions:\n  allow:\n    - "fs.*"\n' "$r_person" >"/etc/maknae/agents/$r_agent/policy.yaml"
  chown root:_maknae /etc/maknae/agents/"$r_agent"/*.yaml; chmod 0640 /etc/maknae/agents/"$r_agent"/*.yaml
  setfacl -m "u:$r_agent:rx" /etc/maknae /etc/maknae/tls /etc/maknae/agents "/etc/maknae/agents/$r_agent"
  setfacl -m "u:$r_agent:r" /etc/maknae/tls/maknae-root-ca.crt /etc/maknae/tls/maknae-int-ca.crt \
    "/etc/maknae/agents/$r_agent/enrollment.yaml" "/etc/maknae/agents/$r_agent/agent.yaml"
  if el; then restorecon -RF /etc/maknae; fi

  id "$r_other" >/dev/null 2>&1 && die "$r_other exists already"
  useradd -m "$r_other"; echo "$r_other" >>"$r_state/users"
  install -d -o "$r_other" -g "$r_other" -m 0700 "/home/$r_other/sentinel-845-private"
  install -d -o "$r_other" -g "$r_other" -m 0755 "$r_foreign"
  echo sentinel-845-foreign >"$r_foreign/foreign"; chown "$r_other:" "$r_foreign/foreign"

  ssh-keygen -q -t ecdsa -b 384 -N '' -C "$r_marker" -f "$r_state/ssh"
  u="$(getent passwd "$r_person" | cut -d: -f6)"
  install -d -m 0700 -o "$r_person" -g "$(id -g "$r_person")" "$u/.ssh"
  cat "$r_state/ssh.pub" >>"$u/.ssh/authorized_keys"
  chown "$r_person:" "$u/.ssh/authorized_keys"; chmod 0600 "$u/.ssh/authorized_keys"
  if [ -e "$u/.maknae" ] && [ ! -e "$u/.maknae/.installed-live-828" ]; then mv "$u/.maknae" "$u/.maknae.pre-845"; touch "$r_state/person-maknae-moved"; fi
  if el; then restorecon -RF "$u/.ssh"; fi

  sed -e 's/^  sbom: true$/  sbom: false/' -e 's/^  allow_unencrypted: false$/  allow_unencrypted: true/' \
      -e 's/^  mode: rootless$/  mode: rootful/' -e '/^  rootful_acknowledged:/d' \
      -e "s|^  keys: \[\]\$|  keys:\n    - path: $r_key\n      format: cosign|" "$r_state/launch.yaml.orig" >"$site"
  grep -q '^  mode: rootful$' "$site" || sed -i 's/^runtime:$/runtime:\n  mode: rootful/' "$site"
  for want in "path: $r_key" '  allow_unencrypted: true' '  mode: rootful'; do grep -q -- "$want" "$site" || die "$site did not take '$want'"; done
  if el; then restorecon "$site" "$r_key"; fi

  getent passwd _maknae >/dev/null || die "the _maknae account does not exist"
  systemd-run -q --unit="$r_kernel_unit" -p User=_maknae -p SupplementaryGroups=_maknae-proxy \
    -p RuntimeDirectory=maknae -p RuntimeDirectoryMode=0751 -p RuntimeDirectoryPreserve=yes \
    -E MAKNAE_828_KERNEL_SOCKET="$kernel_socket" -E MAKNAE_828_REGISTRY="$ip:$port" -E MAKNAE_845_HOLD_MS=2000 \
    -E MAKNAE_828_KERNEL_GID="$(getent group _maknae-proxy | cut -d: -f3)" \
    "$r_libexec/kernel" --ignored --exact serve_the_stand_in_kernel --nocapture --test-threads=1
  for _ in $(seq 50); do [ -S "$kernel_socket" ] && break; sleep 0.2; done
  [ -S "$kernel_socket" ] || die "the stand-in kernel did not bind $kernel_socket: $(journalctl -u "$r_kernel_unit" -n 20 --no-pager)"
  systemctl restart maknae-proxy
  for _ in $(seq 50); do ss -ltn 'sport = :9797' | grep -q 9797 && break; sleep 0.2; done
  ss -ltn 'sport = :9797' | grep -q 9797 || die "maknae-proxy is not listening: $(journalctl -u maknae-proxy -n 20 --no-pager)"

  printf '%s ALL=(root) NOPASSWD: %s/observe\n%s ALL=(root) NOPASSWD: %s/observe\n' \
    "$r_person" "$r_libexec" "$r_agent" "$r_libexec" >/etc/sudoers.d/installed-live-845
  chmod 0440 /etc/sudoers.d/installed-live-845
  visudo -cq -f /etc/sudoers.d/installed-live-845 || die "the sudoers drop-in does not parse"
  for refused in "group add $r_person $r_other" "group add $r_agent maknae" \
      "relays 0" "pull-port 0" "witness 192.0.2.1" "ls /etc" "other-read /run/maknae-tool-run/../../etc/shadow"; do
    # shellcheck disable=SC2086
    if runuser -u "$r_person" -- sudo -n "$r_libexec/observe" $refused >/dev/null 2>&1; then
      die "observe accepted '$refused' from $r_person"
    fi
  done
  id -nG "$r_person" | tr ' ' '\n' | grep -qx "$r_other" && die "observe put $r_person in $r_other"
  id -nG "$r_agent" | tr ' ' '\n' | grep -qx maknae && die "observe put $r_agent in maknae"

  systemctl stop maknae-tool-run.service maknae-tool-run-agent.service
  for u in maknae-tool-run.socket maknae-tool-run-agent.socket; do
    systemctl -q is-active "$u" || echo "$u" >>"$r_state/sockets-started"
  done
  for u in maknae-tool-run.service maknae-tool-run-agent.service; do
    [ -d "/etc/systemd/system/$u.d" ] || { install -d -m 0755 "/etc/systemd/system/$u.d"; echo "$u" >>"$r_state/runner-dropin-dirs"; }
    printf '[Service]\nBindReadOnlyPaths=%s:/usr/bin/podman %s:/usr/bin/cosign\n' "$r_libexec/exec-watch" "$r_libexec/exec-watch" \
      >"/etc/systemd/system/$u.d/installed-live-845.conf"
  done
  touch "$r_state/runner-dropin"
  systemctl daemon-reload
  install -d -m 0755 /run/maknae-tool-run
  install -m 0600 /dev/null "$r_exec_log"
  if el; then restorecon "$r_exec_log"; fi
  systemctl start maknae-tool-run.socket maknae-tool-run-agent.socket
  if [ ! -d "/etc/systemd/system/maknae-launch@$uid.service.d" ]; then
    install -d -m 0755 "/etc/systemd/system/maknae-launch@$uid.service.d"
    printf '[Service]\nReadWritePaths=%s\nEnvironment="MAKNAE_LAUNCH_FLAGS=--no-idle-exit --agent %s"\n' \
      "$(getent passwd "$r_agent" | cut -d: -f6)" "$r_agent" >"/etc/systemd/system/maknae-launch@$uid.service.d/installed-live-845.conf"
    touch "$r_state/agent-dropin"
    systemctl daemon-reload
  fi
  systemctl reset-failed "maknae-launch@$uid.service" 2>/dev/null || :
  systemctl restart "maknae-launch@$uid.service" || die "the agent's helper did not start: $(journalctl -u "maknae-launch@$uid.service" -n 20 --no-pager)"
  touch "$r_state/agent-helper"
  {
    echo "MAKNAE_845_IMAGE=$ip:$port/t845/curl@$digest"
    echo "MAKNAE_845_REGISTRY=$ip:$port"
    echo "MAKNAE_845_PROXY=127.0.0.1:9797"
    echo "MAKNAE_845_LAN=$ip"
    echo "MAKNAE_845_FOREIGN=$r_foreign"
  } >"$r_state/env"
  say "rootful-up: $(tr '\n' ' ' <"$r_state/env")"
}

r_suite() { # $1=audience
  local aud="$1" account envs=() line
  while IFS= read -r line; do envs+=("$line"); done <"$r_state/env"
  case "$aud" in
    people)
      account="$r_person"
      ssh -q -i "$r_state/ssh" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$r_state/known_hosts" "$account@127.0.0.1" \
        "$(printf '%q ' /usr/bin/env "${envs[@]}" MAKNAE_845_AUDIENCE=people MAKNAE_845_ACCOUNT="$account" \
          "$r_libexec/installed_live" --ignored --test-threads=1 --nocapture "${MAKNAE_845_ONLY:-rootful::}" --skip rootful::serve_)" </dev/null ;;
    agents)
      account="$r_agent"
      (cd / && runuser -u "$account" -- /usr/bin/env "${envs[@]}" MAKNAE_845_AUDIENCE=agents MAKNAE_845_ACCOUNT="$account" \
        "$r_libexec/installed_live" --ignored --test-threads=1 --nocapture "${MAKNAE_845_ONLY:-rootful::}" --skip rootful::serve_) ;;
    *) die "no audience $aud" ;;
  esac
}

r_run_all() {
  local aud rc=0 one start pol="" seen failed=""
  [ -f "$r_state/env" ] || die "run rootful-up first"
  if el; then
    pol="$r_state/policy"; cp "$(policy_file)" "$pol"
    trap 'semodule -B; say "dontaudit restored"' EXIT
    trap 'exit 130' INT TERM
    semodule -DB
  fi
  [ "$#" -gt 0 ] || set -- people agents
  for aud in "$@"; do
    start="$(date +%x) $(date +%T)"
    say "== $aud from $start"
    one=0
    r_suite "$aud" || one=1
    if el; then seen="$(window "$start" "$pol")" || one=1; echo "$seen"; fi
    [ "$one" = 0 ] && say "== $aud: pass" || { say "== $aud: FAIL"; failed="$failed $aud"; rc=1; }
  done
  [ "$rc" = 0 ] && say "rootful-run: pass" || say "rootful-run: FAIL:$failed"
  return "$rc"
}

r_down() {
  local u uid before home
  systemctl stop "$r_kernel_unit" "$r_signer_unit" "$r_registry_unit" 2>/dev/null || :
  systemctl reset-failed "$r_kernel_unit" "$r_signer_unit" "$r_registry_unit" 2>/dev/null || :
  rm -f "$kernel_socket"
  uid="$(id -u "$r_agent" 2>/dev/null || :)"
  [ -f "$r_state/agent-helper" ] && [ -n "$uid" ] && { systemctl stop "maknae-launch@$uid.service" || :; systemctl reset-failed "maknae-launch@$uid.service" 2>/dev/null || :; }
  if [ -f "$r_state/agent-dropin" ] && [ -n "$uid" ]; then
    rm -rf "/etc/systemd/system/maknae-launch@$uid.service.d"; systemctl daemon-reload
  fi
  home="$(getent passwd "$r_person" | cut -d: -f6)"
  runuser -u "$r_person" -- env XDG_RUNTIME_DIR="/run/user/$(id -u "$r_person")" systemctl --user stop maknae-launch.service 2>/dev/null || :
  systemctl stop maknae-tool-run.service maknae-tool-run-agent.service 2>/dev/null || :
  for u in "$(id -u "$r_person")" $uid; do
    rm -rf "/var/lib/maknae-tool-run/people/$u" "/var/lib/maknae-tool-run/agents/$u" \
      "/run/maknae-tool-run/people/$u" "/run/maknae-tool-run/agents/$u"
  done
  if [ -f "$r_state/etc-maknae.tar" ]; then rm -rf /etc/maknae; tar --acls --xattrs -xpf "$r_state/etc-maknae.tar" -C /etc; fi
  [ -f "$r_state/launch.yaml.orig" ] && cp -a "$r_state/launch.yaml.orig" "$site"
  rm -f "$r_key" /etc/sudoers.d/installed-live-845 "$(r_anchor)"; r_update_trust
  if [ -s "$r_run/ca.pem" ]; then
    for f in /etc/maknae/tls/* "$(r_anchor)"; do
      [ -f "$f" ] && cmp -s "$f" "$r_run/ca.pem" && { rm -f "$f"; say "removed $f: it held the rig's CA"; }
    done
  fi
  systemctl stop maknae-tool-run.service maknae-tool-run-agent.service 2>/dev/null || :
  if [ -f "$r_state/runner-dropin" ]; then
    rm -f /etc/systemd/system/maknae-tool-run.service.d/installed-live-845.conf /etc/systemd/system/maknae-tool-run-agent.service.d/installed-live-845.conf
    [ -f "$r_state/runner-dropin-dirs" ] && { while IFS= read -r u; do rmdir "/etc/systemd/system/$u.d" || :; done <"$r_state/runner-dropin-dirs"; }
    systemctl daemon-reload
  fi
  rm -f "$r_exec_log"
  [ -f "$r_state/sockets-started" ] && { xargs -r systemctl stop <"$r_state/sockets-started" || :; }
  if el; then restorecon -RF /etc/maknae "$site" 2>/dev/null || :; fi
  [ -f "$r_state/fapolicyd" ] && { fapolicyd-cli --file delete "$r_libexec" --trust-file installed-live-845 || :; rm -f /etc/fapolicyd/trust.d/installed-live-845; fapolicyd-cli --update || :; }
  if [ -n "$home" ] && [ -f "$home/.ssh/authorized_keys" ]; then sed -i "/ $r_marker\$/d" "$home/.ssh/authorized_keys"; fi
  if [ -n "$home" ] && [ -e "$home/.maknae/.installed-live-828" ]; then rm -rf "$home/.maknae"; fi
  [ -f "$r_state/person-maknae-moved" ] && mv "$home/.maknae.pre-845" "$home/.maknae"
  [ -n "$home" ] && rm -rf "$home/installed-live-845"
  [ -f "$r_state/person-in-maknae" ] && { id -nG "$r_person" | tr ' ' '\n' | grep -qx maknae || gpasswd -a "$r_person" maknae >/dev/null; }
  if [ -n "$uid" ]; then
    rm -rf "$(getent passwd "$r_agent" | cut -d: -f6)/installed-live-845"
    [ -f "$r_state/agent-added" ] && gpasswd -d "$r_agent" maknae-agents >/dev/null || :
    [ -f "$r_state/agent-created" ] || { id -nG "$r_agent" | tr ' ' '\n' | grep -qx maknae-agents || gpasswd -a "$r_agent" maknae-agents >/dev/null; }
    [ -f "$r_state/agent-created" ] && { userdel -r "$r_agent" 2>/dev/null || say "$r_agent was not removed"; }
  fi
  if [ -f "$r_state/users" ]; then
    while IFS= read -r u; do
      pkill -u "$u" 2>/dev/null || :
      userdel -r "$u" 2>/dev/null || say "$u was not removed"
    done <"$r_state/users"
  fi
  if [ -f "$r_state/maknae-proxy.was-active" ]; then systemctl restart maknae-proxy || :; else systemctl stop maknae-proxy || :; fi
  [ -f "$r_state/maknaed.was-active" ] && { systemctl start maknaed || say "maknaed did not start again"; }
  if [ -f "$r_state/sysctl.before" ]; then
    before="$(cat "$r_state/sysctl.before")"
    [ "$(sysctl -n user.max_user_namespaces)" = "$before" ] || sysctl -q -w user.max_user_namespaces="$before"
    say "user.max_user_namespaces: $(sysctl -n user.max_user_namespaces) (it was $before)"
  fi
  [ -d "$r_state/store" ] && { r_podman rmi -a -f >/dev/null 2>&1 || :; }
  rm -rf "$r_libexec" "$r_run" "$r_state"
  if el; then semodule -B; fi
  say "rootful-down: done"
}

case "${1:-}" in
  up) shift; up "$@" ;;
  run) shift; run "$@" ;;
  down) down ;;
  selftest) selftest ;;
  rootful-up) shift; r_up "$@" ;;
  rootful-run) shift; r_run_all "$@" ;;
  rootful-down) r_down ;;
  *) die "usage: $0 up <test binary> | run [user...] | down | selftest | rootful-up <test binary> | rootful-run [people|agents...] | rootful-down" ;;
esac
