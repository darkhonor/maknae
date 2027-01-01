#!/usr/bin/env bash
# The host runner for installed_live.rs (#828). Test hosts only: it adds accounts, a
# registry, a trust anchor and a site key, puts a test CA in place of the host's internal
# issuer, and turns dontaudit off while it runs. up and down refuse unless
# MAKNAE_828_TEST_HOST=replace-this-hosts-issuer is set.
#   installed_live.sh up <test binary>   provision the host
#   installed_live.sh run [user...]      run the SELinux probe, then the suite as each person
#                                         (default: all three)
#   installed_live.sh down               remove everything up made
#   installed_live.sh selftest           prove the AVC check passes a silenced denial and fails another
#   installed_live.sh rootful-up <test binary>
#                                         set the installed maknaed and runners up for the rootful
#                                         suite (#845, #874): MAKNAE_845_PERSON, who has run
#                                         `maknae login`, and MAKNAE_845_AGENT, enrolled (default hobi)
#   installed_live.sh rootful-run [agents|people...]
#                                         run the rootful suite as the agent, then as the person
#   installed_live.sh rootful-down       restore everything rootful-up changed
set -euo pipefail
export LC_ALL=C

die() { echo "installed_live: $*" >&2; exit 1; }
say() { echo "installed_live: $*"; }
# Every write under an account's own directories runs as that account, so a link it planted
# redirects nothing root could write.
as_user() { local u="$1"; shift; (cd / && runuser -u "$u" -- "$@"); }
as_user_write() { as_user "$1" sh -c 'umask 077; cat >"$2" && chmod "$1" "$2"' sh "$2" "$3"; }
[ "$(id -u)" = 0 ] || die "run as root"
test_host() {
  [ "${MAKNAE_828_TEST_HOST:-}" = replace-this-hosts-issuer ] \
    || die "this replaces the host's internal issuer and stops its services: on a test host, set MAKNAE_828_TEST_HOST=replace-this-hosts-issuer"
}

state=/var/lib/installed-live-828
libexec=/usr/local/libexec/installed-live-828
anchor=/etc/pki/ca-trust/source/anchors/installed-live-828.pem
site=/etc/maknae-launch/launch.yaml
key=/etc/maknae-launch/keys/installed-live-828.pub
issuer=/etc/pki/maknae/maknae-int-ca.crt
issuer_key=/etc/maknae/private/maknae-internal-issuer-key.cred
issuer_files="$issuer /etc/maknae/tls/maknae-int-ca.crt /etc/maknae/tls/maknae-internal-issuer.crt /etc/maknae/proxy/maknae-int-ca.crt /etc/maknae/egress/maknae-int-ca.crt $issuer_key"
kept=.installed-live-828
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
  local bin="${1:?usage: up <test binary>}" ip digest unsigned u se since f
  test_host
  [ -x "$bin" ] || die "$bin is not an executable"
  [ "$(getenforce)" = Enforcing ] || die "SELinux is not enforcing"
  rpm -q maknae maknae-launch >/dev/null || die "maknae and maknae-launch are not installed"
  for t in podman cosign openssl semanage sesearch ausearch; do command -v "$t" >/dev/null || die "$t is not installed"; done
  [ ! -e "$state" ] && [ ! -e "$registry_home" ] || die "$state or $registry_home exists: run down first"
  for f in $issuer_files; do
    [ ! -e "$f$kept" ] || die "$f$kept exists: the test issuer is still in place; run down first"
    [ -f "$f" ] || die "$f is absent: this host has no issuer to stand in for"
  done
  install -d -m 0700 "$state" "$state/tls"
  ip="$(lan_ip)"; [ -n "$ip" ] || die "no LAN address"

  cp -a "$site" "$state/launch.yaml.orig"
  for s in maknaed maknae-proxy; do
    systemctl is-active --quiet "$s" && touch "$state/$s.was-active" || :
  done
  systemctl stop maknaed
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
  as_user "$registry_user" install -d -m 0700 "$registry_home/certs"
  for f in leaf.pem leaf.key; do as_user_write "$registry_user" 0600 "$registry_home/certs/$f" <"$state/tls/$f"; done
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
  MAKNAE_828_ISSUER_OUT="$state" "$libexec/installed_live" --ignored --exact write_the_test_issuer >/dev/null \
    || die "the test issuer was not written"
  grep -v -- ----- "$state/issuer.key" | base64 -d | systemd-creds encrypt --name=maknae-internal-issuer-key - "$state/issuer.cred"
  for f in $issuer_files; do
    cp -a "$f" "$f$kept.part"
    mv -f "$f$kept.part" "$f$kept"
    if [ "$f" = "$issuer_key" ]; then cat "$state/issuer.cred" >"$f"; else cat "$state/issuer.pem" >"$f"; fi
  done
  install -m 0640 -o root -g maknae "$state/issuer.key" "$libexec/issuer.key"
  restorecon "$libexec/issuer.key"

  ssh-keygen -q -t ecdsa -b 384 -N '' -C installed-live-828 -f "$state/ssh"
  for p in $people; do
    IFS=: read -r u se _ <<<"$p"
    id "$u" >/dev/null 2>&1 && die "$u exists already"
    useradd -m -G maknae -Z "$se" "$u"
    echo "$u" >>"$state/users"
    as_user "$u" install -d -m 0700 "/home/$u/.ssh"
    as_user_write "$u" 0600 "/home/$u/.ssh/authorized_keys" <"$state/ssh.pub"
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
  # maknaed finds the stand-in live on the proxy socket and leaves it, and issues the proxy's leaf.
  since="$(date '+%Y-%m-%d %H:%M:%S')"
  systemctl start maknaed || die "maknaed did not start: $(journalctl -u maknaed -n 20 --no-pager)"
  for _ in $(seq 50); do journalctl -u maknaed --since "$since" --no-pager | grep -qF "maknaed: $kernel_socket is not bound: " && break; sleep 0.2; done
  journalctl -u maknaed --since "$since" --no-pager | grep -qF "maknaed: $kernel_socket is not bound: " \
    || die "maknaed did not leave $kernel_socket to the stand-in: $(journalctl -u maknaed -n 20 --no-pager)"
  since="$(date '+%Y-%m-%d %H:%M:%S')"
  systemctl restart maknae-proxy
  for _ in $(seq 150); do journalctl -u maknae-proxy --since "$since" --no-pager | grep -q 'maknae-proxy: listening on ' && break; sleep 0.2; done
  journalctl -u maknae-proxy --since "$since" --no-pager | grep -q 'maknae-proxy: listening on ' \
    || die "maknae-proxy has no leaf from maknaed: $(journalctl -u maknae-proxy -n 20 --no-pager)"
  say "maknae units active during the run: $(systemctl list-units --state=active --no-legend 'maknae*' | awk '{print $1}' | tr '\n' ' ')"

  {
    echo "MAKNAE_828_IMAGE=$ip:$port/t828/curl@$digest"
    echo "MAKNAE_828_UNSIGNED=$ip:$port/t828/unsigned@$unsigned"
    echo "MAKNAE_828_REGISTRY=$ip:$port"
    echo "MAKNAE_828_PROXY=127.0.0.1:9797"
    echo "MAKNAE_828_ISSUER_KEY=$libexec/issuer.key"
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
      if [ "$cls $p" = "lnk_file read" ] && { [ "$st" = maknae_tool_run_people_t ] || [ "$st" = maknae_tool_run_agents_t ]; } && { [ "$tt" = user_home_t ] || [ "$tt" = maknae_agent_home_t ]; } \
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
    as_user "$u" rm -rf "/run/user/$uid/maknae-launch" "/home/$u/.config/maknae-launch" "/home/$u/.local/state/maknae-launch" "/home/$u/installed-live-ws"
    start="$(date +%x) $(date +%T)"; since="$(date '+%Y-%m-%d %H:%M:%S')"
    say "== $u from $start"
    one=0
    as_person "$u" /usr/bin/env "${envs[@]}" MAKNAE_828_SEUSER="$se" MAKNAE_828_DOMAIN="$dom" "$libexec/installed_live" \
      --ignored --test-threads=1 --nocapture --exact a_cold_store_pulls_and_verifies_the_signed_image || one=1
    as_person "$u" /usr/bin/env "${envs[@]}" MAKNAE_828_SEUSER="$se" MAKNAE_828_DOMAIN="$dom" "$libexec/installed_live" \
      --ignored --test-threads=1 --nocapture --skip a_cold_store_pulls_and_verifies_the_signed_image \
      --skip serve_the_stand_in_kernel --skip write_the_test_issuer --skip rootful:: || one=1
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
  local u f
  test_host
  systemctl stop "$kernel_unit" 2>/dev/null || :
  rm -f "$kernel_socket"
  for f in $issuer_files; do
    if [ -f "$f$kept" ]; then mv -f "$f$kept" "$f"; fi
    rm -f "$f$kept.part"
  done
  if [ -f "$state/maknaed.was-active" ]; then systemctl restart maknaed || say "maknaed did not start again"; else systemctl stop maknaed || :; fi
  if [ -f "$state/maknae-proxy.was-active" ]; then systemctl restart maknae-proxy || :; else systemctl stop maknae-proxy || :; fi
  rm -f "$anchor"; update-ca-trust
  [ -f "$state/fapolicyd" ] && { fapolicyd-cli --file delete "$libexec" --trust-file installed-live-828 || :; fapolicyd-cli --update || :; }
  [ -f "$state/launch.yaml.orig" ] && { cp -a "$state/launch.yaml.orig" "$site"; restorecon "$site"; }
  rm -f "$key"
  if [ -f "$state/users" ]; then
    while IFS= read -r u; do
      as_user "$u" find /tmp /var/tmp -maxdepth 1 -user "$u" -exec rm -rf {} + 2>/dev/null || :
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

# The rootful suite (#845, #874) runs against the installed maknaed, maknae-proxy and runners:
# each case is a tool call the person's or the agent's own front end sends the kernel.
r_state=/var/lib/installed-live-845
r_libexec=/usr/local/libexec/installed-live-845
r_run=/run/installed-live-845
r_key=/etc/maknae-launch/keys/installed-live-845.pub
r_exec_log=/run/maknae-tool-run/installed-live-845.exec
r_reg_user=t845reg
r_reg_home=/var/lib/installed-live-845-registry
r_registry_unit=installed-live-845-registry
r_forge_unit=installed-live-845-forge
r_forge_port=8443
r_minting=/etc/maknae/egress/minting.yaml
r_other=t845other
r_foreign=/home/t845other/sentinel-845-foreign
r_marker=installed-live-845
r_port=5845
r_person="${MAKNAE_845_PERSON:-}"
r_agent="${MAKNAE_845_AGENT:-hobi}"
r_audit=/var/log/maknae/audit.jsonl

el() { [ -f /etc/redhat-release ]; }
r_podman() { podman --root "$r_state/store" --runroot "$r_state/runroot" --tmpdir "$r_state/tmp" "$@"; }
r_anchor() { if el; then echo /etc/pki/ca-trust/source/anchors/installed-live-845.pem; else echo /usr/local/share/ca-certificates/installed-live-845.crt; fi; }
r_update_trust() { if el; then update-ca-trust; else update-ca-certificates >/dev/null; fi; }
r_home() { getent passwd "$1" | cut -d: -f6; }
r_in_group() { id -nG "$1" | tr ' ' '\n' | grep -qx "$2"; }
r_cred() { echo "/etc/maknae/private/agent-$r_agent-secret-id.cred"; }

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

# The records of the audit trail that are the caller's: a proxy decision by the uid it was made
# for, any other record by its subject.
r_audit_mine() {
  cat <<'PY'
import json, sys
for line in sys.stdin:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    if str(r.get("action", "")).startswith("proxy.connection."):
        mine = (r.get("connection") or {}).get("uid") == int(sys.argv[2])
    else:
        mine = r.get("subject", {}).get("user") == sys.argv[1]
    if mine:
        sys.stdout.write(line)
PY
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
audit=$r_audit
audit_mine=$r_libexec/audit-mine
state=$r_state
libexec=$r_libexec
OBS
  cat <<'OBS'
fail() { echo "observe: $*" >&2; exit 2; }
me="${SUDO_UID:-}"
if [ "$me" = "$(id -u "$person")" ]; then my_aud=people my_name="$person" my_group=maknae
elif [ "$me" = "$(id -u "$agent")" ]; then my_aud=agents my_name="$agent" my_group=maknae-agents
else fail "uid ${me:-none} is neither the rig's person nor its agent"; fi
unit_of() { case "$1" in people) echo maknae-tool-run.service ;; agents) echo maknae-tool-run-agent.service ;; esac; }
aud() { [ "${1:-}" = "$my_aud" ] || fail "audience ${1:-none} is not the caller's"; unit_of "$1"; }
num() { [[ "$1" =~ ^[0-9]+$ ]] || fail "not a number: $1"; }
hex() { [[ "${1:-}" =~ ^[0-9a-f]{32}$ ]] || fail "not an invocation: ${1:-}"; }
caller_uid() { num "$1"; [ "$1" = "$me" ] || fail "uid $1 is not the caller's"; }
under() {
  local p; p="$(realpath -m -- "$1")"
  case "$p" in "/run/maknae-tool-run/$my_aud/$me/"*) echo "$p" ;; *) fail "$1 is not under the caller's run tree" ;; esac
}
as_other() { runuser -u "$other" -- "$@"; }
case "${1:-}" in
  launches)
    aud "$2" >/dev/null; caller_uid "$3"
    ls -1 "/run/maknae-tool-run/$2/$3" 2>/dev/null | grep -E '^[0-9a-f]{32}$' || : ;;
  state)
    unit="$(aud "$2")"; caller_uid "$3"; hex "$4"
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
    unit="$(aud "$2")"; caller_uid "$3"; hex "${4:-}"
    cg="/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")/launches/$3/$4"
    end=$((SECONDS + 60))
    until [ -n "$(cat "$cg/cgroup.subtree_control" 2>/dev/null)" ]; do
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
  non-kernel)
    aud "${2:-}" >/dev/null
    case "${2:-}" in
      people) order=/run/maknae-tool/run.sock; relay=/run/maknae-tool/relay.sock ;;
      agents) order=/run/maknae-tool/run-agents.sock; relay=/run/maknae-tool/relay-agents.sock ;;
      *) fail "non-kernel people|agents" ;;
    esac
    echo "uid $(id -u "$other")"
    systemd-run --quiet --wait --pipe --collect -p User="$other" -p SupplementaryGroups=_maknae \
      /usr/bin/python3 -I -c '
import socket, sys
for path in sys.argv[1:]:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    try:
        s.connect(path)
        s.sendall(b"\x00\x00\x00\x08installed-live-845")
        got = s.recv(4096)
        print("%s: %s" % (path, "closed" if not got else "answered %r" % got))
    except (ConnectionResetError, BrokenPipeError):
        print("%s: closed" % path)
    except OSError as e:
        print("%s: %s" % (path, e))' "$order" "$relay" </dev/null ;;
  ls) p="$(under "$2")"; ls -lanR -- "$p" ;;
  holds)
    aud "$2" >/dev/null; caller_uid "$3"; [[ "${4:-}" =~ ^sentinel-845-[a-z0-9-]+$ ]] || fail "not a sentinel: ${4:-}"
    for tree in "/var/lib/maknae-tool-run/$2/$3" "/run/maknae-tool-run/$2/$3"; do
      [ -d "$tree" ] && [ -r "$tree" ] || fail "holds: $tree is not a readable directory"
      grep -rlaF -- "$4" "$tree" || [ $? -eq 1 ] || fail "holds: $tree could not be searched"
    done ;;
  restart) unit="$(aud "$2")"; systemctl restart "$unit" ;;
  group)
    [ "${3:-}" = "$my_name" ] && [ "${4:-}" = "$my_group" ] || fail "group: only $my_name in $my_group"
    case "$2" in del) gpasswd -d "$3" "$4" >/dev/null ;; add) gpasswd -a "$3" "$4" >/dev/null ;; *) fail "group del|add" ;; esac
    command -v sss_cache >/dev/null && sss_cache -E 2>/dev/null || : ;;
  journal)
    [ "${2:-}" = "$(unit_of "$my_aud")" ] || fail "${2:-none} is not the caller's runner"; num "$3"
    journalctl -u "$2" --since "@$3" -o cat --no-pager | awk -v me="$me" -v other="$(id -u "$other")" '
      { keep = 1; s = $0
        while (match(s, /uid [0-9]+/)) { u = substr(s, RSTART + 4, RLENGTH - 4); if (u != me && u != other) keep = 0; s = substr(s, RSTART + RLENGTH) }
        if (keep) print }' ;;
  audit-lines) [ "$#" = 1 ] || fail "audit-lines takes no arguments"; wc -l <"$audit" ;;
  audit)
    num "$2"
    tail -n "+$(($2 + 1))" "$audit" | /usr/bin/python3 -I "$audit_mine" "$my_name" "$me" ;;
  bounds)
    unit="$(aud "$2")"; caller_uid "$3"
    cg="/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")/launches/$3"
    if [ -n "${4:-}" ]; then hex "$4"; cg="$cg/$4"; fi
    for f in memory.max memory.swap.max cpu.max pids.max; do echo "$f $(cat "$cg/$f")"; done
    echo "oom_kill $(awk '$1 == "oom_kill" { print $2 }' "$cg/memory.events")" ;;
  uid-events)
    echo "host swap_total $(awk '$1 == "SwapTotal:" { print $2 }' /proc/meminfo)"
    for a in people agents; do
      top="/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$(unit_of "$a")")/launches"
      [ -d "$top" ] || continue
      for cg in "$top"/*/; do
        [ -f "$cg/memory.events.local" ] || continue
        if [ "$a/$(basename "$cg")" = "$my_aud/$me" ]; then
          k="$my_aud/$me"
          echo "$k oom_kill $(awk '$1 == "oom_kill" { print $2 }' "$cg/memory.events")"
          awk -v k="$k" '$1 == "max" || $1 == "oom" { print k, "local_" $1, $2 }' "$cg/memory.events.local"
          echo "$k swap_max $(cat "$cg/memory.swap.max")"
        else
          awk '$1 == "oom_kill" { print "oom_kill", $2 }' "$cg/memory.events"
          awk '$1 == "max" || $1 == "oom" { print "local_" $1, $2 }' "$cg/memory.events.local"
        fi
      done
    done | awk 'NF == 2 { sum[$1] += $2; next } { print } END { for (f in sum) print "others", f, sum[f] }' ;;
  execlog)
    own="$(systemctl show -p ControlGroup --value "$(unit_of "$my_aud")")"
    awk -F '\t' -v own="$own" 'index($1, own) == 1' /run/maknae-tool-run/installed-live-845.exec ;;
  unit)
    unit="$(aud "$2")"
    echo "pid $(systemctl show -p MainPID --value "$unit")"
    echo "restarts $(systemctl show -p NRestarts --value "$unit")"
    echo "active $(systemctl is-active "$unit" || :)"
    ucg="/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")"
    for f in pids.max memory.max memory.swap.max; do echo "$f $(cat "$ucg/$f")"; done
    echo "oom_kill $(awk '$1 == "oom_kill" { print $2 }' "$ucg/memory.events")" ;;
  forget-image)
    aud "$2" >/dev/null; caller_uid "$3"
    image="$(sed -n 's/^MAKNAE_845_IMAGE=//p' "$state/env")"; [ -n "$image" ] || fail "no image in the rig's env"
    store="/var/lib/maknae-tool-run/$2/$3/images"
    [ -d "$store" ] || exit 0
    scratch="$(mktemp -d)"; trap 'rm -rf "$scratch"' EXIT
    "$libexec/real-podman" --root="$store" --runroot="$scratch/run" --tmpdir="$scratch/tmp" rmi --ignore --force "$image" >/dev/null
    if "$libexec/real-podman" --root="$store" --runroot="$scratch/run" --tmpdir="$scratch/tmp" image exists "$image"; then fail "$image is still in $store"; fi ;;
  foreign) [ "$(as_other ls -A "$foreign")" = foreign ] && as_other cat "$foreign/foreign" || as_other ls -lA "$foreign" ;;
  *) fail "unknown: ${1:-}" ;;
esac
OBS
}

# Runs the test binary as the person, in a login session of their own.
r_as_person() { # rest: env assignments, then test arguments
  ssh -q -i "$r_state/ssh" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new \
    -o UserKnownHostsFile="$r_state/known_hosts" "$r_person@127.0.0.1" "$(printf '%q ' /usr/bin/env "$@")" </dev/null
}

# Adds the rig's grants to the top-level permissions.allow of authz.yaml.
r_grant_people() {
  local authz=/etc/maknae/authz.yaml g lines=""
  while IFS= read -r g; do lines="$lines    - \"$g\"\n"; done <"$r_state/config/grants"
  awk -v add="$lines" '
    /^permissions:$/ { top = 1; print; next }
    top && /^  allow:$/ { print; printf "%s", add; done = 1; top = 0; next }
    /^[^ #]/ { top = 0 }
    { print }
    END { if (!done) exit 3 }' "$authz" >"$r_state/authz.yaml" || die "$authz has no top-level permissions.allow"
  cat "$r_state/authz.yaml" >"$authz"
}

r_grant_agent() {
  local policy="/etc/maknae/agents/$r_agent/policy.yaml" g
  [ -f "$policy" ] || die "$policy does not exist: is $r_agent enrolled?"
  {
    printf 'schema_version: 1\ntaskers: ["%s"]\npermissions:\n  allow:\n' "$r_person"
    while IFS= read -r g; do printf '    - "%s"\n' "$g"; done <"$r_state/config/grants"
    printf '  deny: []\nactions:\n  allow: ["fs.*", "tool.catalog", "tool.invoke", "session.*"]\n'
  } >"$policy"
}

# Each caller may observe its own audience, uid, runner, trail and group only.
r_observe_refusals() {
  local pu au self own other_aud other_uid other_name other_group refused kept
  pu="$(id -u "$r_person")"; au="$(id -u "$r_agent")"
  for self in "$r_person" "$r_agent"; do
    if [ "$self" = "$r_person" ]; then
      other_aud=agents other_uid="$au" other_name="$r_agent" other_group=maknae-agents; own=people
    else
      other_aud=people other_uid="$pu" other_name="$r_person" other_group=maknae; own=agents
    fi
    as_user "$self" sudo -n "$r_libexec/observe" launches "$own" "$(id -u "$self")" >/dev/null || die "observe refused $self its own launches"
    kept="$(printf '%s\n' \
      "{\"action\":\"tool.invoke\",\"subject\":{\"user\":\"$self\"},\"n\":1}" \
      "{\"action\":\"proxy.connection.admitted\",\"subject\":{\"user\":\"maknae-proxy\"},\"connection\":{\"uid\":$(id -u "$self")},\"n\":2}" \
      "{\"action\":\"tool.invoke\",\"subject\":{\"user\":\"$other_name\"},\"n\":3}" \
      "{\"action\":\"proxy.connection.admitted\",\"subject\":{\"user\":\"$self\"},\"connection\":{\"uid\":$other_uid},\"n\":4}" \
      | /usr/bin/python3 -I "$r_libexec/audit-mine" "$self" "$(id -u "$self")" | sed 's/.*"n":\([0-9]\).*/\1/' | tr -d '\n')"
    [ "$kept" = 12 ] || die "the audit filter kept records ${kept:-none} for $self, not 1 and 2"
    for refused in "group add $r_person $r_other" "group add $r_agent maknae" "relays 0" "pull-port 0" \
        "witness 192.0.2.1" "ls /etc" "ls /run/maknae-tool-run/$own/$(id -u "$self")/../../../../etc" "audit x" "non-kernel root" \
        "group add $other_name $other_group" "restart $other_aud" "unit $other_aud" "non-kernel $other_aud" \
        "journal $(case "$other_aud" in people) echo maknae-tool-run.service ;; agents) echo maknae-tool-run-agent.service ;; esac) 0" \
        "launches $other_aud $other_uid" "relays $other_uid" "holds $other_aud $other_uid sentinel-845-x" \
        "state $other_aud $other_uid 00000000000000000000000000000000" "bounds $other_aud $other_uid" \
        "forget-image $other_aud $other_uid" "forget-image $own $other_uid" \
        "ls /run/maknae-tool-run/$other_aud/$other_uid"; do
      # shellcheck disable=SC2086
      if as_user "$self" sudo -n "$r_libexec/observe" $refused >/dev/null 2>&1; then
        die "observe accepted '$refused' from $self"
      fi
    done
  done
}

# Adds the rig's forge to the apis of the Egress Daemon's minting.yaml, so intake observes the
# person's reach on it at the stand-in.
r_mint_api() {
  local api="$r_state/config/minting-api.yaml" host
  host="$(sed -n '1s/^  \([^:]*\):$/\1/p' "$api")"; [ -n "$host" ] || die "$api names no host"
  if [ ! -e "$r_minting" ]; then
    { echo "apis:"; cat "$api"; } | install -m 0640 -o root -g _maknae-egress /dev/stdin "$r_minting"
    return
  fi
  grep -q "^  $host:\$" "$r_minting" && die "$r_minting has $host already"
  if grep -q '^apis:$' "$r_minting"; then
    awk -v f="$api" '{ print } /^apis:$/ { while ((getline l <f) > 0) print l }' "$r_minting" >"$r_state/minting.yaml"
  else
    { cat "$r_minting"; echo "apis:"; cat "$api"; } >"$r_state/minting.yaml"
  fi
  install -m 0640 -o root -g _maknae-egress "$r_state/minting.yaml" "$r_minting"
}

# The forge stand-in, as the registry's account, with the rig's leaf; it answers the person's
# token alone.
r_forge_up() {
  local ip="$1" base
  base="$(cat "$r_state/config/forge-base")"; [ -n "$base" ] || die "the rig config names no forge base"
  install -m 0644 "$r_state/config/forge-stand-in.py" "$r_libexec/forge-stand-in.py"
  install -m 0644 "$r_state/config/forge-repo.json" "$r_libexec/forge-repo.json"
  if el; then
    restorecon "$r_libexec/forge-stand-in.py" "$r_libexec/forge-repo.json"
    if [ -f "$r_state/fapolicyd" ]; then
      fapolicyd-cli --file add "$r_libexec/forge-stand-in.py" --trust-file installed-live-845 && fapolicyd-cli --update
    fi
  fi
  sed -n 's/^MAKNAE_845_OWN_TOKEN=//p' "$r_state/env" | as_user_write "$r_reg_user" 0600 "$r_reg_home/forge-token"
  systemd-run -q --unit="$r_forge_unit" -p User="$r_reg_user" /usr/bin/python3 -I "$r_libexec/forge-stand-in.py" \
    "$ip" "$r_forge_port" "$r_reg_home/forge-token" "$r_libexec/forge-repo.json" "$base" \
    "$r_reg_home/leaf.pem" "$r_reg_home/leaf.key"
  for _ in $(seq 50); do curl -s -o /dev/null "https://$ip:$r_forge_port/" 2>/dev/null && break; sleep 0.2; done
  [ "$(curl -s -o /dev/null -w '%{http_code}' "https://$ip:$r_forge_port/repos/$base")" = 401 ] \
    || die "the forge stand-in does not answer: $(journalctl -u "$r_forge_unit" -n 20 --no-pager)"
}

r_up() {
  local bin="${1:?usage: rootful-up <test binary>}" ip digest c home
  [ -x "$bin" ] || die "$bin is not an executable"
  [ -n "$r_person" ] || die "MAKNAE_845_PERSON names no person"
  if el; then
    rpm -q maknae maknae-launch >/dev/null || die "maknae and maknae-launch are not installed"
    [ "$(getenforce)" = Enforcing ] || die "SELinux is not enforcing"
  else
    dpkg -s maknae maknae-launch >/dev/null 2>&1 || die "maknae and maknae-launch are not installed"
  fi
  for t in podman cosign openssl python3 ssh-keygen runuser curl; do command -v "$t" >/dev/null || die "$t is not installed"; done
  id "$r_person" >/dev/null || die "the person $r_person does not exist"
  id "$r_agent" >/dev/null || die "the agent $r_agent does not exist"
  home="$(r_home "$r_person")"
  [ -f "$home/.maknae/maknae.yaml" ] || die "$r_person has no ~/.maknae/maknae.yaml: run maknae login as $r_person first"
  [ -f "$(r_cred)" ] || die "$(r_cred) does not exist: is $r_agent enrolled?"
  [ -f "$r_audit" ] || die "$r_audit does not exist"
  systemctl is-active --quiet maknaed || die "maknaed is not running"
  [ ! -e "$r_state" ] || die "$r_state exists: run rootful-down first"
  systemctl start maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket
  for s in /run/maknae-tool/run.sock /run/maknae-tool/relay.sock /run/maknae-tool/run-agents.sock /run/maknae-tool/relay-agents.sock; do
    [ -S "$s" ] || die "$s is not listening"
    [ "$(stat -c %U:%G:%a "$s")" = root:_maknae:660 ] || die "$s is $(stat -c %U:%G:%a "$s"), not root:_maknae:660"
  done
  install -d -m 0700 "$r_state" "$r_state/tls" "$r_state/tmp" "$r_state/config"
  install -d -m 0755 "$r_run"
  install -d -o "$r_agent" -m 0755 "$r_run/handoff"
  ip="$(lan_ip)"; [ -n "$ip" ] || die "no LAN address"

  tar --acls --xattrs -cpf "$r_state/etc-maknae.tar" -C /etc maknae
  cp -a "$site" "$r_state/launch.yaml.orig"
  r_in_group "$r_person" maknae && touch "$r_state/person-in-maknae"
  r_in_group "$r_agent" maknae-agents && touch "$r_state/agent-in-maknae-agents"
  if systemctl is-active --quiet "maknae-agent@$r_agent.service"; then
    systemctl stop "maknae-agent@$r_agent.service"; touch "$r_state/agentd-was-active"
  fi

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
  r_observe >"$r_libexec/observe"; chmod 0755 "$r_libexec/observe"
  r_audit_mine >"$r_libexec/audit-mine"; chmod 0644 "$r_libexec/audit-mine"
  install -m 0755 /usr/bin/podman "$r_libexec/real-podman"
  install -m 0755 "$(readlink -f /usr/bin/cosign)" "$r_libexec/real-cosign"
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
    chcon --reference=/usr/bin/podman "$r_libexec/real-podman"
    chcon --reference="$(readlink -f /usr/bin/cosign)" "$r_libexec/real-cosign"
    if systemctl is-active --quiet fapolicyd; then
      fapolicyd-cli --file add "$r_libexec" --trust-file installed-live-845 && fapolicyd-cli --update
      touch "$r_state/fapolicyd"
    fi
  fi

  id "$r_reg_user" >/dev/null 2>&1 && die "$r_reg_user exists already"
  useradd -r -m -d "$r_reg_home" -s /usr/sbin/nologin "$r_reg_user"; echo "$r_reg_user" >>"$r_state/users"
  as_user "$r_reg_user" install -d -m 0700 "$r_reg_home/data"
  for f in leaf.pem leaf.key; do as_user_write "$r_reg_user" 0600 "$r_reg_home/$f" <"$r_state/tls/$f"; done
  systemd-run -q --unit="$r_registry_unit" -p User="$r_reg_user" \
    -E REGISTRY_HTTP_ADDR="$ip:$r_port" -E REGISTRY_HTTP_TLS_CERTIFICATE="$r_reg_home/leaf.pem" \
    -E REGISTRY_HTTP_TLS_KEY="$r_reg_home/leaf.key" -E REGISTRY_STORAGE_FILESYSTEM_ROOTDIRECTORY="$r_reg_home/data" \
    "$r_libexec/registry" serve "$r_libexec/registry.yml"
  for _ in $(seq 50); do curl -fsS "https://$ip:$r_port/v2/" >/dev/null 2>&1 && break; sleep 0.2; done
  curl -fsS "https://$ip:$r_port/v2/" >/dev/null || die "the registry does not answer: $(journalctl -u "$r_registry_unit" -n 20 --no-pager)"
  r_podman push -q --digestfile "$r_state/signed.digest" "$curl_image" "$ip:$r_port/t845/curl:1"
  digest="$(cat "$r_state/signed.digest")"
  (cd "$r_state" && COSIGN_PASSWORD='' cosign generate-key-pair --output-key-prefix cosign >/dev/null 2>&1)
  # shellcheck disable=SC2046
  COSIGN_PASSWORD='' cosign sign --yes --key "$r_state/cosign.key" $(cosign_flags) "$ip:$r_port/t845/curl@$digest" >/dev/null 2>&1 \
    || die "cosign could not sign $ip:$r_port/t845/curl@$digest"
  install -m 0644 "$r_state/cosign.pub" "$r_key"
  {
    echo "MAKNAE_845_IMAGE=$ip:$r_port/t845/curl@$digest"
    echo "MAKNAE_845_REGISTRY=$ip:$r_port"
    echo "MAKNAE_845_LAN=$ip"
    echo "MAKNAE_845_FOREIGN=$r_foreign"
    echo "MAKNAE_845_HANDOFF=$r_run/handoff"
    echo "MAKNAE_845_FORGE_API=$ip:$r_forge_port"
    echo "MAKNAE_845_OWN_TOKEN=sentinel-845-$(openssl rand -hex 16)"
  } >"$r_state/env"

  # shellcheck disable=SC2046
  env $(cat "$r_state/env") MAKNAE_845_CONFIG_OUT="$r_state/config" \
    "$r_libexec/installed_live" --ignored --exact rootful::serve_write_the_rig_config --test-threads=1 >/dev/null
  [ -s "$r_state/config/tools.yaml" ] || die "the test binary wrote no rig config"
  [ -e /etc/maknae/grammars/sh.yaml ] && die "/etc/maknae/grammars/sh.yaml exists already"
  grep -q '^forges:' /etc/maknae/maknae.yaml && die "/etc/maknae/maknae.yaml has forges already; the rig adds its own"
  install -d -m 0750 -o root -g _maknae /etc/maknae/tools.d /etc/maknae/grammars
  install -m 0640 -o root -g _maknae "$r_state/config/tools.yaml" /etc/maknae/tools.d/installed-live-845.yaml
  install -m 0640 -o root -g _maknae "$r_state/config/sh.yaml" /etc/maknae/grammars/sh.yaml
  cat "$r_state/config/forges.yaml" >>/etc/maknae/maknae.yaml
  r_grant_people
  r_grant_agent
  r_mint_api
  if el; then restorecon -RF /etc/maknae; fi
  r_forge_up "$ip"

  sed -e 's/^  sbom: true$/  sbom: false/' -e 's/^  allow_unencrypted: false$/  allow_unencrypted: true/' \
      -e 's/^  mode: rootless$/  mode: rootful/' \
      -e "s|^  keys: \[\]\$|  keys:\n    - path: $r_key\n      format: cosign|" "$r_state/launch.yaml.orig" >"$site"
  grep -q '^  mode: rootful$' "$site" || sed -i 's/^runtime:$/runtime:\n  mode: rootful/' "$site"
  for want in "path: $r_key" '  allow_unencrypted: true' '  mode: rootful'; do grep -q -- "$want" "$site" || die "$site did not take '$want'"; done
  if el; then restorecon "$site" "$r_key"; fi

  id "$r_other" >/dev/null 2>&1 && die "$r_other exists already"
  useradd -m "$r_other"; echo "$r_other" >>"$r_state/users"
  as_user "$r_other" install -d -m 0755 "$r_foreign"
  echo sentinel-845-foreign | as_user_write "$r_other" 0644 "$r_foreign/foreign"

  ssh-keygen -q -t ecdsa -b 384 -N '' -C "$r_marker" -f "$r_state/ssh"
  as_user "$r_person" install -d -m 0700 "$home/.ssh"
  [ -L "$home/.ssh" ] && die "$home/.ssh is a link"
  as_user "$r_person" sh -c 'cat >>"$1" && chmod 0600 "$1"' sh "$home/.ssh/authorized_keys" <"$r_state/ssh.pub"
  if el; then restorecon -RF "$home/.ssh"; fi

  printf '%s ALL=(root) NOPASSWD: %s/observe\n%s ALL=(root) NOPASSWD: %s/observe\n' \
    "$r_person" "$r_libexec" "$r_agent" "$r_libexec" >/etc/sudoers.d/installed-live-845
  chmod 0440 /etc/sudoers.d/installed-live-845
  visudo -cq -f /etc/sudoers.d/installed-live-845 || die "the sudoers drop-in does not parse"
  r_observe_refusals

  systemctl stop maknae-tool-run.service maknae-tool-run-agent.service
  for u in maknae-tool-run.service maknae-tool-run-agent.service; do
    [ -d "/etc/systemd/system/$u.d" ] || { install -d -m 0755 "/etc/systemd/system/$u.d"; echo "$u" >>"$r_state/runner-dropin-dirs"; }
    printf '[Service]\nBindReadOnlyPaths=%s:/usr/bin/podman %s:/usr/bin/cosign\n' "$r_libexec/exec-watch" "$r_libexec/exec-watch" \
      >"/etc/systemd/system/$u.d/installed-live-845.conf"
  done
  systemctl daemon-reload
  install -d -m 0755 /run/maknae-tool-run
  install -m 0600 /dev/null "$r_exec_log"
  if el; then restorecon "$r_exec_log"; fi
  systemctl restart maknaed maknae-proxy maknae-egress
  for _ in $(seq 100); do systemctl is-active --quiet maknaed && break; sleep 0.2; done
  systemctl is-active --quiet maknaed || die "maknaed did not take the rig's config: $(journalctl -u maknaed -n 30 --no-pager)"
  # shellcheck disable=SC2046
  r_as_person $(cat "$r_state/env") MAKNAE_845_STORE_TOKEN=put \
    "$r_libexec/installed_live" --ignored --exact rootful::serve_store_the_persons_forge_token --test-threads=1 >/dev/null \
    || die "$r_person's forge token for installed-live-845.forge was not stored"
  touch "$r_state/token-stored"
  say "rootful-up: $(grep -v '^MAKNAE_845_OWN_TOKEN=' "$r_state/env" | tr '\n' ' ')"
}

r_suite() { # $1=audience
  local aud="$1" envs=() line
  while IFS= read -r line; do envs+=("$line"); done <"$r_state/env"
  case "$aud" in
    people)
      r_as_person "${envs[@]}" MAKNAE_845_AUDIENCE=people MAKNAE_845_ACCOUNT="$r_person" \
        "$r_libexec/installed_live" --ignored --test-threads=1 --nocapture "${MAKNAE_845_ONLY:-rootful::}" --skip rootful::serve_ ;;
    agents)
      r_as_person "${envs[@]}" MAKNAE_845_SUBMIT_FOR="$r_agent" \
        "$r_libexec/installed_live" --ignored --exact rootful::serve_submit_the_agents_task --test-threads=1 --nocapture \
        || die "$r_person could not submit $r_agent's task"
      local props=(-p User="$r_agent" -p WorkingDirectory=/ -p LoadCredentialEncrypted="maknae-agent-secret-id:$(r_cred)")
      for line in "${envs[@]}"; do props+=(-E "$line"); done
      systemd-run --quiet --wait --pipe --collect "${props[@]}" \
        -E MAKNAE_845_AUDIENCE=agents -E MAKNAE_845_ACCOUNT="$r_agent" \
        "$r_libexec/installed_live" --ignored --test-threads=1 --nocapture "${MAKNAE_845_ONLY:-rootful::}" --skip rootful::serve_ </dev/null ;;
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
  [ "$#" -gt 0 ] || set -- agents people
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
  local u home agent_home
  home="$(r_home "$r_person" 2>/dev/null || :)"
  agent_home="$(r_home "$r_agent" 2>/dev/null || :)"
  if [ -f "$r_state/token-stored" ]; then
    # shellcheck disable=SC2046
    r_as_person $(cat "$r_state/env") MAKNAE_845_STORE_TOKEN=delete \
      "$r_libexec/installed_live" --ignored --exact rootful::serve_store_the_persons_forge_token --test-threads=1 >/dev/null \
      || say "$r_person's forge token for installed-live-845.forge was not removed"
  fi
  for u in "$r_registry_unit" "$r_forge_unit"; do
    systemctl stop "$u" 2>/dev/null || :
    systemctl reset-failed "$u" 2>/dev/null || :
  done
  systemctl stop maknae-tool-run.service maknae-tool-run-agent.service 2>/dev/null || :
  if [ -f "$r_state/etc-maknae.tar" ]; then rm -rf /etc/maknae; tar --acls --xattrs -xpf "$r_state/etc-maknae.tar" -C /etc; fi
  [ -f "$r_state/launch.yaml.orig" ] && cp -a "$r_state/launch.yaml.orig" "$site"
  rm -f "$r_key" /etc/sudoers.d/installed-live-845 "$(r_anchor)"; r_update_trust
  rm -f /etc/systemd/system/maknae-tool-run.service.d/installed-live-845.conf /etc/systemd/system/maknae-tool-run-agent.service.d/installed-live-845.conf
  [ -f "$r_state/runner-dropin-dirs" ] && { while IFS= read -r u; do rmdir "/etc/systemd/system/$u.d" || :; done <"$r_state/runner-dropin-dirs"; }
  systemctl daemon-reload
  rm -f "$r_exec_log"
  if el; then restorecon -RF /etc/maknae "$site" 2>/dev/null || :; fi
  [ -f "$r_state/fapolicyd" ] && { fapolicyd-cli --file delete "$r_libexec" --trust-file installed-live-845 || :; rm -f /etc/fapolicyd/trust.d/installed-live-845; fapolicyd-cli --update || :; }
  if [ -n "$home" ]; then
    as_user "$r_person" sh -c '[ ! -f "$2" ] || sed -i "/ $1\$/d" "$2"' sh "$r_marker" "$home/.ssh/authorized_keys"
    as_user "$r_person" rm -rf "$home/installed-live-845"
  fi
  [ -n "$agent_home" ] && as_user "$r_agent" find "$agent_home/tasks" -maxdepth 3 -name installed-live-845 -type d -exec rm -rf {} + 2>/dev/null || :
  [ -f "$r_state/person-in-maknae" ] && { r_in_group "$r_person" maknae || gpasswd -a "$r_person" maknae >/dev/null; }
  [ -f "$r_state/agent-in-maknae-agents" ] && { r_in_group "$r_agent" maknae-agents || gpasswd -a "$r_agent" maknae-agents >/dev/null; }
  if [ -f "$r_state/users" ]; then
    while IFS= read -r u; do
      pkill -u "$u" 2>/dev/null || :
      userdel -r "$u" 2>/dev/null || say "$u was not removed"
    done <"$r_state/users"
  fi
  systemctl restart maknaed maknae-proxy maknae-egress || say "maknaed, maknae-proxy or maknae-egress did not start again"
  [ -f "$r_state/agentd-was-active" ] && { systemctl start "maknae-agent@$r_agent.service" || say "maknae-agent@$r_agent did not start again"; }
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
  *) die "usage: $0 up <test binary> | run [user...] | down | selftest | rootful-up <test binary> | rootful-run [agents|people...] | rootful-down" ;;
esac
