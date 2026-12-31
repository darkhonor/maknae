#!/usr/bin/env bash
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../../.." && pwd)"
die() { echo "FAIL: selinux-launch-policy: $*"; exit 1; }
trap 'echo "FAIL: selinux-launch-policy: line $LINENO: $BASH_COMMAND exited $?"' ERR

[ "$(id -u)" = 0 ] || die "run as root: the scratch store is a copy of /var/lib/selinux"
for t in make semodule sesearch seinfo matchpathcon; do command -v "$t" >/dev/null || die "$t is not installed"; done
[ -x /usr/libexec/selinux/hll/pp ] || die "/usr/libexec/selinux/hll/pp is not installed"
[ -f /usr/share/selinux/devel/Makefile ] || die "selinux-policy-devel is not installed"
[ -f /etc/selinux/config ] || die "/etc/selinux/config is absent"
store="$(. /etc/selinux/config; echo "${SELINUXTYPE:-}")"
[ -n "$store" ] && [ -d "/var/lib/selinux/$store" ] || die "no policy store for '$store'"

scratch="$(mktemp -d /var/tmp/maknae-launch-policy.XXXXXXXX)"
trap 'rm -rf -- "$scratch"' EXIT INT TERM
root="$scratch/root"
mkdir -p "$root/var/lib/selinux" "$root/etc/selinux"
cp -a "/var/lib/selinux/$store" "$root/var/lib/selinux/"
cp -a "/etc/selinux/$store" /etc/selinux/config "$root/etc/selinux/"
grep -v '^expand-check' /etc/selinux/semanage.conf >"$scratch/semanage.conf"

pass_n=0; fail_n=0; vio_n=0
ok()  { printf 'fixture-ok: %s\n' "$1"; pass_n=$((pass_n+1)); }
bad() { printf 'FIXTURE-FAIL: %s\n' "$1"; fail_n=$((fail_n+1)); }

build() { # $1=dir $2=extra rules appended to maknae_launch.te
  mkdir -p "$1"
  cp "$repo/packaging/common/maknae.te" "$repo/packaging/common/maknae.fc" \
     "$repo/packaging/launch/maknae_launch.te" "$repo/packaging/launch/maknae_launch.fc" \
     "$repo/packaging/launch/maknae_launch.if" "$1/" 2>/dev/null || return 1
  printf '%s\n' "${2:-}" >>"$1/maknae_launch.te"
  make -C "$1" -f /usr/share/selinux/devel/Makefile maknae.pp maknae_launch.pp >"$1/make.log" 2>&1
}

install() { # $1=dir $2=expand-check $3=store root, default $root; prints semodule's output
  local r="${3:-$root}"
  { cat "$scratch/semanage.conf"; echo "expand-check=$2"; } >"$r/etc/selinux/semanage.conf"
  semodule -p "$r" -s "$store" -n -X 200 -i "$1/maknae.pp" "$1/maknae_launch.pp" 2>&1
}

ours() { awk '/^neverallow check failed at / {on = ($0 ~ /\/200\/maknae_launch\/cil:/)} on' || :; }
# maknae.te's own agentd tty neverallows already fail against the daemon attribute's boolean rules,
# so a violation of a maknae.te neverallow is matched by its target as well.
base() { awk -v t="$1" '/^neverallow check failed at / {on = ($0 ~ /\/200\/maknae\/cil:/)} on && $0 ~ ("^ *\\(neverallow [a-z0-9_]+ " t " ")' || :; }

runners='maknae_tool_run_people_t maknae_tool_run_agents_t'
[ -f "$repo/packaging/launch/maknae_launch.te" ] || die "packaging/launch/maknae_launch.te does not exist"
build "$scratch/clean" || die "the module does not build: $(tail -5 "$scratch/clean/make.log" 2>/dev/null)"
clean="$(install "$scratch/clean" 1 || :)"
found="$(ours <<<"$clean")"
[ -z "$found" ] && ok "the module's neverallows hold over the whole policy" \
  || bad "the module's neverallows fail: $found"
found="$(base maknae_egress_control_sock_t <<<"$clean")"
[ -z "$found" ] && ok "maknae.te's neverallows on the egress control socket hold over the whole policy" \
  || bad "maknae.te's egress control socket neverallows fail: $found"
found="$(base maknae_proxy_control_sock_t <<<"$clean")"
[ -z "$found" ] && ok "maknae.te's neverallows on the proxy control socket hold over the whole policy" \
  || bad "maknae.te's proxy control socket neverallows fail: $found"
base_creds='(maknaed_cred_t|maknae_egress_cred_t|maknae_agentd_cred_t|maknae_proxy_cred_t)'
found="$(base "$base_creds" <<<"$clean")"
[ -z "$found" ] && ok "maknae.te's credential neverallows hold over the whole policy" \
  || bad "maknae.te's credential neverallows fail: $found"
out="$(install "$scratch/clean" 0)" || die "the module does not install into the scratch store: $out"
pol="$(ls "$root/etc/selinux/$store/policy/policy."* | sort -V | tail -1)"
[ -f "$pol" ] || die "the scratch store wrote no binary policy"

want_types='maknae_confine_exec_t maknae_launch_cred_t maknae_launch_etc_t maknae_launch_exec_t maknae_launch_order_sock_t maknae_launch_runtime_t maknae_launch_state_t maknae_launch_t maknae_launch_tmpfs_t maknae_launch_user_runtime_t maknae_launch_user_sock_t maknae_launch_user_state_t maknae_launch_user_t maknae_relay_port_t maknae_tool_relay_sock_t maknae_tool_relay_t maknae_tool_run_agents_cred_t maknae_tool_run_agents_held_t maknae_tool_run_agents_run_t maknae_tool_run_agents_sock_t maknae_tool_run_agents_state_t maknae_tool_run_agents_t maknae_tool_run_exec_t maknae_tool_run_people_cred_t maknae_tool_run_people_held_t maknae_tool_run_people_run_t maknae_tool_run_people_sock_t maknae_tool_run_people_state_t maknae_tool_run_people_t maknae_tool_run_runtime_t maknae_tool_run_run_top_t maknae_tool_run_state_top_t maknae_tool_run_var_lib_t maknae_tool_run_volume_t'
got_types="$(seinfo "$pol" -t | awk '$1 ~ /^maknae_(launch|relay|confine|tool_run|tool_relay)/ {print $1}' | sort | tr '\n' ' ' | sed 's/ $//')"
[ "$got_types" = "$want_types" ] && ok "the module declares exactly: $want_types" \
  || bad "the module's types are '$got_types', not '$want_types'"
for H in maknae_launch_t maknae_launch_user_t $runners maknae_tool_relay_t; do
  seinfo "$pol" -a domain -x | grep -w "$H" >/dev/null && ok "$H is a domain" || bad "$H is not a domain"
done
seinfo "$pol" -a port_type -x | grep -w maknae_relay_port_t >/dev/null && ok "maknae_relay_port_t is a port type" \
  || bad "maknae_relay_port_t is not a port type"

reach() { # $1=source $2=target $3=class $4=perm; sets r
  r="$(sesearch "$pol" -A -s "$1" -t "$2" -c "$3" -p "$4" 2>&1)" \
    || die "sesearch cannot query $1 $2:$3 $4; a type, class or permission is missing from the policy: $r"
}
has() { reach "$@"; [ -n "$(grep -v ' \[ ' <<<"$r")" ] && ok "allow $1 $2:$3 $4" || bad "no unconditional allow $1 $2:$3 $4"; }
never() { reach "$@"; [ -z "$r" ] && ok "nothing allows $1 $2:$3 $4" || bad "$1 $2:$3 $4 is allowed: $(echo $r)"; }
quiet() {
  r="$(sesearch "$pol" --dontaudit -s "$1" -t "$2" -c "$3" -p "$4" 2>&1)" \
    || die "sesearch cannot query dontaudit $1 $2:$3 $4: $r"
  [ -n "$r" ] && ok "dontaudit $1 $2:$3 $4" || bad "no dontaudit $1 $2:$3 $4"
}

for H in maknaed_t maknae_agentd_t maknae_egress_t maknae_proxy_t; do
  has "$H" sysfs_t dir search
  has "$H" security_t dir search
  has "$H" security_t file getattr
done
for R in $runners; do for t in user_home_t maknae_agent_home_t; do never "$R" "$t" lnk_file read; done; done
for p in create unlink; do never maknae_tool_relay_t cgroup_t file "$p"; done
has maknae_tool_relay_t cgroup_t file write
reach maknae_agentd_t maknae_launch_t unix_stream_socket connectto
[ -z "$(grep -v ' \[ ' <<<"$r")" ] \
  && ok "no unconditional allow maknae_agentd_t maknae_launch_t:unix_stream_socket connectto" \
  || bad "maknae_agentd_t maknae_launch_t:unix_stream_socket connectto is allowed unconditionally"
has maknae_launch_t maknae_agentd_t fd use
for p in open read search getattr; do has maknae_launch_t maknae_agent_home_t dir "$p"; done
for c in file lnk_file sock_file fifo_file; do has maknae_launch_t maknae_agent_home_t "$c" getattr; done
has maknae_tool_t maknae_relay_port_t tcp_socket name_connect
for H in maknae_launch_t maknae_launch_user_t $runners; do
  has maknae_tool_t "$H" fd use
  for p in write getattr; do has maknae_tool_t "$H" fifo_file "$p"; done
  never maknae_tool_t "$H" fifo_file open
done
for p in open read search getattr; do has maknaed_t maknae_launch_etc_t dir "$p"; done
for p in read open getattr; do has maknaed_t maknae_launch_etc_t file "$p"; done
for d in maknaed_t maknae_egress_t maknae_agentd_t maknae_proxy_t maknae_launch_t maknae_launch_user_t $runners staff_t user_t; do
  for p in open read search getattr; do has "$d" maknae_external_t dir "$p"; done
  for p in read open getattr; do has "$d" maknae_external_t file "$p"; done
done
for p in add_name write; do has init_t maknae_launch_state_t dir "$p"; done
for H in maknae_launch_t maknae_launch_user_t; do
  if [ "$H" = maknae_launch_t ]; then
    R=maknae_launch_runtime_t S=maknae_launch_state_t OR=maknae_launch_user_runtime_t OS=maknae_launch_user_state_t
  else
    R=maknae_launch_user_runtime_t S=maknae_launch_user_state_t OR=maknae_launch_runtime_t OS=maknae_launch_state_t
  fi
  has "$H" maknae_proxy_port_t tcp_socket name_connect
  has "$H" maknae_relay_port_t tcp_socket name_bind
  for p in create bind listen accept connect setattr connectto; do has "$H" "$H" unix_stream_socket "$p"; done
  has "$H" security_t file getattr
  if seinfo "$pol" -c user_namespace | grep -qw user_namespace; then
    has "$H" "$H" user_namespace create
  else
    ok "the host policy has no user_namespace class"
  fi
  for p in read write; do has "$H" security_t file "$p"; done
  has "$H" security_t security check_context
  for p in read_policy load_policy setenforce setbool setsecparam setcheckreqprot; do never "$H" security_t security "$p"; done
  for p in read open getattr; do has "$H" passwd_file_t file "$p"; done
  for p in create write; do has "$H" "$H" unix_dgram_socket "$p"; done
  has "$H" init_t unix_dgram_socket sendto
  has "$H" init_var_run_t sock_file write
  has "$H" init_var_run_t dir search
  for p in setcap setpgid setkeycreate setexec setsched; do has "$H" "$H" process "$p"; done
  has "$H" maknae_tool_t process transition
  has "$H" maknae_tool_t process2 nnp_transition
  has "$H" container_file_t file map
  has "$H" random_device_t chr_file ioctl
  for p in open read write; do never "$H" random_device_t chr_file "$p"; done
  has "$H" maknae_tool_t process signal
  never "$H" maknae_tool_t process ptrace
  has "$H" maknae_tool_t dir search
  for p in open read; do has "$H" maknae_tool_t file "$p"; done
  for p in write append; do never "$H" maknae_tool_t file "$p"; done
  for p in connect write; do never "$H" "$H" udp_socket "$p"; done
  has "$H" maknae_tool_t key create
  for p in sys_admin setuid setgid dac_override dac_read_search setfcap sys_ptrace sys_chroot chown fowner fsetid kill net_admin sys_nice setpcap; do
    has "$H" "$H" cap_userns "$p"
  done
  never "$H" "$H" capability sys_admin
  for p in setuid setgid; do has "$H" "$H" capability "$p"; done
  for t in container_runtime_exec_t conmon_exec_t pasta_exec_t iptables_exec_t bin_t; do has "$H" "$t" file execute; done
  never "$H" rpm_exec_t file execute
  for t in fs_t tmpfs_t container_file_t proc_t sysfs_t cgroup_t; do has "$H" "$t" filesystem mount; done
  for t in fs_t tmpfs_t container_file_t proc_t; do has "$H" "$t" filesystem remount; done
  for t in fs_t tmpfs_t container_file_t devpts_t; do has "$H" "$t" filesystem relabelfrom; done
  for p in getattr unmount; do has "$H" nsfs_t filesystem "$p"; done
  for t in "$R" "$S" container_file_t proc_t sysfs_t sysctl_t sysctl_irq_t tmp_t var_run_t iptables_var_run_t root_t; do
    has "$H" "$t" dir mounton
  done
  for t in "$R" container_file_t proc_t sysfs_t sysctl_t proc_kcore_t net_conf_t; do has "$H" "$t" file mounton; done
  for t in "$R" container_file_t; do has "$H" "$t" file relabelfrom; done
  for t in "$R" "$S"; do
    for p in create write add_name remove_name rmdir; do has "$H" "$t" dir "$p"; done
    for p in create write unlink map; do has "$H" "$t" file "$p"; done
    for p in create unlink; do has "$H" "$t" chr_file "$p"; done
  done
  for t in "$OR" "$OS"; do
    for p in read write add_name remove_name rmdir mounton relabelfrom; do never "$H" "$t" dir "$p"; done
    for p in read write create unlink mounton relabelfrom; do never "$H" "$t" file "$p"; done
    for p in create unlink; do never "$H" "$t" chr_file "$p"; done
  done
  for t in container_file_t iptables_var_run_t; do has "$H" "$t" dir relabelto; done
  has "$H" maknae_launch_tmpfs_t dir relabelfrom
  for p in create write unlink map execute; do has "$H" maknae_launch_tmpfs_t file "$p"; done
  for p in create unlink; do has "$H" "$R" fifo_file "$p"; done
  for p in create unlink; do has "$H" "$R" chr_file "$p"; done
  for p in create rmdir; do has "$H" iptables_var_run_t dir "$p"; done
  has "$H" iptables_var_run_t file create
  for p in create write unlink; do has "$H" cgroup_t file "$p"; done
  has "$H" cgroup_t dir create
  for p in read write lock map; do has "$H" container_runtime_tmpfs_t file "$p"; done
  for p in read write; do has "$H" tun_tap_device_t chr_file "$p"; done
  has "$H" "$H" tun_socket create
  for p in nlmsg_read nlmsg_write connect setopt; do has "$H" "$H" netlink_route_socket "$p"; done
  has "$H" "$H" udp_socket create
  for p in write connect sendto bind; do never "$H" "$H" udp_socket "$p"; done
  has "$H" sysctl_net_t file write
  for t in net_conf_t cert_t sysfs_t; do has "$H" "$t" file read; done
  has "$H" kernel_t unix_dgram_socket sendto
  has "$H" kernel_t unix_stream_socket connectto
  has "$H" systemd_userdbd_t unix_stream_socket connectto
  never "$H" maknae_proxy_port_t tcp_socket name_bind
  never "$H" user_home_t file write
done
for p in create unlink setattr getattr; do has maknae_launch_user_t maknae_launch_user_sock_t sock_file "$p"; done
for p in create write unlink; do never maknae_launch_t maknae_launch_user_sock_t sock_file "$p"; done
reach maknae_launch_user_t maknae_agentd_t fd use
[ -z "$(grep -v ' \[ ' <<<"$r")" ] \
  && ok "no unconditional allow maknae_launch_user_t maknae_agentd_t:fd use" \
  || bad "maknae_launch_user_t maknae_agentd_t:fd use is allowed unconditionally"
for p in read write add_name; do never maknae_launch_user_t maknae_agent_home_t dir "$p"; done
for p in read write; do never maknae_launch_user_t maknae_agent_home_t file "$p"; done
for d in staff_t user_t; do
  for p in signal sigkill transition; do never "$d" maknae_launch_t process "$p"; done
  never "$d" maknae_launch_t unix_stream_socket connectto
done
for p in entrypoint execute map; do has maknae_tool_t container_file_t file "$p"; done
for p in entrypoint execute read map; do has maknae_tool_t maknae_confine_exec_t file "$p"; done
for H in maknae_launch_t maknae_launch_user_t; do
  for p in execute read ioctl; do has "$H" maknae_confine_exec_t file "$p"; done
  for p in write setattr unlink; do never "$H" maknae_confine_exec_t file "$p"; done
done
for t in maknae_launch_runtime_t maknae_launch_user_runtime_t; do
  has maknae_tool_t "$t" file read
  for p in write append setattr unlink; do never maknae_tool_t "$t" file "$p"; done
done
for p in write append setattr unlink; do never maknae_tool_t maknae_confine_exec_t file "$p"; done
for t in maknae_launch_state_t maknae_launch_user_state_t maknae_launch_etc_t; do never maknae_tool_t "$t" file read; done
for p in create write unlink; do has maknae_tool_t container_file_t file "$p"; done
for H in maknae_launch_t maknae_launch_user_t; do
  for p in read write; do has maknae_tool_t "$H" fifo_file "$p"; done
done
for p in add_name remove_name write; do has maknae_tool_t user_home_t dir "$p"; done
has maknae_launch_t maknae_agent_homes_root_t dir search
for p in add_name remove_name write; do has maknae_tool_t maknae_agent_home_t dir "$p"; done
for p in create read write unlink; do has maknae_tool_t maknae_agent_home_t file "$p"; done
seinfo "$pol" -a mcs_constrained_type -x | grep -w maknae_tool_t >/dev/null && ok "maknae_tool_t is mcs_constrained_type" \
  || bad "maknae_tool_t is not mcs_constrained_type"
for p in create read write unlink; do has maknae_tool_t user_home_t file "$p"; done
for t in ssh_home_t home_cert_t user_home_dir_t; do never maknae_tool_t "$t" file read; done
never maknae_tool_t user_home_dir_t dir write
has maknae_tool_t maknae_tool_t udp_socket create
for p in write connect sendto bind; do never maknae_tool_t maknae_tool_t udp_socket "$p"; done
for H in maknae_launch_t maknae_launch_user_t; do never maknae_tool_t "$H" unix_stream_socket connectto; done
never maknae_tool_t maknae_launch_user_sock_t sock_file write
for d in staff_t user_t unconfined_t; do
  for p in search getattr; do has "$d" maknae_launch_user_runtime_t dir "$p"; done
  for p in write getattr; do has "$d" maknae_launch_user_sock_t sock_file "$p"; done
  has "$d" maknae_launch_user_t unix_stream_socket connectto
  has "$d" maknae_launch_exec_t file execute
  has "$d" maknae_launch_user_t process transition
  for p in signal sigkill signull; do has "$d" maknae_launch_user_t process "$p"; done
  for p in read write; do has maknae_launch_user_t "$d" unix_stream_socket "$p"; done
  has maknae_launch_user_t "$d" unix_dgram_socket sendto
  tt="$(sesearch "$pol" -T -s "$d" -t maknae_launch_exec_t -c process)"
  [ "$tt" = "type_transition $d maknae_launch_exec_t:process maknae_launch_user_t;" ] && ok "$d runs maknae-launch in maknae_launch_user_t" \
    || bad "$d's process transition on maknae_launch_exec_t is '$tt'"
  tt="$(sesearch "$pol" -T -s "$d" -t user_tmp_t -c dir -D maknae_launch_user_runtime_t)"
  grep -Eq "^type_transition $d user_tmp_t:dir maknae_launch_user_runtime_t \"?maknae-launch\"?;\$" <<<"$tt" \
    && ok "$d creates its runtime maknae-launch as maknae_launch_user_runtime_t" || bad "no $d user_tmp_t:dir transition named maknae-launch: '$tt'"
  tt="$(sesearch "$pol" -T -s "$d" -t gconf_home_t -c dir -D maknae_launch_user_state_t)"
  grep -Eq "^type_transition $d gconf_home_t:dir maknae_launch_user_state_t \"?maknae-launch\"?;\$" <<<"$tt" \
    && ok "$d creates maknae-launch under gconf_home_t as maknae_launch_user_state_t" || bad "no $d gconf_home_t:dir transition named maknae-launch: '$tt'"
  for t in maknae_launch_runtime_t maknae_launch_state_t maknae_launch_user_runtime_t maknae_launch_user_state_t; do
    tt="$(sesearch "$pol" -T -s "$d" -t user_home_t -c dir -D "$t")"
    [ -z "$tt" ] && ok "$d's directories under user_home_t are never born $t" || bad "$d user_home_t:dir transitions to $t: '$tt'"
  done
  for t in maknae_launch_runtime_t maknae_launch_state_t; do
    tt="$(sesearch "$pol" -T -s "$d" -D "$t")"
    [ -z "$tt" ] && ok "$d creates nothing as $t" || bad "$d type transitions to $t: '$tt'"
  done
done
for d in staff_t user_t; do
  never "$d" maknae_launch_user_t process ptrace
  for t in maknae_launch_runtime_t maknae_launch_state_t; do
    for p in write add_name remove_name rmdir; do never "$d" "$t" dir "$p"; done
  done
  never "$d" maknae_launch_state_t dir search
  for t in maknae_launch_user_runtime_t maknae_launch_user_state_t; do
    for p in create setattr write add_name remove_name rmdir relabelfrom; do has "$d" "$t" dir "$p"; done
    for p in create write unlink; do has "$d" "$t" file "$p"; done
    has "$d" "$t" chr_file unlink
  done
  has "$d" maknae_launch_user_sock_t sock_file unlink
done
r="$(sesearch "$pol" -A -s userdomain -ds -t maknae_launch_runtime_t)"
[ -z "$r" ] && ok "no rule for the userdomain attribute reaches maknae_launch_runtime_t" || bad "userdomain reaches maknae_launch_runtime_t: $(echo $r)"
never maknae_launch_user_t systemd_unit_file_t dir getattr
hold() { seinfo "$pol" -r "$1" -x | grep -qw "$2" && ok "role $1 may hold $2" || bad "role $1 may not hold $2"; }
for r in staff_r user_r unconfined_r; do
  for t in maknae_launch_user_t maknae_tool_t; do hold "$r" "$t"; done
  seinfo "$pol" -r "$r" -x | grep -qw maknae_launch_t && bad "role $r may hold maknae_launch_t" || ok "role $r may not hold maknae_launch_t"
done
for t in maknae_launch_t maknae_tool_t; do hold system_r "$t"; done
for a in can_change_object_identity can_system_change can_change_process_identity can_change_process_role mcssetcats process_user_target; do
  seinfo "$pol" -a "$a" -x | grep -qw maknae_launch_t && bad "maknae_launch_t is $a" || ok "maknae_launch_t is not $a"
done
seinfo "$pol" -a can_change_object_identity -x | grep -qw maknae_launch_user_t && ok "maknae_launch_user_t is can_change_object_identity" \
  || bad "maknae_launch_user_t is not can_change_object_identity"
for a in can_system_change can_change_process_identity can_change_process_role mcssetcats process_user_target; do
  seinfo "$pol" -a "$a" -x | grep -qw maknae_launch_user_t && bad "maknae_launch_user_t is $a" || ok "maknae_launch_user_t is not $a"
done
entered() { sesearch "$pol" -A -t "$1" -c process -p transition | grep -v ' \[ ' | awk '{print $2}' | sort -u | tr '\n' ' ' | sed 's/ $//'; }
into="$(entered maknae_launch_t)"
[ "$into" = 'initrc_domain spc_t unconfined_t' ] && ok "only init, spc_t and unconfined_t enter maknae_launch_t: $into" \
  || bad "maknae_launch_t is entered from '$into'"
into="$(entered maknae_launch_user_t)"
[ "$into" = 'spc_t staff_t unconfined_t user_t' ] && ok "only spc_t and the login domains enter maknae_launch_user_t: $into" \
  || bad "maknae_launch_user_t is entered from '$into'"
has maknae_launch_user_t user_tmp_t sock_file write
for d in staff_t user_t; do
  for p in read write; do never "$d" unconfined_t unix_stream_socket "$p"; done
done
roles() { # $1=build dir; the role-allow rules the two modules add
  local m
  for m in maknae maknae_launch; do
    /usr/libexec/selinux/hll/pp "$1/$m.pp" "$1/$m.cil" >/dev/null 2>&1 || { echo "unreadable $m.pp"; continue; }
    grep -Eo '\(roleallow [a-z0-9_]+ [a-z0-9_]+\)' "$1/$m.cil" || :
  done
}
r="$(roles "$scratch/clean")"
[ -z "$r" ] && ok "the modules add no role allow, so user_r gains no change to system_r" || bad "the modules add role allows: $(echo $r)"
r="$(for m in maknae maknae_launch; do grep -Eo '\(allow maknae_agentd_t (maknae_launch|maknae_tool)[a-z0-9_]* [^)]*\)' "$scratch/clean/$m.cil" || :; done)"
[ -z "$r" ] && ok "the modules grant maknae_agentd_t nothing on a launch or tool type" || bad "the modules grant maknae_agentd_t: $(echo $r)"
for H in maknae_launch_t maknae_launch_user_t; do
  trans="$(sesearch "$pol" -A -s "$H" -c process -p transition | grep -vx 'allow domain abrt_helper_t:process transition;' | awk '{print $3}' | cut -d: -f1 | sort -u | grep -vx "$H\\|maknae_tool_t" || :)"
  [ -z "$trans" ] && ok "$H transitions to no domain but maknae_tool_t and the domain attribute's abrt_helper_t" \
    || bad "$H may transition to '$(echo $trans)'"
done

connects() { sesearch "$pol" -A -s "$1" -c tcp_socket -p name_connect | grep -v ' \[ ' | awk '{print $3}' | cut -d: -f1 | sort -u | tr '\n' ' ' | sed 's/ $//'; }
when() { sesearch "$pol" -A -s "$1" -c tcp_socket -p name_connect | grep ' \[ ' || :; }
c="$(connects maknae_launch_t)"
[ "$c" = maknae_proxy_port_t ] && ok "maknae_launch_t may name_connect to maknae_proxy_port_t only" \
  || bad "maknae_launch_t may name_connect to '$c'"
c="$(when maknae_launch_t)"
[ "$c" = 'allow daemon auth_port_t:tcp_socket name_connect; [ daemons_use_tcp_wrapper ]:True' ] \
  && ok "maknae_launch_t's one conditional name_connect is the daemon attribute's auth_port_t under daemons_use_tcp_wrapper" \
  || bad "maknae_launch_t's conditional name_connect rules are '$(echo $c)'"
c="$(connects maknae_launch_user_t)"
[ "$c" = maknae_proxy_port_t ] && ok "maknae_launch_user_t may name_connect to maknae_proxy_port_t only" \
  || bad "maknae_launch_user_t may name_connect to '$c'"
c="$(when maknae_launch_user_t)"
[ -z "$c" ] && ok "maknae_launch_user_t has no conditional name_connect" || bad "maknae_launch_user_t's conditional name_connect rules are '$(echo $c)'"
c="$(connects maknae_tool_t)"
[ "$c" = maknae_relay_port_t ] && ok "maknae_tool_t may name_connect to maknae_relay_port_t only" \
  || bad "maknae_tool_t may name_connect to '$c'"
c="$(when maknae_tool_t)"
[ -z "$c" ] && ok "maknae_tool_t has no conditional name_connect" || bad "maknae_tool_t's conditional name_connect rules are '$(echo $c)'"

for p in ptrace signal sigkill sigstop sigchld transition dyntransition setexec; do
  never maknae_agentd_t maknae_launch_t process "$p"
done
for t in maknae_launch_runtime_t maknae_launch_state_t maknae_launch_user_runtime_t maknae_launch_user_state_t maknae_launch_user_sock_t maknae_launch_etc_t maknae_launch_exec_t maknae_launch_tmpfs_t; do
  for c in file lnk_file sock_file; do
    for p in create write append unlink rename setattr link; do never maknae_agentd_t "$t" "$c" "$p"; done
  done
done
for t in maknae_launch_runtime_t maknae_launch_state_t maknae_launch_user_runtime_t maknae_launch_user_state_t maknae_launch_tmpfs_t; do
  for c in file lnk_file; do
    for p in read open; do never maknae_agentd_t "$t" "$c" "$p"; done
  done
done
for t in maknae_launch_runtime_t maknae_launch_state_t maknae_launch_user_runtime_t maknae_launch_user_state_t maknae_launch_etc_t maknae_launch_tmpfs_t; do
  for p in add_name remove_name write reparent rmdir; do never maknae_agentd_t "$t" dir "$p"; done
done

tt="$(sesearch "$pol" -T -s init_t -t var_run_t -c dir -D maknae_launch_runtime_t)"
grep -Eq '^type_transition init_t var_run_t:dir maknae_launch_runtime_t "?maknae-launch"?;$' <<<"$tt" && ok "init_t creates /run/maknae-launch as maknae_launch_runtime_t" \
  || bad "no init_t var_run_t:dir transition to maknae_launch_runtime_t named maknae-launch: '$tt'"

tt="$(sesearch "$pol" -T -s maknae_launch_user_t -t maknae_launch_user_runtime_t -c sock_file -D maknae_launch_user_sock_t)"
grep -Eq '^type_transition maknae_launch_user_t maknae_launch_user_runtime_t:sock_file maknae_launch_user_sock_t "?launch.sock"?;$' <<<"$tt" \
  && ok "a person's helper's launch.sock is created maknae_launch_user_sock_t" \
  || bad "no maknae_launch_user_t maknae_launch_user_runtime_t:sock_file transition to maknae_launch_user_sock_t named launch.sock: '$tt'"

fc="$root/etc/selinux/$store/contexts/files/file_contexts"
label() { matchpathcon -f "$fc" "$1" | awk '{print $2}' | cut -d: -f3; }
while read -r path want; do
  got="$(label "$path")"
  [ "$got" = "$want" ] && ok "$path is $want" || bad "$path is '$got', not $want"
done <<'PATHS'
/usr/bin/maknae-launch maknae_launch_exec_t
/usr/libexec/maknae/maknae-confine maknae_confine_exec_t
/usr/libexec/maknae/maknae-tool-run maknae_tool_run_exec_t
/run/maknae-tool/run.sock maknae_tool_run_people_sock_t
/run/maknae-tool/relay.sock maknae_tool_run_people_sock_t
/run/maknae-tool/run-agents.sock maknae_tool_run_agents_sock_t
/run/maknae-tool/relay-agents.sock maknae_tool_run_agents_sock_t
/run/maknae-tool/agent.sock var_run_t
/run/maknae-launch-order/990.sock maknae_launch_order_sock_t
/run/maknae-launch-order/990-relay.sock maknae_launch_order_sock_t
/run/maknae-egress/control.sock maknae_egress_control_sock_t
/run/maknae-egress/egress.sock maknae_runtime_t
/run/maknae-proxy/control.sock maknae_proxy_control_sock_t
/var/run/maknae-proxy/control.sock maknae_proxy_control_sock_t
/run/maknae-proxy maknae_runtime_t
/etc/maknae/proxy maknae_proxy_etc_t
/etc/maknae/proxy/plane.yaml maknae_proxy_etc_t
/etc/maknae/proxy/role-id maknae_proxy_etc_t
/etc/maknae/proxy.yaml maknae_proxy_config_t
/etc/maknae/private/maknae-proxy-identity-key.cred maknae_secret_t
/etc/maknae/private/maknae-internal-issuer-key.cred maknae_secret_t
/etc/maknae/private/posture.yaml maknae_private_t
/run/maknae/component.sock maknae_component_sock_t
/run/maknae-agent/component.sock maknae_runtime_t
/run/maknae-issue maknae_issue_run_t
/var/run/maknae-issue maknae_issue_run_t
/run/maknae-issue/issue.sock maknae_issue_sock_t
/var/run/maknae-issue/issue.sock maknae_issue_sock_t
/run/maknae-tool-run maknae_tool_run_run_top_t
/var/run/maknae-tool-run maknae_tool_run_run_top_t
/run/maknae-tool-run/people maknae_tool_run_people_run_t
/run/maknae-tool-run/agents maknae_tool_run_agents_run_t
/var/run/maknae-tool-run/agents maknae_tool_run_agents_run_t
/run/maknae-tool-run/people/1000 maknae_tool_run_runtime_t
/run/maknae-tool-run/agents/probe maknae_tool_run_runtime_t
/run/maknae-tool-run/people/1000/inv/placed maknae_tool_run_runtime_t
/run/maknae-tool-run/agents/1001/inv/runroot/overlay container_var_run_t
/var/lib/maknae-tool-run maknae_tool_run_state_top_t
/var/lib/maknae-tool-run/people maknae_tool_run_people_state_t
/var/lib/maknae-tool-run/agents maknae_tool_run_agents_state_t
/var/lib/maknae-tool-run/people/1000 maknae_tool_run_var_lib_t
/var/lib/maknae-tool-run/sockets-enabled maknae_tool_run_var_lib_t
/var/lib/maknae-tool-run/people/held maknae_tool_run_people_held_t
/var/lib/maknae-tool-run/people/held/0123abcd maknae_tool_run_people_held_t
/var/lib/maknae-tool-run/agents/held maknae_tool_run_agents_held_t
/var/lib/maknae-tool-run/agents/held/0123abcd maknae_tool_run_agents_held_t
/var/lib/maknae-tool-run/agents/1001/held maknae_tool_run_var_lib_t
/var/lib/maknae-tool-run/people/1000/volumes maknae_tool_run_volume_t
/var/lib/maknae-tool-run/people/1000/volumes/v maknae_tool_run_volume_t
/var/lib/maknae-tool-run/people/1000/volumes/images maknae_tool_run_volume_t
/var/lib/maknae-tool-run/people/1000/volumes/a/root maknae_tool_run_volume_t
/var/lib/maknae-tool-run/people/1000/images/overlay container_var_lib_t
/var/lib/maknae-tool-run/agents/1001/launches/inv/root/overlay container_var_lib_t
/usr/libexec/maknae/maknae-selinux-ports.sh bin_t
/etc/maknae-launch maknae_launch_etc_t
/etc/maknae-launch/launch.yaml maknae_launch_etc_t
/etc/maknae-launch/keys/site.pub maknae_launch_etc_t
/etc/maknae-launch/tls maknae_launch_etc_t
/run/maknae-launch maknae_launch_runtime_t
/run/maknae-launch/1000/launches/ab/root/overlay-containers/c/userdata/attach maknae_launch_runtime_t
/run/maknae-launch/1000/launches/ab/status maknae_launch_runtime_t
/run/maknae-launch/1000/launches/ab/root/status maknae_launch_runtime_t
/run/maknae-tool-run/people/1000/inv/status maknae_tool_run_runtime_t
/run/maknae-tool-run/people/1000/inv/runroot/status container_var_run_t
/var/lib/maknae-launch maknae_launch_state_t
/var/lib/maknae-launch/1000/storage maknae_launch_state_t
/etc/maknae maknae_etc_t
/etc/maknae-external maknae_external_t
/etc/maknae-external/external.yaml maknae_external_t
/run/credentials var_run_t
/run/credentials/systemd-journald.service var_run_t
/run/credentials/maknaed.service maknaed_cred_t
/run/credentials/maknaed.service/maknae-internal-issuer-key maknaed_cred_t
/var/run/credentials/maknaed.service maknaed_cred_t
/run/credentials/maknae-egress.service/maknae-egress-identity-key maknae_egress_cred_t
/run/credentials/maknae-agent@hobi.service/maknae-agent-identity-key maknae_agentd_cred_t
/run/credentials/maknae-tool-run.service/maknae-tool-run-people-identity-key maknae_tool_run_people_cred_t
/run/credentials/maknae-tool-run.service maknae_tool_run_people_cred_t
/run/credentials/maknae-tool-run-agent.service/maknae-tool-run-agents-identity-key maknae_tool_run_agents_cred_t
/var/run/credentials/maknae-tool-run-agent.service maknae_tool_run_agents_cred_t
/run/credentials/maknae-tool-run-agentx.service var_run_t
/run/credentials/maknae-launch@1001.service/maknae-helper-identity-key maknae_launch_cred_t
/run/credentials/maknae-proxy.service maknae_proxy_cred_t
/run/credentials/maknae-proxy.service/maknae-proxy-identity-key maknae_proxy_cred_t
/var/run/credentials/maknae-proxy.service maknae_proxy_cred_t
/run/credentials/maknae-proxyx.service var_run_t
/run/credentials/maknae-launch-runtime@1001.service var_run_t
PATHS
hd="$fc.homedirs"
[ -f "$hd" ] || die "the scratch store wrote no file_contexts.homedirs"
home="$(awk -F: '$3 >= 1000 && $3 < 60000 && $6 ~ /^\/home\// {print $6; exit}' /etc/passwd)"
[ -n "$home" ] || home=/home/maknae-fixture
while read -r rel want; do
  got="$(matchpathcon -f "$hd" "$home/$rel" | awk '{print $2}' | cut -d: -f3)"
  [ "$got" = "$want" ] && ok "~/$rel is $want" || bad "~/$rel is '$got', not $want"
done <<'PATHS'
.local/state/maknae-launch maknae_launch_user_state_t
.local/state/maknae-launch/storage maknae_launch_user_state_t
PATHS

has init_t maknae_tool_run_exec_t file execute
for R in $runners; do
  for p in nnp_transition nosuid_transition; do has init_t "$R" process2 "$p"; done
  has init_t "$R" process transition
  has "$R" maknae_tool_run_exec_t file entrypoint
  [ -n "$(sesearch "$pol" -T -s "$R" -t maknae_launch_exec_t -c process | grep -w maknae_tool_relay_t)" ] \
    && ok "$R's relay enters maknae_tool_relay_t" || bad "no $R transition to maknae_tool_relay_t"
done
tt="$(sesearch "$pol" -T -s init_t -t maknae_tool_run_exec_t -c process | awk '{print $NF}' | sort -u | tr '\n' ' ')"
[ "$tt" = 'maknae_tool_run_people_t; ' ] && ok "a runner unit that names no SELinuxContext= starts in maknae_tool_run_people_t" \
  || bad "init_t's transitions on maknae_tool_run_exec_t are '$tt'"
for u in maknae-tool-run:people maknae-tool-run-agent:agents; do
  f="$repo/packaging/launch/${u%%:*}.service" want="SELinuxContext=system_u:system_r:maknae_tool_run_${u#*:}_t:s0"
  [ "$(grep -c '^SELinuxContext=' "$f")" = 1 ] && grep -qxF "$want" "$f" && ok "${f##*/}: $want" || bad "${f##*/}: not exactly one '$want'"
done
seinfo "$pol" -a process_user_target -x | grep -qw maknae_tool_t \
  && ok "maknae_tool_t is a process_user_target, so the runner may start a person's tool under that person's SELinux user" \
  || bad "maknae_tool_t is not a process_user_target: the constraint on process transition refuses the runner's entry into a person's tool"
for R in $runners; do
  aud="${R#maknae_tool_run_}" aud="${aud%_t}"
  tt="$(sesearch "$pol" -T -s "$R" -t maknae_tool_run_var_lib_t -c dir | tr -d '"' | awk '{print $NF, $(NF-1)}' | sort | tr '\n' ' ')"
  [ "$tt" = 'images; container_var_lib_t root; container_var_lib_t volumes; maknae_tool_run_volume_t ' ] \
    && ok "in its state tree $R names exactly images, root and volumes" || bad "$R's named transitions in its state tree are '$tt'"
  tt="$(sesearch "$pol" -T -s "$R" -t "maknae_tool_run_${aud}_state_t" | tr -d '"' | sed 's/^type_transition [a-z0-9_]* [a-z0-9_]*://' | sort | tr '\n' ' ')"
  [ "$tt" = "dir maknae_tool_run_${aud}_held_t held; dir maknae_tool_run_var_lib_t; file maknae_tool_run_var_lib_t; lnk_file maknae_tool_run_var_lib_t; " ] \
    && ok "in its state root $R makes held its own held type and everything else maknae_tool_run_var_lib_t" || bad "$R's transitions in its state root are '$tt'"
  tt="$(sesearch "$pol" -T -s "$R" -t "maknae_tool_run_${aud}_run_t" | tr -d '"' | sed 's/^type_transition [a-z0-9_]* [a-z0-9_]*://' | sort | tr '\n' ' ')"
  [ "$tt" = "dir maknae_tool_run_runtime_t; fifo_file maknae_tool_run_runtime_t; file maknae_tool_run_runtime_t; lnk_file maknae_tool_run_runtime_t; sock_file maknae_tool_run_runtime_t; " ] \
    && ok "in its run root $R makes everything maknae_tool_run_runtime_t" || bad "$R's transitions in its run root are '$tt'"
  tt="$(sesearch "$pol" -T -s "$R" -t maknae_tool_run_runtime_t -c dir | tr -d '"' | awk '{print $NF, $(NF-1)}' | sort | tr '\n' ' ')"
  [ "$tt" = 'root; container_var_lib_t runroot; container_var_run_t ' ] \
    && ok "in its runtime tree the runner names exactly root and runroot, so the probe's store is container storage" \
    || bad "the runner's named transitions in its runtime tree are '$tt'"
  never "$R" maknae_tool_run_runtime_t chr_file create
  tt="$(sesearch "$pol" -T -s "$R" -t maknae_tool_run_volume_t)"
  [ -z "$tt" ] && ok "no name a caller gives a volume changes its label" || bad "a volume's name changes its label: '$tt'"
done
for a in can_change_process_identity can_change_process_role can_change_object_identity; do
  m="$(seinfo "$pol" -a "$a" -x | awk '$1 ~ /^maknae_/ {print $1}' | sort | tr '\n' ' ' | sed 's/ $//')"
  case "$a" in
    can_change_object_identity) w='maknae_launch_user_t maknae_tool_run_agents_t maknae_tool_run_people_t' ;;
    *) w='maknae_tool_run_agents_t maknae_tool_run_people_t' ;;
  esac
  [ "$m" = "$w" ] && ok "$a holds exactly: $w" || bad "$a holds '$m', not '$w'"
done
m="$(seinfo "$pol" -a maknae_tool_run_transition_target -x | awk '$1 ~ /_t;?$/ && $1 != "attribute" {print $1}' | sort | tr '\n' ' ' | sed 's/ $//')"
[ "$m" = 'abrt_helper_t maknae_tool_relay_t maknae_tool_t' ] && ok "the runner may transition only to itself and: $m" \
  || bad "maknae_tool_run_transition_target is '$m'"
for R in $runners; do
  trans="$(sesearch "$pol" -A -s "$R" -c process -p transition | grep -vx 'allow domain abrt_helper_t:process transition;' | awk '{print $3}' | cut -d: -f1 | sort -u | tr '\n' ' ' | sed 's/ $//')"
  [ "$trans" = maknae_tool_run_transition_target ] && ok "$R transitions only through maknae_tool_run_transition_target" \
    || bad "$R may transition to '$trans'"
  has "$R" maknae_tool_t process transition
  has "$R" maknae_tool_t process2 nnp_transition
  has "$R" maknae_tool_relay_t process transition
  has "$R" maknae_launch_exec_t file execute
  has "$R" maknae_tool_relay_t process2 nnp_transition
  has "$R" "$R" process setsockcreate
done
unconditional() { reach "$@"; [ -n "$(grep -v ' \[ ' <<<"$r")" ]; }
for H in $runners maknae_launch_t; do
  has "$H" maknaed_t fd use
  never "$H" maknae_vault_port_t tcp_socket name_connect
  has "$H" var_run_t dir search
  never "$H" init_var_run_t file read
  has maknaed_t "$H" unix_stream_socket connectto
done
for H in maknae_launch_user_t maknae_tool_t maknae_tool_relay_t; do never "$H" maknae_vault_port_t tcp_socket name_connect; done
has maknae_tool_run_agents_t maknae_agentd_t fd use
for D in staff_t user_t; do has maknae_tool_run_people_t "$D" fd use; done
never maknae_launch_user_t init_var_run_t file read
for R in $runners maknae_launch_t; do
  unconditional "$R" tmpfs_t file read && bad "$R tmpfs_t:file read is allowed unconditionally" \
    || ok "no unconditional allow $R tmpfs_t:file read"
  reach "$R" tmpfs_t file read
  grep -q '\[ maknae_tool_run_tmpfs_credentials \]' <<<"$r" && ok "$R reads tmpfs_t files only under maknae_tool_run_tmpfs_credentials" \
    || bad "$R tmpfs_t:file read is not under maknae_tool_run_tmpfs_credentials: $(echo $r)"
done
b="$(seinfo "$pol" -b maknae_tool_run_tmpfs_credentials -x 2>&1)"
grep -qiw false <<<"$b" && ok "maknae_tool_run_tmpfs_credentials is off by default" || bad "maknae_tool_run_tmpfs_credentials default: $b"
creds='maknaed_cred_t maknae_egress_cred_t maknae_agentd_cred_t maknae_proxy_cred_t maknae_tool_run_people_cred_t maknae_tool_run_agents_cred_t maknae_launch_cred_t'
for c in $creds; do
  for p in add_name remove_name rmdir relabelto; do has init_t "$c" dir "$p"; done
  for p in create setattr open write rename; do has init_t "$c" file "$p"; done
done
for pair in maknae_tool_run_people_t:maknae_tool_run_people_cred_t maknae_tool_run_agents_t:maknae_tool_run_agents_cred_t maknae_launch_t:maknae_launch_cred_t \
    maknaed_t:maknaed_cred_t maknae_egress_t:maknae_egress_cred_t maknae_agentd_t:maknae_agentd_cred_t maknae_proxy_t:maknae_proxy_cred_t; do
  H="${pair%%:*}" own="${pair#*:}"
  has "$H" "$own" dir search
  has "$H" "$own" file read
  for c in $creds; do
    [ "$c" = "$own" ] && continue
    never "$H" "$c" dir search
    never "$H" "$c" file read
  done
done
for H in maknae_tool_t maknae_tool_relay_t; do
  for c in $creds; do never "$H" "$c" dir search; never "$H" "$c" file read; done
done
for p in search read; do has maknae_proxy_t maknae_proxy_etc_t dir "$p"; done
has maknae_proxy_t maknae_proxy_etc_t file read
for port in http_port_t maknae_proxy_port_t maknae_relay_port_t; do never maknaed_t "$port" tcp_socket name_connect; done
for H in maknaed_t maknae_egress_t maknae_agentd_t; do has "$H" maknae_vault_port_t tcp_socket name_connect; done
for p in accept read write; do has maknae_proxy_t init_t unix_stream_socket "$p"; done
has maknaed_t maknae_proxy_t unix_stream_socket connectto
has maknaed_t maknae_proxy_etc_t dir search
never maknaed_t maknae_proxy_etc_t file read
for top in maknae_tool_run_state_top_t maknae_tool_run_run_top_t; do
  for R in $runners init_t; do has "$R" "$top" dir search; done
  for R in $runners; do for p in write add_name remove_name rename reparent rmdir create setattr; do never "$R" "$top" dir "$p"; done; done
done
for a in people agents; do
  for k in state run; do
    t="maknae_tool_run_${a}_${k}_t"
    for p in create add_name setattr; do has init_t "$t" dir "$p"; done
    tt="$(sesearch "$pol" -T -s init_t -t "maknae_tool_run_${k}_top_t" -c dir -D "$t" | tr -d '"')"
    grep -q " $a;\$" <<<"$tt" && ok "init_t creates /${k/state/var\/lib}/maknae-tool-run/$a as $t" || bad "no init_t transition to $t named $a: '$tt'"
  done
done
for pair in people:agents agents:people; do
  R="maknae_tool_run_${pair%%:*}_t"
  for k in state run; do
    own="maknae_tool_run_${pair%%:*}_${k}_t" other="maknae_tool_run_${pair#*:}_${k}_t"
    for p in search read write add_name remove_name; do has "$R" "$own" dir "$p"; done
    for p in rename reparent rmdir create setattr mounton relabelfrom relabelto; do never "$R" "$own" dir "$p"; done
    for p in search read write add_name remove_name rename reparent rmdir create setattr mounton relabelfrom relabelto open getattr ioctl lock watch watch_reads watch_with_perm watch_mount watch_sb; do never "$R" "$other" dir "$p"; done
  done
done
for pair in people:agents agents:people; do
  R="maknae_tool_run_${pair%%:*}_t" own="maknae_tool_run_${pair%%:*}_held_t" other="maknae_tool_run_${pair#*:}_held_t"
  for p in search add_name remove_name write; do has "$R" "$own" dir "$p"; done
  for p in create read write unlink rename; do has "$R" "$own" file "$p"; done
  for p in search read write add_name remove_name rmdir reparent create rename setattr getattr lock ioctl link open relabelfrom relabelto mounton watch watch_reads watch_with_perm watch_mount watch_sb; do never "$R" "$other" dir "$p"; done
  for p in read write append create unlink rename link setattr getattr lock ioctl open relabelfrom relabelto mounton execute watch watch_reads watch_with_perm watch_mount watch_sb; do never "$R" "$other" file "$p"; done
done
for R in $runners; do
  for H in maknae_launch_t maknae_launch_user_t; do
    unconditional "$R" "$H" fd use && bad "$R $H:fd use is allowed unconditionally" \
      || ok "no unconditional allow $R $H:fd use"
  done
done
for pair in maknae_tool_run_people_t:maknae_tool_run_agents_t maknae_tool_run_agents_t:maknae_tool_run_people_t; do
  R="${pair%%:*}" O="${pair#*:}"
  for p in ptrace signal sigkill sigstop transition dyntransition setexec; do never "$R" "$O" process "$p"; done
  for p in search read open; do never "$R" "$O" dir "$p"; done
  for p in read open; do never "$R" "$O" file "$p"; done
  never "$R" "$O" lnk_file read
  unconditional "$R" "$O" unix_stream_socket connectto && bad "$R $O:unix_stream_socket connectto is allowed unconditionally" \
    || ok "no unconditional allow $R $O:unix_stream_socket connectto"
done
for s in maknae_tool_run_people_sock_t maknae_tool_run_agents_sock_t maknae_launch_order_sock_t maknae_egress_control_sock_t maknae_proxy_control_sock_t; do
  for p in getattr write; do has maknaed_t "$s" sock_file "$p"; done
  for p in create unlink; do has init_t "$s" sock_file "$p"; done
  never init_t "$s" sock_file write
  quiet init_t "$s" sock_file write
  for d in maknae_agentd_t maknae_launch_t maknae_launch_user_t maknae_tool_t maknae_tool_relay_t maknae_proxy_t maknae_egress_t staff_t user_t; do
    for p in write append relabelfrom relabelto unlink rename setattr link; do never "$d" "$s" sock_file "$p"; done
  done
done
for s in maknae_tool_run_people_sock_t maknae_tool_run_agents_sock_t maknae_launch_order_sock_t maknae_egress_control_sock_t maknae_proxy_control_sock_t; do
  for R in $runners; do
    for p in write append relabelfrom relabelto unlink rename setattr link; do never "$R" "$s" sock_file "$p"; done
  done
done
for R in $runners; do
  for d in maknae_launch_user_t maknae_tool_t maknae_tool_relay_t staff_t user_t; do never "$d" "$R" unix_stream_socket connectto; done
  for d in maknae_agentd_t maknae_launch_t; do
    unconditional "$d" "$R" unix_stream_socket connectto && bad "$d $R:unix_stream_socket connectto is allowed unconditionally" \
      || ok "no unconditional allow $d $R:unix_stream_socket connectto"
  done
done
for d in maknae_agentd_t $runners; do
  unconditional "$d" maknae_launch_t unix_stream_socket connectto && bad "$d maknae_launch_t:unix_stream_socket connectto is allowed unconditionally" \
    || ok "no unconditional allow $d maknae_launch_t:unix_stream_socket connectto"
done
for d in maknae_launch_user_t maknae_tool_t maknae_tool_relay_t; do never "$d" maknae_egress_t unix_stream_socket connectto; done
children() { # $1=helper domain: every domain its process transitions may enter
  local t
  for t in $(sesearch "$pol" -A -s "$1" -c process -p transition | grep -v ' \[ ' | grep -vx 'allow domain abrt_helper_t:process transition;' | awk '{print $3}' | cut -d: -f1 | sort -u); do
    if seinfo "$pol" -a | awk '{print $1}' | grep -qx "$t"; then
      seinfo "$pol" -a "$t" -x | awk '$1 ~ /_t;?$/ && $1 != "attribute" {sub(/;$/, "", $1); print $1}'
    else
      echo "$t"
    fi
  done | sort -u
}
for H in maknae_launch_t maknae_launch_user_t; do
  for T in $(children "$H"); do
    if seinfo "$pol" -a maknae_launch_domain -x | grep -qw "$T"; then
      ok "$H's child $T is a helper domain"
    else
      never maknae_agentd_t "$T" process ptrace
      for c in dir file lnk_file; do never maknae_agentd_t "$T" "$c" read; done
    fi
  done
done
for t in maknae_launch_runtime_t maknae_launch_user_runtime_t maknae_tool_run_runtime_t; do never maknae_agentd_t "$t" file read; done
for R in $runners; do has "$R" maknae_tool_t process sigkill; done
for R in $runners; do has "$R" maknae_proxy_port_t tcp_socket name_connect; done
for R in $runners; do has "$R" maknae_launch_etc_t file read; done
for R in $runners; do has "$R" maknae_tls_t file read; done
for R in $runners; do has "$R" maknae_agent_etc_t file read; done
for R in $runners; do has "$R" container_runtime_exec_t file execute; done
for R in $runners; do has "$R" conmon_exec_t file execute; done
for R in $runners; do has "$R" maknae_tool_run_var_lib_t dir create; done
for R in $runners; do has "$R" maknae_tool_run_runtime_t sock_file create; done
for R in $runners; do has "$R" user_home_t dir mounton; done
for R in $runners; do has "$R" maknae_agent_home_t dir mounton; done
has maknae_tool_relay_t maknae_proxy_port_t tcp_socket name_connect
has maknae_tool_relay_t maknae_tool_relay_sock_t unix_stream_socket accept
for R in $runners; do has maknae_tool_relay_t "$R" fd use; done
has maknae_tool_t maknae_tool_relay_sock_t unix_stream_socket connectto
has maknae_tool_t maknae_relay_port_t tcp_socket name_bind
has maknae_tool_t maknae_tool_run_runtime_t file read
has maknae_tool_t maknae_tool_run_var_lib_t file write
for R in $runners; do never maknae_tool_t "$R" unix_stream_socket connectto; done
has maknae_launch_user_t maknaed_t unix_stream_socket connectto
has maknae_launch_user_t maknae_component_sock_t sock_file write
for d in maknae_agentd_t maknae_proxy_t maknae_egress_t; do never "$d" maknae_component_sock_t sock_file write; done
for d in maknae_launch_t $runners; do never "$d" maknae_component_sock_t sock_file write; done
for d in maknae_egress_t maknae_proxy_t maknae_agentd_t maknae_launch_t $runners; do
  has "$d" maknae_issue_run_t dir search
  has "$d" var_run_t dir search
  has "$d" maknae_issue_sock_t sock_file write
  has "$d" maknaed_t unix_stream_socket connectto
done
for d in maknae_tool_t maknae_tool_relay_t; do never "$d" maknae_issue_run_t dir search; done
for d in maknae_tool_t maknae_tool_relay_t maknae_launch_user_t; do
  never "$d" maknae_issue_run_t dir add_name
  never "$d" maknae_issue_sock_t sock_file write
done
for p in add_name remove_name write; do has maknaed_t maknae_issue_run_t dir "$p"; done
for t in maknae_issue_sock_t maknae_component_sock_t; do
  for p in create setattr unlink write; do has maknaed_t "$t" sock_file "$p"; done
  has init_t "$t" sock_file unlink
done
for parent in maknae_issue_run_t var_run_t; do
  tt="$(sesearch "$pol" -T -s maknaed_t -t "$parent" -c sock_file 2>&1)"
  grep -Eq 'maknae_issue_sock_t "?issue\.sock"?;' <<<"$tt" \
    && ok "maknaed_t names its issue.sock maknae_issue_sock_t under $parent" \
    || bad "no maknaed_t $parent:sock_file transition to maknae_issue_sock_t named issue.sock: '$tt'"
done
for d in maknae_launch_t maknae_launch_user_t $runners; do
  never "$d" maknae_runtime_t sock_file write
  never "$d" var_run_t sock_file write
done
never maknae_tool_t maknaed_t unix_stream_socket connectto
never maknae_tool_t maknae_component_sock_t sock_file write
for parent in maknae_runtime_t var_run_t; do
  tt="$(sesearch "$pol" -T -s maknaed_t -t "$parent" -c sock_file 2>&1)"
  grep -Eq 'maknae_component_sock_t "?component\.sock"?;' <<<"$tt" \
    && ok "maknaed_t names its component.sock maknae_component_sock_t under $parent" \
    || bad "no maknaed_t $parent:sock_file transition to maknae_component_sock_t named component.sock: '$tt'"
done
never maknae_tool_t maknae_tool_run_runtime_t file write
for R in $runners; do never maknae_agentd_t "$R" process signal; done
never maknae_agentd_t maknae_tool_relay_sock_t unix_stream_socket connectto
for R in $runners; do never maknae_launch_user_t "$R" process ptrace; done
never maknae_launch_t maknae_tool_relay_t process transition
never maknae_tool_relay_t http_port_t tcp_socket name_connect
d="$scratch/v-role"
if build "$d" 'gen_require(` role user_r, system_r; '"'"') allow user_r system_r;'; then
  grep -q '(roleallow user_r system_r)' <<<"$(roles "$d")" && ok "the role check: 'allow user_r system_r;' is seen in a module that adds it" \
    || bad "the role check: 'allow user_r system_r;' is not seen"
else
  bad "the role check: does not build: $(tail -3 "$d/make.log")"
fi
[ "$fail_n" -eq 0 ] || die "$fail_n case(s) failed"
cases=$pass_n

covers() { # $1=a neverallow's target $2=type $3=dir holding the modules' cil; whether $1 names $2
  [ "$1" = "$2" ] && return 0
  local sets set m in out
  sets="$(cat "$3"/*.cil 2>/dev/null | sed -n "s/^(typeattributeset $1 \(.*\))\$/\1/p" || :)"
  if [ -z "$sets" ]; then
    seinfo "$pol" -a "$1" -x 2>/dev/null | awk '{print $1}' | tr -d ';' | grep -qx "$2"
    return
  fi
  while read -r set; do
    if [[ "$set" =~ ^\(not\ \(([a-z0-9_ ]+)\)\ \)$ ]]; then
      out="${BASH_REMATCH[1]}" in=1
      for m in $out; do covers "$m" "$2" "$3" && in=; done
      [ -n "$in" ] && return 0
    elif [[ "$set" =~ ^\(and\ \(([a-z0-9_]+)\ \)\ \(not\ \(([a-z0-9_ ]+)\)\)\)$ ]]; then
      in="${BASH_REMATCH[1]}" out="${BASH_REMATCH[2]}"
      if covers "$in" "$2" "$3"; then
        in=1
        for m in $out; do covers "$m" "$2" "$3" && in=; done
        [ -n "$in" ] && return 0
      fi
    elif [[ "$set" =~ ^\(([a-z0-9_ ]+)\)$ ]]; then
      for m in ${BASH_REMATCH[1]}; do covers "$m" "$2" "$3" && return 0; done
    fi
  done <<<"$sets"
  return 1
}

violation() { # $1=name $2=rule $3=source $4=class $5=store root, default $root
  local d="$scratch/v-$1" out t line m hit=
  build "$d" "$2" || { bad "violation $1: does not build: $(tail -3 "$d/make.log")"; return; }
  for m in maknae maknae_launch; do /usr/libexec/selinux/hll/pp "$d/$m.pp" "$d/$m.cil" >/dev/null 2>&1 || :; done
  t="$(grep -Eo 'allow [a-z0-9_]+ [a-z0-9_]+:' <<<"$2" | tail -1 | awk '{print $3}' | tr -d :)"
  out="$(install "$d" 1 "${5:-}" || :)"
  out="$(ours <<<"$out"; base maknae_egress_control_sock_t <<<"$out"; base maknae_proxy_control_sock_t <<<"$out"; base "$base_creds" <<<"$out")"
  while read -r line; do
    covers "$(awk '{print $3}' <<<"$line")" "$t" "$d" && { hit="$line"; break; }
  done < <(grep -Eo "^ *\(neverallow $3 [a-z0-9_]+ \($4 " <<<"$out" | sed 's/^ *//')
  [ -n "$hit" ] && vio_n=$((vio_n+1)) && ok "violation $1: '$2' trips $hit" \
    || bad "violation $1: '$2' trips no maknae_launch neverallow on $3 $t $4: $(echo $out | head -c 300)"
}
require='gen_require(` type http_port_t; '"'"')'
violation process 'allow maknae_agentd_t maknae_launch_t:process signal;' maknae_agentd_t process
violation file 'allow maknae_agentd_t maknae_launch_state_t:file write;' maknae_agentd_t file
violation lnk-exec 'allow maknae_agentd_t maknae_launch_exec_t:lnk_file create;' maknae_agentd_t lnk_file
violation runtime-sock 'allow maknae_agentd_t maknae_launch_runtime_t:sock_file write;' maknae_agentd_t sock_file
violation state-read 'allow maknae_agentd_t maknae_launch_state_t:file read;' maknae_agentd_t file
violation read-policy 'allow maknae_launch_t security_t:security read_policy;' maknae_launch_domain security
violation person-read-policy 'allow maknae_launch_user_t security_t:security read_policy;' maknae_launch_domain security
violation agent-to-person 'allow maknae_launch_t maknae_launch_user_t:process transition;' maknae_launch_t process
violation person-to-agent 'allow maknae_launch_user_t maknae_launch_t:process transition;' maknae_launch_user_t process
violation tmpfs-read 'allow maknae_agentd_t maknae_launch_tmpfs_t:file read;' maknae_agentd_t file
violation tmpfs-write 'allow maknae_agentd_t maknae_launch_tmpfs_t:file write;' maknae_agentd_t file
violation launch-transition 'gen_require(` type unconfined_t; '"'"') allow maknae_launch_t unconfined_t:process transition;' maknae_launch_t process
violation etc-sock 'allow maknae_agentd_t maknae_launch_etc_t:sock_file write;' maknae_agentd_t sock_file
violation dir 'allow maknae_agentd_t maknae_launch_runtime_t:dir add_name;' maknae_agentd_t dir
violation confine-write 'allow maknae_tool_t maknae_confine_exec_t:file write;' maknae_tool_t file
violation helper-confine-write 'allow maknae_launch_t maknae_confine_exec_t:file setattr;' maknae_launch_domain file
violation ruleset-write 'allow maknae_tool_t maknae_launch_runtime_t:file write;' maknae_tool_t file
violation person-ptrace 'allow staff_t maknae_launch_t:process ptrace;' staff_t process
violation person-runtime-write 'allow user_t maknae_launch_runtime_t:dir write;' user_t dir
violation person-state-rmdir 'allow staff_t maknae_launch_state_t:dir rmdir;' staff_t dir
violation person-agent-state-search 'allow user_t maknae_launch_state_t:dir search;' user_t dir
violation agentd-person-state 'allow maknae_agentd_t maknae_launch_user_state_t:file read;' maknae_agentd_t file
violation launch-connect "$require allow maknae_launch_user_t http_port_t:tcp_socket name_connect;" maknae_launch_user_t tcp_socket
violation tool-connect "$require allow maknae_tool_t http_port_t:tcp_socket name_connect;" maknae_tool_t tcp_socket
violation tool-helper-connectto 'allow maknae_tool_t maknae_launch_t:unix_stream_socket connectto;' maknae_tool_t unix_stream_socket
violation person-agent-state 'allow maknae_launch_user_t maknae_launch_state_t:dir write;' maknae_launch_user_t dir
violation person-agent-runtime 'allow maknae_launch_user_t maknae_launch_runtime_t:file create;' maknae_launch_user_t file
violation person-agent-home 'allow maknae_launch_user_t maknae_agent_home_t:file read;' maknae_launch_user_t file
violation agent-person-state 'allow maknae_launch_t maknae_launch_user_state_t:file write;' maknae_launch_t file
violation agent-person-sock 'allow maknae_launch_t maknae_launch_user_sock_t:sock_file write;' maknae_launch_t sock_file
violation agent-signal-person 'allow maknae_launch_t maknae_launch_user_t:process signal;' maknae_launch_t process
violation person-connect-agent 'allow maknae_launch_user_t maknae_launch_t:unix_stream_socket connectto;' maknae_launch_user_t unix_stream_socket
violation staff-signal-agent 'allow staff_t maknae_launch_t:process signal;' staff_t process
violation user-connect-agent 'allow user_t maknae_launch_t:unix_stream_socket connectto;' user_t unix_stream_socket
violation tool-runner-connectto 'allow maknae_tool_t maknae_tool_run_agents_t:unix_stream_socket connectto;' maknae_tool_t unix_stream_socket
violation tool-runner-sock 'allow maknae_tool_t maknae_tool_run_people_sock_t:sock_file write;' maknae_tool_t sock_file
violation tool-runner-runtime 'allow maknae_tool_t maknae_tool_run_runtime_t:file write;' maknae_tool_t file
violation agentd-order-sock 'allow maknae_agentd_t maknae_launch_order_sock_t:sock_file write;' maknae_agentd_t sock_file
violation helper-order-sock 'allow maknae_launch_t maknae_launch_order_sock_t:sock_file write;' maknae_launch_domain sock_file
violation tool-order-sock 'allow maknae_tool_t maknae_launch_order_sock_t:sock_file write;' maknae_tool_t sock_file
violation staff-runner-sock 'allow staff_t maknae_tool_run_agents_sock_t:sock_file write;' staff_t sock_file
violation user-runner-connectto 'allow user_t maknae_tool_run_people_t:unix_stream_socket connectto;' user_t unix_stream_socket
violation person-runner-connectto 'allow maknae_launch_user_t maknae_tool_run_people_t:unix_stream_socket connectto;' maknae_launch_user_t unix_stream_socket
violation relay-runner-connectto 'allow maknae_tool_relay_t maknae_tool_run_agents_t:unix_stream_socket connectto;' maknae_tool_relay_t unix_stream_socket
violation relay-helper-connectto 'allow maknae_tool_relay_t maknae_launch_t:unix_stream_socket connectto;' maknae_tool_relay_t unix_stream_socket
violation agentd-egress-control 'allow maknae_agentd_t maknae_egress_control_sock_t:sock_file write;' maknae_agentd_t sock_file
violation proxy-egress-control 'gen_require(` type maknae_proxy_t; '"'"') allow maknae_proxy_t maknae_egress_control_sock_t:sock_file write;' maknae_proxy_t sock_file
violation helper-egress-control 'allow maknae_launch_t maknae_egress_control_sock_t:sock_file write;' maknae_launch_domain sock_file
violation runner-egress-control 'allow maknae_tool_run_people_t maknae_egress_control_sock_t:sock_file write;' maknae_tool_run_domain sock_file
violation tool-egress-connectto 'allow maknae_tool_t maknae_egress_t:unix_stream_socket connectto;' maknae_tool_t unix_stream_socket
violation helper-vault "$require allow maknae_launch_t http_port_t:tcp_socket name_connect;" maknae_launch_t tcp_socket
vault_port='gen_require(` type maknae_vault_port_t; '"'"')'
violation person-vault "$vault_port allow maknae_launch_user_t maknae_vault_port_t:tcp_socket name_connect;" maknae_launch_user_t tcp_socket
violation helper-vault-port "$vault_port allow maknae_launch_t maknae_vault_port_t:tcp_socket name_connect;" maknae_launch_t tcp_socket
violation tool-issue-sock 'allow maknae_tool_t maknae_issue_sock_t:sock_file write;' maknae_tool_t sock_file
violation relay-issue-dir 'allow maknae_tool_relay_t maknae_issue_run_t:dir search;' maknae_tool_relay_t dir
violation person-issue-sock 'allow maknae_launch_user_t maknae_issue_sock_t:sock_file write;' maknae_launch_user_t sock_file
violation agent-helper-component 'allow maknae_launch_t maknae_component_sock_t:sock_file write;' maknae_launch_t sock_file
violation runner-component 'allow maknae_tool_run_agents_t maknae_component_sock_t:sock_file write;' maknae_tool_run_domain sock_file
violation agentd-person-runner-sock 'allow maknae_agentd_t maknae_tool_run_people_sock_t:sock_file write;' maknae_agentd_t sock_file
violation agentd-signal-runner 'allow maknae_agentd_t maknae_tool_run_agents_t:process signal;' maknae_agentd_t process
violation agentd-relay 'allow maknae_agentd_t maknae_tool_relay_sock_t:unix_stream_socket connectto;' maknae_agentd_t unix_stream_socket
violation person-runner-sock 'allow maknae_launch_user_t maknae_tool_run_people_sock_t:sock_file write;' maknae_launch_domain sock_file
violation agent-runner-sock 'allow maknae_launch_t maknae_tool_run_agents_sock_t:sock_file write;' maknae_launch_domain sock_file
violation helper-ptrace-runner 'allow maknae_launch_user_t maknae_tool_run_people_t:process ptrace;' maknae_launch_domain process
violation helper-relay 'allow maknae_launch_t maknae_tool_relay_t:process transition;' maknae_launch_domain process
violation runner-transition 'gen_require(` type unconfined_t; '"'"') allow maknae_tool_run_agents_t unconfined_t:process transition;' maknae_tool_run_agents_t process
violation relay-connect "$require allow maknae_tool_relay_t http_port_t:tcp_socket name_connect;" maknae_tool_relay_t tcp_socket
violation runner-load-policy 'allow maknae_tool_run_people_t security_t:security load_policy;' maknae_tool_run_domain security
violation tool-person-helper-sock 'allow maknae_tool_t maknae_launch_user_sock_t:sock_file write;' maknae_tool_t sock_file
violation tool-pipe-open 'allow maknae_tool_t maknae_launch_t:fifo_file open;' maknae_tool_t fifo_file
violation tool-runner-pipe-open 'allow maknae_tool_t maknae_tool_run_people_t:fifo_file open;' maknae_tool_t fifo_file
violation tool-component-connectto 'allow maknae_tool_t maknaed_t:unix_stream_socket connectto;' maknae_tool_t unix_stream_socket
violation tool-component-sock 'allow maknae_tool_t maknae_component_sock_t:sock_file write;' maknae_tool_t sock_file
violation proxy-runner-sock 'gen_require(` type maknae_proxy_t; '"'"') allow maknae_proxy_t maknae_tool_run_agents_sock_t:sock_file write;' maknae_proxy_t sock_file
violation egress-order-sock 'allow maknae_egress_t maknae_launch_order_sock_t:sock_file write;' maknae_egress_t sock_file
violation runner-order-sock 'allow maknae_tool_run_agents_t maknae_launch_order_sock_t:sock_file write;' maknae_tool_run_domain sock_file
violation agentd-component 'allow maknae_agentd_t maknae_component_sock_t:sock_file write;' maknae_agentd_t sock_file
violation proxy-component 'gen_require(` type maknae_proxy_t; '"'"') allow maknae_proxy_t maknae_component_sock_t:sock_file write;' maknae_proxy_t sock_file
violation egress-component 'allow maknae_egress_t maknae_component_sock_t:sock_file write;' maknae_egress_t sock_file
violation tool-runner-sock-relabel 'allow maknae_tool_t maknae_tool_run_people_sock_t:sock_file relabelfrom;' maknae_tool_t sock_file
violation staff-order-sock-unlink 'allow staff_t maknae_launch_order_sock_t:sock_file unlink;' staff_t sock_file
violation helper-egress-control-relabel 'allow maknae_launch_t maknae_egress_control_sock_t:sock_file relabelto;' maknae_launch_domain sock_file
violation agentd-egress-control-unlink 'allow maknae_agentd_t maknae_egress_control_sock_t:sock_file unlink;' maknae_agentd_t sock_file
violation agentd-proxy-control 'allow maknae_agentd_t maknae_proxy_control_sock_t:sock_file write;' maknae_agentd_t sock_file
violation egress-proxy-control 'allow maknae_egress_t maknae_proxy_control_sock_t:sock_file write;' maknae_egress_t sock_file
violation runner-proxy-control 'allow maknae_tool_run_people_t maknae_proxy_control_sock_t:sock_file write;' maknae_tool_run_domain sock_file
violation helper-proxy-control 'allow maknae_launch_t maknae_proxy_control_sock_t:sock_file relabelto;' maknae_launch_domain sock_file
violation tool-proxy-control 'allow maknae_tool_t maknae_proxy_control_sock_t:sock_file write;' maknae_tool_t sock_file
violation kernel-proxy-cred 'allow maknaed_t maknae_proxy_cred_t:file read;' maknaed_t file
violation agentd-proxy-cred 'allow maknae_agentd_t maknae_proxy_cred_t:dir search;' maknae_agentd_t dir
violation proxy-egress-cred 'gen_require(` type maknae_egress_cred_t; '"'"') allow maknae_proxy_t maknae_egress_cred_t:file read;' maknae_proxy_t file
violation runner-kernel-cred 'gen_require(` type maknaed_cred_t; '"'"') allow maknae_tool_run_people_t maknaed_cred_t:file read;' maknae_tool_run_people_t file
violation runner-egress-cred 'gen_require(` type maknae_egress_cred_t; '"'"') allow maknae_tool_run_agents_t maknae_egress_cred_t:dir search;' maknae_tool_run_agents_t dir
violation runner-agent-cred 'gen_require(` type maknae_agentd_cred_t; '"'"') allow maknae_tool_run_people_t maknae_agentd_cred_t:file read;' maknae_tool_run_people_t file
violation runner-helper-cred 'allow maknae_tool_run_agents_t maknae_launch_cred_t:file read;' maknae_tool_run_agents_t file
violation helper-kernel-cred 'gen_require(` type maknaed_cred_t; '"'"') allow maknae_launch_t maknaed_cred_t:file read;' maknae_launch_domain file
violation helper-runner-cred 'allow maknae_launch_t maknae_tool_run_agents_cred_t:dir search;' maknae_launch_domain dir
violation runner-init-run-file 'allow maknae_tool_run_people_t init_var_run_t:file read;' maknae_tool_run_domain file
violation people-agents-cred 'allow maknae_tool_run_people_t maknae_tool_run_agents_cred_t:file read;' maknae_tool_run_people_t file
violation people-agents-cred-dir 'allow maknae_tool_run_people_t maknae_tool_run_agents_cred_t:dir search;' maknae_tool_run_people_t dir
violation agents-people-cred 'allow maknae_tool_run_agents_t maknae_tool_run_people_cred_t:file read;' maknae_tool_run_agents_t file
violation agents-people-cred-dir 'allow maknae_tool_run_agents_t maknae_tool_run_people_cred_t:dir search;' maknae_tool_run_agents_t dir
violation people-ptrace-agents 'allow maknae_tool_run_people_t maknae_tool_run_agents_t:process ptrace;' maknae_tool_run_people_t process
violation agents-proc-people 'allow maknae_tool_run_agents_t maknae_tool_run_people_t:file read;' maknae_tool_run_agents_t file
violation agents-people-sock 'allow maknae_tool_run_agents_t maknae_tool_run_people_sock_t:sock_file write;' maknae_tool_run_domain sock_file
violation people-agents-held 'allow maknae_tool_run_people_t maknae_tool_run_agents_held_t:file read;' maknae_tool_run_people_t file
violation people-agents-held-dir 'allow maknae_tool_run_people_t maknae_tool_run_agents_held_t:dir remove_name;' maknae_tool_run_people_t dir
violation agents-people-held 'allow maknae_tool_run_agents_t maknae_tool_run_people_held_t:file unlink;' maknae_tool_run_agents_t file
violation agents-people-held-relabel 'allow maknae_tool_run_agents_t maknae_tool_run_people_held_t:file relabelto;' maknae_tool_run_agents_t file
violation people-rename-agents-state 'allow maknae_tool_run_people_t maknae_tool_run_agents_state_t:dir rename;' maknae_tool_run_people_t dir
violation agents-search-people-run 'allow maknae_tool_run_agents_t maknae_tool_run_people_run_t:dir search;' maknae_tool_run_agents_t dir
violation people-create-in-agents-run 'allow maknae_tool_run_people_t maknae_tool_run_agents_run_t:dir add_name;' maknae_tool_run_people_t dir
violation runner-top-remove-name 'allow maknae_tool_run_agents_t maknae_tool_run_state_top_t:dir remove_name;' maknae_tool_run_domain dir
violation runner-top-reparent 'allow maknae_tool_run_people_t maknae_tool_run_run_top_t:dir reparent;' maknae_tool_run_domain dir
violation people-agents-held-mounton 'allow maknae_tool_run_people_t maknae_tool_run_agents_held_t:dir mounton;' maknae_tool_run_people_t dir
violation people-watch-agents-state 'allow maknae_tool_run_people_t maknae_tool_run_agents_state_t:dir watch;' maknae_tool_run_people_t dir
violation agents-watch-people-held 'allow maknae_tool_run_agents_t maknae_tool_run_people_held_t:file watch_reads;' maknae_tool_run_agents_t file
violation agents-ptrace-people 'allow maknae_tool_run_agents_t maknae_tool_run_people_t:process ptrace;' maknae_tool_run_agents_t process
violation people-proc-agents-dir 'allow maknae_tool_run_people_t maknae_tool_run_agents_t:dir search;' maknae_tool_run_people_t dir
violation people-proc-agents 'allow maknae_tool_run_people_t maknae_tool_run_agents_t:file read;' maknae_tool_run_people_t file
violation people-proc-agents-link 'allow maknae_tool_run_people_t maknae_tool_run_agents_t:lnk_file read;' maknae_tool_run_people_t lnk_file
violation agents-proc-people-dir 'allow maknae_tool_run_agents_t maknae_tool_run_people_t:dir search;' maknae_tool_run_agents_t dir
violation agents-proc-people-link 'allow maknae_tool_run_agents_t maknae_tool_run_people_t:lnk_file read;' maknae_tool_run_agents_t lnk_file
violation agents-people-held-dir 'allow maknae_tool_run_agents_t maknae_tool_run_people_held_t:dir search;' maknae_tool_run_agents_t dir
violation tool-runner-cred 'allow maknae_tool_t maknae_tool_run_people_cred_t:file read;' maknae_tool_t file
violation agentd-kernel-cred-dir 'gen_require(` type maknaed_cred_t; '"'"') allow maknae_agentd_t maknaed_cred_t:dir search;' maknae_agentd_t dir
violation proxy-kernel-cred 'gen_require(` type maknaed_cred_t; '"'"') allow maknae_proxy_t maknaed_cred_t:file read;' maknae_proxy_t file
violation kernel-egress-cred-dir 'gen_require(` type maknae_egress_cred_t; '"'"') allow maknaed_t maknae_egress_cred_t:dir search;' maknaed_t dir
violation agentd-egress-cred 'gen_require(` type maknae_egress_cred_t; '"'"') allow maknae_agentd_t maknae_egress_cred_t:file read;' maknae_agentd_t file
violation egress-agentd-cred-dir 'gen_require(` type maknae_agentd_cred_t; '"'"') allow maknae_egress_t maknae_agentd_cred_t:dir search;' maknae_egress_t dir
violation kernel-agentd-cred 'gen_require(` type maknae_agentd_cred_t; '"'"') allow maknaed_t maknae_agentd_cred_t:file read;' maknaed_t file
violation kernel-people-runner-cred 'allow maknaed_t maknae_tool_run_people_cred_t:file read;' maknaed_t file
violation agentd-agents-runner-cred-dir 'allow maknae_agentd_t maknae_tool_run_agents_cred_t:dir search;' maknae_agentd_t dir
violation egress-helper-cred 'allow maknae_egress_t maknae_launch_cred_t:file read;' maknae_egress_t file
violation proxy-people-runner-cred-dir 'allow maknae_proxy_t maknae_tool_run_people_cred_t:dir search;' maknae_proxy_t dir
violation agentd-helper-cred 'allow maknae_agentd_t maknae_launch_cred_t:file read;' maknae_agentd_t file
violation kernel-helper-cred-dir 'allow maknaed_t maknae_launch_cred_t:dir search;' maknaed_t dir
violation tool-kernel-cred 'allow maknae_tool_t maknaed_cred_t:file read;' maknae_tool_t file
violation tool-egress-cred-dir 'allow maknae_tool_t maknae_egress_cred_t:dir search;' maknae_tool_t dir
violation tool-agentd-cred 'allow maknae_tool_t maknae_agentd_cred_t:file open;' maknae_tool_t file
violation relay-kernel-cred-dir 'allow maknae_tool_relay_t maknaed_cred_t:dir read;' maknae_tool_relay_t dir
violation relay-egress-cred 'allow maknae_tool_relay_t maknae_egress_cred_t:file read;' maknae_tool_relay_t file
violation relay-agentd-cred-dir 'allow maknae_tool_relay_t maknae_agentd_cred_t:dir search;' maknae_tool_relay_t dir
[ "$fail_n" -eq 0 ] || die "$fail_n case(s) failed"

bare="$scratch/bare"
mkdir -p "$bare/var/lib/selinux" "$bare/etc/selinux"
cp -a "/var/lib/selinux/$store" "$bare/var/lib/selinux/"
cp -a "/etc/selinux/$store" /etc/selinux/config "$bare/etc/selinux/"
{ cat "$scratch/semanage.conf"; echo "expand-check=0"; } >"$bare/etc/selinux/semanage.conf"
out="$(semodule -p "$bare" -s "$store" -n -d abrt 2>&1)" || die "abrt cannot be disabled in the scratch store: $out"
out="$(install "$scratch/clean" 0 "$bare")" \
  && ok "the module installs into a store with abrt disabled" \
  || bad "the module does not install with abrt disabled: $(echo $out | head -c 300)"
members() { seinfo "$1" -a maknae_launch_transition_target -x | awk '$1 ~ /_t;?$/ && $1 != "attribute" {print $1}' | sort | tr '\n' ' ' | sed 's/ $//'; }
m="$(members "$(ls "$bare/etc/selinux/$store/policy/policy."* | sort -V | tail -1)")"
[ "$m" = 'maknae_tool_t' ] && ok "without abrt, a helper domain may transition only to itself and: $m" \
  || bad "without abrt, maknae_launch_transition_target is '$m'"
m="$(members "$pol")"
[ "$m" = 'abrt_helper_t maknae_tool_t' ] && ok "with abrt, a helper domain may transition only to itself and: $m" \
  || bad "with abrt, maknae_launch_transition_target is '$m'"
found="$({ install "$scratch/clean" 1 "$bare" || :; } | ours)"
[ -z "$found" ] && ok "the module's neverallows hold over a policy without abrt" \
  || bad "the module's neverallows fail without abrt: $(echo $found | head -c 300)"
violation launch-transition-bare 'gen_require(` type unconfined_t; '"'"') allow maknae_launch_t unconfined_t:process transition;' maknae_launch_t process "$bare"
violation launch-dyntransition 'gen_require(` type unconfined_t; '"'"') allow maknae_launch_t unconfined_t:process dyntransition;' maknae_launch_t process
[ "$fail_n" -eq 0 ] || die "$fail_n case(s) failed"

echo "PASS: selinux-launch-policy: $cases cases, $((pass_n - cases - vio_n)) checks of the module's install, and $vio_n violations each trip a neverallow"
