%global debug_package %{nil}
%global selinuxtype targeted

Name:           maknae
# Version injected by build-rpm.sh via --define "_pkgversion X.Y.Z" so the git
# tag is the single source of truth. Building without it fails loudly.
Version:        %{_pkgversion}
Release:        1%{?dist}
Summary:        Trust-plane daemon and operator CLI for a local AI-agent platform
License:        Apache-2.0
URL:            https://github.com/darkhonor/maknae

# Pre-built binaries (container/host build pipeline) + packaging assets.
Source0:        maknaed
Source1:        maknae
Source2:        maknaed.service
Source3:        maknae.sysusers
Source4:        maknae.te
Source5:        maknae.fc
Source6:        maknae.fapolicyd.trust
Source7:        maknae-selinux-ports.sh
Source8:        authz.yaml
Source9:        maknae.yaml
# #240a: the egress deputy — binary, unit, and the socket unit that lets the
# init system own the socket (no chgrp, no CAP_CHOWN in the deputy).
Source10:       maknae-egress
Source11:       maknae-egress.service
Source12:       maknae-egress.socket
Source13:       bindings.yaml
Source14:       maknae-policy-sync.path
Source15:       maknae-policy-sync.service
Source16:       80-maknae.preset
Source17:       sensitive.yaml
Source18:       maknae-agentd
Source19:       maknae-agent@.service
Source20:       tools-homelab.yaml
Source21:       grammar-gh.yaml
Source22:       tools.d-gh.yaml
Source23:       maknae-proxy
Source24:       maknae-proxy.service
Source26:       maknae-agent-fence@.service
Source25:       proxy.yaml
Source27:       maknae-launch
Source28:       maknae-launch@.service
Source29:       maknae-launch.service
Source30:       launch.yaml
Source31:       maknae-launch.fapolicyd.trust
Source32:       maknae_launch.te
Source33:       maknae_launch.fc
Source34:       maknae_launch.if
Source35:       user-delegate.conf
Source36:       maknae-confine
Source37:       maknae-tool-run
Source38:       maknae-tool-run.socket
Source39:       maknae-tool-run-agent.socket
Source40:       maknae-tool-run.service
Source41:       maknae-tool-run-agent.service
Source42:       maknae-tool-run-relay.socket
Source43:       maknae-tool-run-agent-relay.socket
Source44:       maknae-launch-order@.socket
Source45:       maknae-launch-relay@.socket
Source46:       maknae-egress-control.socket
Source47:       maknae-proxy-control.socket
Source48:       maknae-first-start.service

ExclusiveArch:  x86_64

# SELinux policy compilation
BuildRequires:  checkpolicy
BuildRequires:  bzip2
BuildRequires:  selinux-policy-devel
%{?selinux_requires}
# sysusers-dir / unit-dir macros + sysusers_create_compat / systemd_* scriptlets.
BuildRequires:  systemd-rpm-macros

Requires:       systemd
Requires:       tpm2-tss
Requires:       policycoreutils-python-utils
Requires:       selinux-policy-%{selinuxtype}
# enroll re-asserts the deputy's /etc/maknae ACL and removes the legacy
# _maknae home ACL (#365) with setfacl/getfacl.
Requires:       acl
Requires:       nftables
Requires:       procps-ng
# #240b, #500: %post runs setfacl and timeout, so acl and coreutils must be installed BEFORE this package's
# scriptlet, which a plain Requires does not order.
Requires(post): acl coreutils
Requires:       fapolicyd
Requires(pre):  systemd
Requires(post): systemd selinux-policy-%{selinuxtype} e2fsprogs
Requires(preun):  systemd
Requires(postun): systemd policycoreutils policycoreutils-python-utils

%description
Maknae is a security-first, local AI-agent platform. This package installs the
privileged trust-plane daemon (maknaed) and the non-privileged operator CLI
(maknae), a hardened systemd unit with TPM2-sealed credential loading, an
SELinux Type Enforcement policy, a fapolicyd trust fragment, the shipped
RBAC authorization policy and its role-bindings file — for deployment on
hardened RHEL/Rocky systems.

A fresh install is not runnable until `sudo maknae enroll` provisions the
daemon credential and the operator principal (the daemon refuses to start
until then). See the install guide.

%package -n maknae-launch
Summary:        Per-uid tool launch helper and rootful tool runner for Maknae
Requires:       maknae = %{version}-%{release}
Requires:       podman >= 5.4.0
Requires:       crun
Requires:       passt
Requires:       netavark
Requires:       aardvark-dns
Requires:       catatonit
Requires:       container-selinux
%{?selinux_requires}
Requires(post): maknae = %{version}-%{release}
Requires(post): policycoreutils-python-utils
Requires(preun): systemd
Requires(postun): systemd policycoreutils policycoreutils-python-utils
Recommends:     cosign >= 2.5.0

%description -n maknae-launch
The launch helper runs as each person's and each agent's own uid and starts
the tool containers Maknae admits, under rootless Podman, or hands them to the
root tool runner, maknae-tool-run, on a host set to runtime.mode rootful. This
package installs the helper, the runner and its two sockets and services, the
confine entrypoint, the system unit template an agent's helper runs as, the
user unit a person's helper runs as in their own user manager, the cgroup
controllers user managers delegate for it, and the site launch settings in
/etc/maknae-launch.

%build
# Compile the SELinux policy via the refpolicy devel Makefile so the M4 macros
# in maknae.te/.fc (policy_module, init_daemon_domain, gen_context, ...) expand
# before checkmodule runs. A bare `checkmodule -m` does not preprocess M4.
cp %{SOURCE4} maknae.te
cp %{SOURCE5} maknae.fc
cp %{SOURCE32} maknae_launch.te
cp %{SOURCE33} maknae_launch.fc
cp %{SOURCE34} maknae_launch.if
make -f /usr/share/selinux/devel/Makefile maknae.pp maknae_launch.pp
bzip2 -9 maknae.pp maknae_launch.pp

%install
# Binaries
install -D -m 0755 %{SOURCE0} %{buildroot}%{_bindir}/maknaed
install -D -m 0755 %{SOURCE1} %{buildroot}%{_bindir}/maknae
install -D -m 0755 %{SOURCE10} %{buildroot}%{_bindir}/maknae-egress
install -D -m 0755 %{SOURCE18} %{buildroot}%{_bindir}/maknae-agentd
install -D -m 0755 %{SOURCE23} %{buildroot}%{_bindir}/maknae-proxy

# systemd unit
install -D -m 0644 %{SOURCE48} %{buildroot}%{_unitdir}/maknae-first-start.service
install -D -m 0644 %{SOURCE2} %{buildroot}%{_unitdir}/maknaed.service
install -D -m 0644 %{SOURCE11} %{buildroot}%{_unitdir}/maknae-egress.service
install -D -m 0644 %{SOURCE12} %{buildroot}%{_unitdir}/maknae-egress.socket
install -D -m 0644 %{SOURCE46} %{buildroot}%{_unitdir}/maknae-egress-control.socket
install -D -m 0644 %{SOURCE24} %{buildroot}%{_unitdir}/maknae-proxy.service
install -D -m 0644 %{SOURCE47} %{buildroot}%{_unitdir}/maknae-proxy-control.socket
install -D -m 0644 %{SOURCE14} %{buildroot}%{_unitdir}/maknae-policy-sync.path
install -D -m 0644 %{SOURCE15} %{buildroot}%{_unitdir}/maknae-policy-sync.service
install -D -m 0644 %{SOURCE19} %{buildroot}%{_unitdir}/maknae-agent@.service
install -D -m 0644 %{SOURCE26} %{buildroot}%{_unitdir}/maknae-agent-fence@.service
install -D -m 0644 %{SOURCE16} %{buildroot}%{_presetdir}/80-maknae.preset

# sysusers.d
install -D -m 0644 %{SOURCE3} %{buildroot}%{_sysusersdir}/maknae.conf

# SELinux policy module
install -D -m 0644 maknae.pp.bz2 %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype}/maknae.pp.bz2

# Vault-port label helper
install -D -m 0750 %{SOURCE7} %{buildroot}%{_libexecdir}/maknae/maknae-selinux-ports.sh

# fapolicyd trust fragment
install -D -m 0644 %{SOURCE6} %{buildroot}%{_sysconfdir}/fapolicyd/trust.d/maknae

# Config tree (final ownership set via %attr in %files)
install -D -m 0640 %{SOURCE8} %{buildroot}%{_sysconfdir}/maknae/authz.yaml
install -D -m 0640 %{SOURCE9} %{buildroot}%{_sysconfdir}/maknae/maknae.yaml
install -D -m 0640 %{SOURCE17} %{buildroot}%{_sysconfdir}/maknae/sensitive.yaml
install -D -m 0640 %{SOURCE25} %{buildroot}%{_sysconfdir}/maknae/proxy.yaml
install -D -m 0644 %{SOURCE13} %{buildroot}%{_datadir}/maknae/bindings.yaml
install -D -m 0644 %{SOURCE20} %{buildroot}%{_datadir}/maknae/tools-homelab.yaml
install -D -m 0644 %{SOURCE21} %{buildroot}%{_datadir}/maknae/grammars/gh.yaml
install -D -m 0644 %{SOURCE22} %{buildroot}%{_datadir}/maknae/tools.d/gh.yaml
install -d -m 0750 %{buildroot}%{_sysconfdir}/maknae/private
install -d -m 0750 %{buildroot}%{_sysconfdir}/maknae/grammars
install -d -m 0750 %{buildroot}%{_sysconfdir}/maknae/tools.d
# #240b: the deputy's credential set dir (files written by `maknae enroll`).
install -d -m 0750 %{buildroot}%{_sysconfdir}/maknae/egress
install -d -m 0755 %{buildroot}%{_sysconfdir}/pki/maknae
install -d -m 0700 %{buildroot}%{_localstatedir}/log/maknae
install -d -m 0700 %{buildroot}%{_localstatedir}/lib/maknae
install -d -m 0755 %{buildroot}%{_localstatedir}/lib/maknae-agents

install -D -m 0755 %{SOURCE27} %{buildroot}%{_bindir}/maknae-launch
install -D -m 0755 %{SOURCE36} %{buildroot}%{_libexecdir}/maknae/maknae-confine
install -D -m 0755 %{SOURCE37} %{buildroot}%{_libexecdir}/maknae/maknae-tool-run
install -D -m 0644 %{SOURCE38} %{buildroot}%{_unitdir}/maknae-tool-run.socket
install -D -m 0644 %{SOURCE39} %{buildroot}%{_unitdir}/maknae-tool-run-agent.socket
install -D -m 0644 %{SOURCE42} %{buildroot}%{_unitdir}/maknae-tool-run-relay.socket
install -D -m 0644 %{SOURCE43} %{buildroot}%{_unitdir}/maknae-tool-run-agent-relay.socket
install -D -m 0644 %{SOURCE40} %{buildroot}%{_unitdir}/maknae-tool-run.service
install -D -m 0644 %{SOURCE41} %{buildroot}%{_unitdir}/maknae-tool-run-agent.service
install -D -m 0644 %{SOURCE28} %{buildroot}%{_unitdir}/maknae-launch@.service
install -D -m 0644 %{SOURCE44} %{buildroot}%{_unitdir}/maknae-launch-order@.socket
install -D -m 0644 %{SOURCE45} %{buildroot}%{_unitdir}/maknae-launch-relay@.socket
install -D -m 0644 %{SOURCE29} %{buildroot}%{_userunitdir}/maknae-launch.service
install -D -m 0644 %{SOURCE35} %{buildroot}%{_unitdir}/user@.service.d/50-maknae-launch.conf
install -D -m 0644 %{SOURCE30} %{buildroot}%{_sysconfdir}/maknae-launch/launch.yaml
install -d -m 0755 %{buildroot}%{_sysconfdir}/maknae-launch/keys
install -D -m 0644 %{SOURCE31} %{buildroot}%{_sysconfdir}/fapolicyd/trust.d/maknae-launch
install -D -m 0644 maknae_launch.pp.bz2 %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype}/maknae_launch.pp.bz2
# audit.jsonl is not a payload file and not package-owned: %post creates it, so
# erase keeps the trail and an upgrade never replaces the append-only inode.

%pre
# Create the _maknae, _maknae-egress and _maknae-proxy accounts and the maknae and maknae-agents groups
# BEFORE payload unpack so rpm -V never sees owner drift.
%sysusers_create_compat %{SOURCE3}
%selinux_relabel_pre -s %{selinuxtype}

%post
%systemd_post maknae-first-start.service maknaed.service maknae-egress.service maknae-egress.socket maknae-proxy.service
# Root-held until the audit lifecycle below hands it back to _maknae.
d=%{_localstatedir}/log/maknae
if [ ! -d "$d" ] || [ -h "$d" ] || ! chown 0:0 "$d" || ! setfacl -P -b "$d" || ! chmod 0700 "$d" \
    || [ "$(stat -c '%%u %%g %%a' "$d")" != "0 0 700" ] || ! acl="$(getfacl -P -s -p "$d")" || [ -n "$acl" ]; then
    echo "maknae: cannot hold $d as root:root 0700 with no ACL; it is left root-owned" >&2
    exit 1
fi
# SELinux module + contexts
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/maknae.pp.bz2
if selinuxenabled && ! semodule -l | grep -qx maknae; then
    echo "maknae: the maknae SELinux module was not loaded: run semodule -X 200 -i %{_datadir}/selinux/packages/%{selinuxtype}/maknae.pp.bz2" >&2
fi
# Fresh install only (no store yet): a bindings.yaml root removed stays removed;
# maknaed keeps enforcing the bindings it holds and `maknae policy sync` restores the file.
B=%{_sysconfdir}/maknae/bindings.yaml
if [ ! -e "$B" ] && [ ! -h "$B" ] && [ ! -e %{_localstatedir}/lib/maknae/kernel.graph ]; then
    if ! install -m 0640 -o root -g _maknae %{_datadir}/maknae/bindings.yaml "$B"; then
        echo "maknae: cannot create $B" >&2
        exit 1
    fi
fi
restorecon -Rv %{_bindir}/maknaed %{_bindir}/maknae-egress %{_bindir}/maknae-proxy %{_bindir}/maknae-agentd %{_sysconfdir}/maknae %{_datadir}/maknae/grammars %{_sysconfdir}/pki/maknae %{_localstatedir}/log/maknae %{_localstatedir}/lib/maknae %{_localstatedir}/lib/maknae-agents 2>/dev/null || :
# #240b (D3): the egress deputy is in neither root nor _maknae, and the config
# loader refuses any world bit on /etc/maknae, so it reaches the dir by a user
# ACL granting `rx` — `r` because maknae-io opens the directory
# O_RDONLY|O_DIRECTORY, `x` for traversal, never `w` (the loader's 0o022 mask).
# Requires: acl. Re-asserted on every %post and by `maknae enroll`.
setfacl -P -n -m u:_maknae-egress:rx %{_sysconfdir}/maknae 2>/dev/null || \
    echo "maknae: setfacl failed — grant _maknae-egress rx on %{_sysconfdir}/maknae or the egress deputy cannot start" >&2
# #566: proxy.yaml is read by the proxy alone, which is in neither root nor _maknae; it
# reaches /etc/maknae by the same user ACL as the deputy.
setfacl -P -n -m u:_maknae-proxy:rx %{_sysconfdir}/maknae 2>/dev/null || \
    echo "maknae: setfacl failed — grant _maknae-proxy rx on %{_sysconfdir}/maknae or the proxy cannot start" >&2
# #240: /run/maknae-egress is the socket unit's, 0751; a directory left by the
# earlier service-unit shape (0750) is untraversable by _maknae until re-created.
[ -d /run/maknae-egress ] && chmod 0751 /run/maknae-egress 2>/dev/null || :
# #566: the proxy's listen port label. Exit 3 is a foreign label on the port: warn, never fail.
rc=0; %{_libexecdir}/maknae/maknae-selinux-ports.sh add 9797 proxy 2>/dev/null || rc=$?
[ "$rc" -eq 0 ] || echo "maknae: tcp/9797 is not labeled maknae_proxy_port_t (exit $rc); label the proxy's listen port by hand" >&2
label_vault_port() {
    rc=0
    errf="$(mktemp)" || errf=/dev/null
    port="$(timeout 60 %{_bindir}/maknae vault-port 2>"$errf")" || rc=$?
    case "$rc:$port" in
        0:|0:*[!0-9]*|[!0]*)
            echo "maknae: Vault's port is not labeled maknae_vault_port_t (vault.addr could not be read, exit $rc: $(head -c 300 "$errf" 2>/dev/null)); run %{_libexecdir}/maknae/maknae-selinux-ports.sh add <port> vault" >&2
            [ "$errf" = /dev/null ] || rm -f "$errf"
            return 0 ;;
    esac
    [ "$errf" = /dev/null ] || rm -f "$errf"
    %{_libexecdir}/maknae/maknae-selinux-ports.sh add "$port" vault 2>/dev/null || rc=$?
    [ "$rc" -eq 0 ] || echo "maknae: tcp/$port is not labeled maknae_vault_port_t (exit $rc); label Vault's port by hand" >&2
    return 0
}
label_vault_port
# fapolicyd trust (never restart mid-transaction; the rpm plugin handles it)
fapolicyd-cli --update 2>/dev/null || :
# Audit file: created when absent, then append-only; a failure fails %post. Not
# package-owned, so erase keeps the trail. FILE-level only: a +a directory would
# block rpm from managing /var/log/maknae.
AUDIT=%{_localstatedir}/log/maknae/audit.jsonl
if [ ! -e "$AUDIT" ] && [ ! -h "$AUDIT" ]; then
    install -m 0640 -o _maknae -g _maknae /dev/null "$AUDIT"
    restorecon "$AUDIT" 2>/dev/null || :
fi
if [ -h "$AUDIT" ] || [ ! -f "$AUDIT" ] || [ "$(stat -c %%h "$AUDIT")" != 1 ] \
    || [ "$(stat -c %%U:%%G "$AUDIT")" != _maknae:_maknae ]; then
    echo "maknae: $AUDIT is not a regular, single-link _maknae:_maknae file; %{_localstatedir}/log/maknae is left root-owned" >&2
    exit 1
fi
if ! chattr +a "$AUDIT" || ! lsattr -d "$AUDIT" | cut -d' ' -f1 | grep -q a; then
    echo "maknae: cannot set the append-only attribute on $AUDIT (filesystem: $(stat -f -c %%T "$AUDIT" 2>/dev/null || echo unknown)); %{_localstatedir}/log/maknae is left root-owned" >&2
    exit 1
fi
# The traverse entry for each reader maknae.yaml declares (#500), restored after the
# hold strips the directory's ACL. The trail files' own entries are never touched here.
grant_reader_traverse() {
    rc=0
    errf="$(mktemp)" || return 1
    readers="$(timeout 60 %{_bindir}/maknae audit-readers 2>"$errf")" || rc=$?
    if [ "$rc" -ne 0 ]; then
        [ "$rc" -ne 124 ] || echo "the account lookup did not finish within 60s" >>"$errf"
        echo "maknae: audit.readers not applied: $(cat "$errf")" >&2
        rm -f "$errf"
        return 0
    fi
    rm -f "$errf"
    [ -n "$readers" ] || return 0
    printf '%%s\n' "$readers" | LC_ALL=C grep -Evx '[a-z_][a-z0-9_-]{0,30}[$]?' >/dev/null || rc=$?
    if [ "$rc" -ne 1 ]; then
        echo "maknae: audit.readers printed an unexpected name; not applied" >&2
        return 0
    fi
    for r in $readers; do setfacl -P -n -m "u:$r:x" %{_localstatedir}/log/maknae || return 1; done
}
if ! grant_reader_traverse; then
    echo "maknae: cannot apply audit.readers to %{_localstatedir}/log/maknae; it is left root-owned" >&2
    exit 1
fi
chown -h _maknae:_maknae %{_localstatedir}/log/maknae

%preun
# %%systemd_preun cannot name a template's instances, and a glob on `systemctl
# disable` matches only loaded units. Only the listed instances are stopped, so the
# erase aborts on a real failure, not on a pattern that matched nothing.
if [ $1 -eq 0 ]; then
    rc=0
    units="$(systemctl list-units --plain --no-legend 'maknae-agent@*.service')" || rc=1
    units="$(printf '%%s\n' "$units" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^maknae-agent@/) {printf "%%s%%s", s, $i; s=" "; break}}')"
    printf '%%s\n' "$units" | xargs -r systemctl stop || rc=1
    left="$(systemctl list-units --plain --no-legend --state=active,activating,deactivating,reloading 'maknae-agent@*.service')" || rc=1
    left="$(printf '%%s\n' "$left" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^maknae-agent@/) {printf "%%s%%s", s, $i; s=" "; break}}')"
    if [ "$rc" -ne 0 ] || [ -n "$left" ]; then
        echo "maknae: the Agent Daemon did not stop (${left:-${units:-its instances could not be listed}}); the erase is aborted" >&2
        exit 1
    fi
    for d in /etc/systemd/system/maknae-agent@*.service.d /etc/systemd/system/multi-user.target.wants/maknae-agent@*.service; do
        [ -e "$d" ] || [ -h "$d" ] || continue
        u="${d##*/}"
        u="${u%%.d}"
        systemctl disable "$u" 2>/dev/null || :
        rm -f "/etc/systemd/system/multi-user.target.wants/$u" || exit 1
        rm -rf "/etc/systemd/system/$u.d" || exit 1
    done
    for d in /etc/systemd/system/maknae-agent-fence@*.service.d /etc/systemd/system/multi-user.target.wants/maknae-agent-fence@*.service /etc/systemd/system/nftables.service.wants/maknae-agent-fence@*.service; do
        [ -e "$d" ] || [ -h "$d" ] || continue
        u="${d##*/}"
        u="${u%%.d}"
        systemctl stop "$u" 2>/dev/null || :
        systemctl disable "$u" 2>/dev/null || :
        rm -f "/etc/systemd/system/multi-user.target.wants/$u" "/etc/systemd/system/nftables.service.wants/$u" || exit 1
        rm -rf "/etc/systemd/system/$u.d" || exit 1
    done
    for c in /etc/systemd/system/user@*.service.d/maknae-fence-*.conf; do
        [ -e "$c" ] || [ -h "$c" ] || continue
        rm -f "$c" || exit 1
        rmdir "${c%%/*}" 2>/dev/null || :
    done
    systemctl daemon-reload || echo "maknae: systemctl daemon-reload failed; run it by hand" >&2
fi
%systemd_preun maknaed.service maknae-egress.service maknae-egress.socket maknae-egress-control.socket maknae-proxy.service maknae-proxy-control.socket maknae-policy-sync.path maknae-policy-sync.service maknae-first-start.service

%postun
# /run/maknae-egress is the socket unit's RuntimeDirectory= (#240); an existing
# directory keeps the old (0750) mode until re-created, so the mode is asserted
# in %post too. One transaction: systemd orders the socket before its service
# from maknae-egress.service's Requires=/After=, not from this argv.
%systemd_postun_with_restart maknaed.service maknae-egress.socket maknae-egress-control.socket maknae-egress.service maknae-proxy-control.socket maknae-proxy.service
%systemd_postun maknae-policy-sync.path maknae-policy-sync.service maknae-first-start.service
if [ $1 -eq 0 ]; then
    fapolicyd-cli --update 2>/dev/null || :
    # A local maknae_vault_port_t or maknae_proxy_port_t label references the module's type and blocks its removal (#584).
    for l in $(semanage port -l -C | awk '$1=="maknae_vault_port_t" || $1=="maknae_proxy_port_t" { for (i = 3; i <= NF; i++) { sub(",", "", $i); print $2 "/" $i } }'); do
        semanage port -d -p "${l%%/*}" "${l#*/}" || echo "maknae: cannot delete the port label $l: the SELinux module stays loaded until it is gone" >&2
    done
fi
%selinux_modules_uninstall -s %{selinuxtype} maknae
if [ $1 -eq 0 ] && selinuxenabled && semodule -l | grep -qx maknae; then
    echo "maknae: the maknae SELinux module was not removed: delete each maknae_vault_port_t and maknae_proxy_port_t label (semanage port -l -C) and run semodule -X 200 -r maknae" >&2
fi

%posttrans
%selinux_relabel_post -s %{selinuxtype}
set -- /etc/systemd/system/maknae-agent@*.service.d
if [ -d "$1" ]; then
    held=""
    for d in /etc/systemd/system/maknae-agent@*.service.d; do
        [ -d "$d" ] || continue
        id="${d##*/maknae-agent@}"
        id="${id%%.service.d}"
        [ -e "/etc/systemd/system/maknae-agent-fence@$id.service.d/rules.conf" ] && ( set -- /etc/systemd/system/user@*.service.d/maknae-fence-"$id".conf; [ -e "$1" ] ) && continue
        echo "maknae enroll agent $id --refresh-access" >&2
        uid="$(sed -n 's/^User=//p' "$d/account.conf" 2>/dev/null)" || uid=""
        case "$uid" in
            "" | *[!0-9]*) echo "maknae: warning: $d/account.conf has no numeric User=, so agent $id's user manager is left as it is" >&2; continue ;;
        esac
        mkdir -p "/etc/systemd/system/user@$uid.service.d" && printf '[Unit]\nRequires=maknae-agent-fence@%%s.service\nAfter=maknae-agent-fence@%%s.service\n' "$id" "$id" >"/etc/systemd/system/user@$uid.service.d/maknae-fence-$id.conf" \
            || { echo "maknae: cannot write the fence dependency of user@$uid.service, so agent $id's user manager can start unfenced" >&2; continue; }
        held="$held $uid:$id"
    done
    systemctl daemon-reload || echo "maknae: systemctl daemon-reload failed; run it by hand" >&2
    for e in $held; do
        uid="${e%%:*}"
        id="${e#*:}"
        if systemctl stop "user@$uid.service"; then
            echo "maknae: agent $id's user manager, user@$uid.service, is stopped and cannot start until maknae enroll agent $id --refresh-access loads its fence" >&2
        else
            echo "maknae: user@$uid.service did not stop, so agent $id's processes keep their network access: run systemctl stop user@$uid.service" >&2
        fi
    done
    units="$(systemctl list-units --plain --no-legend --state=active,activating,reloading 'maknae-agent@*.service')" \
        || echo "maknae: cannot list the Agent Daemon instances; restart each running maknae-agent@ instance by hand" >&2
    for u in $(printf '%%s\n' "$units" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^maknae-agent@/) {print $i; break}}'); do
        id="${u#maknae-agent@}"
        id="${id%%.service}"
        systemctl try-restart "$u" || [ ! -e "/etc/systemd/system/maknae-agent-fence@$id.service.d/rules.conf" ] || echo "maknae: $u did not restart onto the new binary: run systemctl restart $u" >&2
    done
fi

%files
%{_bindir}/maknaed
%{_bindir}/maknae
%{_bindir}/maknae-egress
%{_bindir}/maknae-agentd
%{_bindir}/maknae-proxy
%{_unitdir}/maknae-first-start.service
%{_unitdir}/maknaed.service
%{_unitdir}/maknae-egress.service
%{_unitdir}/maknae-egress.socket
%{_unitdir}/maknae-egress-control.socket
%{_unitdir}/maknae-proxy.service
%{_unitdir}/maknae-proxy-control.socket
%{_unitdir}/maknae-policy-sync.path
%{_unitdir}/maknae-policy-sync.service
%{_unitdir}/maknae-agent@.service
%{_unitdir}/maknae-agent-fence@.service
%{_presetdir}/80-maknae.preset
%{_sysusersdir}/maknae.conf
%{_datadir}/selinux/packages/%{selinuxtype}/maknae.pp.bz2
%dir %{_libexecdir}/maknae
%{_libexecdir}/maknae/maknae-selinux-ports.sh
%dir %{_datadir}/maknae
%{_datadir}/maknae/bindings.yaml
%{_datadir}/maknae/tools-homelab.yaml
%dir %{_datadir}/maknae/grammars
%{_datadir}/maknae/grammars/gh.yaml
%dir %{_datadir}/maknae/tools.d
%{_datadir}/maknae/tools.d/gh.yaml
%config(noreplace) %{_sysconfdir}/fapolicyd/trust.d/maknae
%dir %attr(0750,root,_maknae) %{_sysconfdir}/maknae
%config(noreplace) %attr(0640,root,_maknae) %{_sysconfdir}/maknae/authz.yaml
%config(noreplace) %attr(0640,root,_maknae) %{_sysconfdir}/maknae/maknae.yaml
%config(noreplace) %attr(0640,root,_maknae) %{_sysconfdir}/maknae/sensitive.yaml
%config(noreplace) %attr(0640,root,_maknae-proxy) %{_sysconfdir}/maknae/proxy.yaml
%dir %attr(0750,root,_maknae) %{_sysconfdir}/maknae/private
%dir %attr(0750,root,_maknae) %{_sysconfdir}/maknae/grammars
%dir %attr(0750,root,_maknae) %{_sysconfdir}/maknae/tools.d
%dir %attr(0750,root,_maknae-egress) %{_sysconfdir}/maknae/egress
%dir %attr(0755,root,root) %{_sysconfdir}/pki/maknae
%dir %attr(0700,_maknae,_maknae) %{_localstatedir}/log/maknae
%dir %attr(0700,_maknae,_maknae) %{_localstatedir}/lib/maknae
%dir %attr(0755,root,root) %{_localstatedir}/lib/maknae-agents

%pre -n maknae-launch
%selinux_relabel_pre -s %{selinuxtype}

%preun -n maknae-launch
if [ $1 -eq 0 ]; then
    rc=0
    systemctl mask --runtime 'maknae-launch@.service' || rc=1
    systemctl --global mask --runtime maknae-launch.service || rc=1
    loaded="$(systemctl show -P LoadState 'maknae-launch@0.service')" || loaded=""
    if [ "$rc" -ne 0 ] || [ "$loaded" != masked ]; then
        systemctl unmask --runtime 'maknae-launch@.service' || echo "maknae-launch: the template stays masked: run systemctl unmask --runtime maknae-launch@.service" >&2
        systemctl --global unmask --runtime maknae-launch.service || echo "maknae-launch: the person's unit stays masked: run systemctl --global unmask --runtime maknae-launch.service" >&2
        echo "maknae-launch: the runtime mask does not reach maknae-launch@.service (LoadState ${loaded:-unknown}): a unit-file copy in /etc/systemd/system outranks the runtime mask; remove it and retry; the erase is aborted" >&2
        exit 1
    fi
    managers="$(systemctl list-units --plain --no-legend --state=active,activating,deactivating,reloading 'user@*.service')" || rc=1
    managers="$(printf '%%s\n' "$managers" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^user@[1-9][0-9]*[.]service$/) {gsub(/[^0-9]/, "", $i); print $i; break}}')"
    unmasked=""
    for u in $managers; do
        systemctl --user -M "$u@" daemon-reload || rc=1
        person="$(systemctl --user -M "$u@" show -P LoadState maknae-launch.service)" || person=""
        [ "$person" = masked ] || unmasked="$unmasked uid $u (LoadState ${person:-unknown})"
    done
    if [ -n "$unmasked" ]; then
        systemctl unmask --runtime 'maknae-launch@.service' || echo "maknae-launch: the template stays masked: run systemctl unmask --runtime maknae-launch@.service" >&2
        systemctl --global unmask --runtime maknae-launch.service || echo "maknae-launch: the person's unit stays masked: run systemctl --global unmask --runtime maknae-launch.service" >&2
        for u in $managers; do systemctl --user -M "$u@" daemon-reload || :; done
        echo "maknae-launch: the runtime mask does not reach maknae-launch.service for$unmasked: a copy in that person's ~/.config/systemd/user outranks it; have them remove it and retry; the erase is aborted" >&2
        exit 1
    fi
    people=""
    for u in $managers; do
        systemctl --user -M "$u@" stop maknae-launch.service || rc=1
        state="$(systemctl --user -M "$u@" show -P ActiveState maknae-launch.service)" || rc=1
        case "$state" in inactive|failed) ;; *) people="$people maknae-launch.service(uid $u)" ;; esac
    done
    systemctl stop 'maknae-launch@*.service' || rc=1
    left="$(systemctl list-units --plain --no-legend --state=active,activating,deactivating,reloading 'maknae-launch@*.service')" || rc=1
    left="$(printf '%%s\n' "$left" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^maknae-launch@/) {printf "%%s%%s", s, $i; s=" "; break}}')$people"
    if [ "$rc" -ne 0 ] || [ -n "$left" ]; then
        systemctl unmask --runtime 'maknae-launch@.service' || echo "maknae-launch: the launch helpers stay masked: run systemctl unmask --runtime maknae-launch@.service" >&2
        systemctl --global unmask --runtime maknae-launch.service || echo "maknae-launch: the persons' helpers stay masked: run systemctl --global unmask --runtime maknae-launch.service" >&2
        for u in $managers; do systemctl --user -M "$u@" daemon-reload || :; done
        echo "maknae-launch: the launch helpers did not stop (${left:-the stop or the listing failed}); the erase is aborted" >&2
        exit 1
    fi
    if ! systemctl disable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket maknae-tool-run.service maknae-tool-run-agent.service; then
        [ ! -e /var/lib/maknae-tool-run/sockets-enabled ] || systemctl enable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket || echo "maknae-launch: the runner sockets stay disabled: run systemctl enable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket" >&2
        systemctl unmask --runtime 'maknae-launch@.service' || echo "maknae-launch: the launch helpers stay masked: run systemctl unmask --runtime maknae-launch@.service" >&2
        systemctl --global unmask --runtime maknae-launch.service || echo "maknae-launch: the persons' helpers stay masked: run systemctl --global unmask --runtime maknae-launch.service" >&2
        for u in $managers; do systemctl --user -M "$u@" daemon-reload || :; done
        echo "maknae-launch: the tool runners did not stop; the erase is aborted" >&2
        exit 1
    fi
    rm -f /var/lib/maknae-tool-run/sockets-enabled
fi

%post -n maknae-launch
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/maknae_launch.pp.bz2
if selinuxenabled && ! semodule -l | grep -qx maknae_launch; then
    echo "maknae-launch: the maknae_launch SELinux module was not loaded: run semodule -X 200 -i %{_datadir}/selinux/packages/%{selinuxtype}/maknae_launch.pp.bz2" >&2
fi
%if 0%{?rhel} == 9
if selinuxenabled; then
    setsebool -P maknae_tool_run_tmpfs_credentials on || echo "maknae-launch: setsebool -P maknae_tool_run_tmpfs_credentials on failed; the root runners and the agent helpers cannot read their credentials until it is set" >&2
fi
%endif
rc=0; %{_libexecdir}/maknae/maknae-selinux-ports.sh add 9798 relay 2>/dev/null || rc=$?
[ "$rc" -eq 0 ] || echo "maknae-launch: tcp/9798 is not labeled maknae_relay_port_t (exit $rc); a proxied launch cannot bind its relay until it is" >&2
rootful() { mode="$(/usr/libexec/maknae/maknae-tool-run --mode)" || mode=; [ "$mode" = rootful ]; }
systemctl daemon-reload || echo "maknae-launch: systemctl daemon-reload failed; run it by hand" >&2
mkdir -p /var/lib/maknae-tool-run
restorecon -R %{_sysconfdir}/maknae-launch /run/maknae-launch %{_localstatedir}/lib/maknae-launch %{_bindir}/maknae-launch %{_libexecdir}/maknae/maknae-confine %{_libexecdir}/maknae/maknae-tool-run /run/maknae-tool /run/maknae-tool-run %{_localstatedir}/lib/maknae-tool-run 2>/dev/null || :
if rootful; then
    if [ ! -e /var/lib/maknae-tool-run/sockets-enabled ]; then
        if systemctl enable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket; then
            : >/var/lib/maknae-tool-run/sockets-enabled
            restorecon /var/lib/maknae-tool-run/sockets-enabled 2>/dev/null || :
        else
            echo "maknae-launch: the runner sockets are not enabled: run systemctl enable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket" >&2
        fi
    else
        for r in maknae-tool-run maknae-tool-run-agent; do
            if systemctl is-enabled --quiet "$r.socket" && ! systemctl is-enabled --quiet "$r-relay.socket"; then
                systemctl enable --now "$r-relay.socket" || echo "maknae-launch: $r.socket is enabled but $r-relay.socket is not: run systemctl enable --now $r-relay.socket" >&2
            fi
        done
    fi
else
    why="runtime.mode is $mode"; [ -n "$mode" ] || why="maknae-tool-run --mode gave no answer"
    systemctl disable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket maknae-tool-run.service maknae-tool-run-agent.service 2>/dev/null || echo "maknae-launch: $why, but the runner sockets could not be disabled: run systemctl disable --now maknae-tool-run.socket maknae-tool-run-relay.socket maknae-tool-run-agent.socket maknae-tool-run-agent-relay.socket" >&2
    rm -f /var/lib/maknae-tool-run/sockets-enabled
fi

%postun -n maknae-launch
if [ $1 -ge 1 ]; then
    systemctl daemon-reload || echo "maknae-launch: systemctl daemon-reload failed; run it by hand" >&2
    systemctl try-restart 'maknae-launch@*.service' || echo "maknae-launch: the launch helpers did not restart onto the new binary: run systemctl restart 'maknae-launch@*.service'" >&2
    systemctl try-restart maknae-tool-run.service maknae-tool-run-agent.service || echo "maknae-launch: the tool runners did not restart onto the new binary: run systemctl restart maknae-tool-run.service maknae-tool-run-agent.service" >&2
    managers="$(systemctl list-units --plain --no-legend --state=active,activating,deactivating,reloading 'user@*.service')" || echo "maknae-launch: the user managers cannot be listed; each person's helper keeps the old binary until it restarts" >&2
    for u in $(printf '%%s\n' "$managers" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^user@[1-9][0-9]*[.]service$/) {gsub(/[^0-9]/, "", $i); print $i; break}}'); do
        { systemctl --user -M "$u@" daemon-reload && systemctl --user -M "$u@" try-restart maknae-launch.service; } || echo "maknae-launch: the launch helper of uid $u did not restart onto the new binary: run systemctl --user restart maknae-launch.service as that user" >&2
    done
fi
if [ $1 -eq 0 ]; then
    for l in $(semanage port -l -C | awk '$1=="maknae_relay_port_t" { for (i = 3; i <= NF; i++) { sub(",", "", $i); print $2 "/" $i } }'); do
        semanage port -d -p "${l%%/*}" "${l#*/}" || echo "maknae-launch: cannot delete the port label $l: the SELinux module stays loaded until it is gone" >&2
    done
fi
%selinux_modules_uninstall -s %{selinuxtype} maknae_launch
if [ $1 -eq 0 ] && selinuxenabled && semodule -l | grep -qx maknae_launch; then
    echo "maknae-launch: the maknae_launch SELinux module was not removed: delete each maknae_relay_port_t label (semanage port -l -C) and run semodule -X 200 -r maknae_launch" >&2
fi
if [ $1 -eq 0 ]; then
    systemctl unmask --runtime 'maknae-launch@.service' || echo "maknae-launch: the launch helpers stay masked until reboot: run systemctl unmask --runtime maknae-launch@.service" >&2
    systemctl --global unmask --runtime maknae-launch.service || echo "maknae-launch: the persons' helpers stay masked until reboot: run systemctl --global unmask --runtime maknae-launch.service" >&2
fi

%posttrans -n maknae-launch
%selinux_relabel_post -s %{selinuxtype}

%files -n maknae-launch
%{_bindir}/maknae-launch
%dir %{_libexecdir}/maknae
%{_libexecdir}/maknae/maknae-confine
%{_libexecdir}/maknae/maknae-tool-run
%{_unitdir}/maknae-launch@.service
%{_unitdir}/maknae-launch-order@.socket
%{_unitdir}/maknae-launch-relay@.socket
%{_unitdir}/maknae-tool-run.socket
%{_unitdir}/maknae-tool-run-agent.socket
%{_unitdir}/maknae-tool-run-relay.socket
%{_unitdir}/maknae-tool-run-agent-relay.socket
%{_unitdir}/maknae-tool-run.service
%{_unitdir}/maknae-tool-run-agent.service
%{_userunitdir}/maknae-launch.service
%{_unitdir}/user@.service.d/50-maknae-launch.conf
%dir %attr(0755,root,root) %{_sysconfdir}/maknae-launch
%config(noreplace) %attr(0644,root,root) %{_sysconfdir}/maknae-launch/launch.yaml
%dir %attr(0755,root,root) %{_sysconfdir}/maknae-launch/keys
%config(noreplace) %{_sysconfdir}/fapolicyd/trust.d/maknae-launch
%{_datadir}/selinux/packages/%{selinuxtype}/maknae_launch.pp.bz2

%changelog
* Mon Aug 17 2026 Alex Ackerman <developer@maknae.io> - 0.1.0-1
- Initial Tokki PR-T1 packaging: maknaed/maknae binaries, hardened systemd unit
  with TPM2 LoadCredentialEncrypted, SELinux TE policy (NNP process2 transition,
  credential-read, mandatory Vault egress via operator-labeled port, append-only
  audit), fapolicyd trust fragment, two-group sysusers, shipped authz.yaml DAC
  default + maknae.yaml skeleton.
