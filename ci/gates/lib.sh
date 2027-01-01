#!/usr/bin/env bash
# Shared constants for the capability-separation gates (spec §3 P1/P2).
PRIVILEGED_CRATES=(maknae-kernel maknae-subject-ctx-mint maknae-audit-append maknae-spif-compile maknae-authz-basic)
UNTRUSTED_BINS=(maknae maknae-agentd)
# P2-loop (#629): unreachable through normal dependencies from every TRUSTED_ROOTS member.
LOOP_CRATES=(maknae-loop maknae-agent maknae-client)
CLIENT_CORE=maknae-client
CLIENT_CORE_DEPS=(maknae-proto maknae-graph)
TRUSTED_ROOTS=(maknaed maknae-egress maknae-proxy maknae-spifc maknae-tool-run "${PRIVILEGED_CRATES[@]}")
# Per-consumer allowlist: which privileged crate each trust-plane binary may DIRECTLY depend on
# (mirrors packaging/isolation-contract.md crate×binary matrix). maknaed gets the kernel (which
# itself carries mint/append transitively); the setup-only tool gets ONLY the compiler. Anything
# else — incl. maknaed pulling the compiler, or spifc pulling kernel — fails P1.
TRUST_CONSUMER_ALLOW=("maknaed=maknae-kernel" "maknae-spifc=maknae-spif-compile" "maknae-tool-run=maknae-kernel")
SYS_CRATE="maknae-sys"
SYS_CONSUMER_ALLOW=(maknae-io maknae-confine maknae)

# The build entry points; extra `find` terms widen the set for a
# caller. A non-zero status is a scan error, never an empty result (#219).
build_surface_files() {
  local root="$1" out="$2"; shift 2
  find "$root" -type d \( -name target -o -name '.claude' -o -path '*/ci/gates' \) -prune -o -type f \
    \( -path '*/.github/workflows/*.yml' -o -path '*/.github/workflows/*.yaml' \
       -o -name 'Dockerfile*' -o -name 'justfile' -o -name 'Justfile' \
       -o -name 'Makefile' -o -name 'makefile' -o -name 'GNUmakefile' -o -name '*.mk' \
       -o -name '*.sh' "$@" \) -print > "$out"
}

# One logical line per shell command: a trailing backslash joins the next line.
# No `--` before the file: this awk reads `--` as a FILENAME. Callers pass absolute paths
# (from `build_surface_files` on an absolute root), so none begins with a dash.
join_continuations() {
  awk '{ if (sub(/\\[[:space:]]*$/,"")) { buf = buf $0 " " } else { print buf $0; buf = "" } } END { if (buf != "") print buf }' \
    "$1" > "$2"
}

# $1=spec $2=subpackage, empty for the main package: the paths of that package's %files, one per
# line, with the directory macros expanded. A section the spec does not have is an error.
spec_files() {
  local section
  section="$(spec_section "$1" "$2")" || return 1
  awk '
    function rep(s, from, to,   i, o) {
      o = ""
      while ((i = index(s, from)) > 0) { o = o substr(s, 1, i - 1) to; s = substr(s, i + length(from)) }
      return o s
    }
    NF && !/^#/ {
      while (sub(/^%(dir|config|attr|ghost|doc|license|verify)(\([^)]*\))?[ \t]+/, "")) {}
      $0 = rep($0, "%{_bindir}", "/usr/bin"); $0 = rep($0, "%{_unitdir}", "/usr/lib/systemd/system"); $0 = rep($0, "%{_userunitdir}", "/usr/lib/systemd/user")
      $0 = rep($0, "%{_presetdir}", "/usr/lib/systemd/system-preset"); $0 = rep($0, "%{_sysusersdir}", "/usr/lib/sysusers.d")
      $0 = rep($0, "%{_datadir}", "/usr/share"); $0 = rep($0, "%{_libexecdir}", "/usr/libexec")
      $0 = rep($0, "%{_sysconfdir}", "/etc"); $0 = rep($0, "%{_localstatedir}", "/var")
      $0 = rep($0, "%{selinuxtype}", "targeted")
      print
    }' <<<"$section"
}

# $1=spec $2=subpackage, empty for the main package: that package's %files lines as written.
spec_section() {
  awk -v h="%files${2:+ -n $2}" '
    $0 == h { on = 1; found = 1; next }
    on && /^%(package|description|prep|build|install|check|clean|pre|post|preun|postun|pretrans|posttrans|files|changelog|verifyscript|trigger[a-z]*|filetrigger[a-z]*|transfiletrigger[a-z]*)([ \t]|$)/ { on = 0 }
    on
    END { exit !found }' "$1"
}

# $1=spec $2=subpackage: a package that ships a file in /usr/libexec/maknae owns that directory.
libexec_dir_check() {
  local section pkg="${2:-maknae}"
  section="$(spec_section "$1" "$2")" || { echo "ERROR: the spec has no %files for $pkg" >&2; return 1; }
  if grep -q '^%{_libexecdir}/maknae/' <<<"$section" && ! grep -qx '%dir %{_libexecdir}/maknae' <<<"$section"; then
    echo "ERROR: package $pkg ships files in /usr/libexec/maknae without owning it (%dir %{_libexecdir}/maknae)" >&2
    return 1
  fi
  echo "dir check: $pkg owns /usr/libexec/maknae where it ships into it"
}

# $1=the package's shipped paths, one per line $2=its asset directory $3=its binary manifest
# $4=a subdirectory of $2 every file of which the package ships (a DEB's own assets) and $5=the
# payload root those paths are under, both optional. Each such file must match its source byte for
# byte; DEBIAN/control is compared with its stamped Version, Architecture and maknae pin set aside.
package_set_check() {
  local list="$1" assets="$2" manifest="$3" sub="${4:-}" root="${5:-}" pkg got want f p m n=0 dirs
  case "$assets" in
    */packaging/common) pkg=maknae ;;
    */packaging/launch) pkg=maknae-launch ;;
    *) echo "ERROR: package_set_check: no package owns $assets" >&2; return 1 ;;
  esac
  [ -s "$list" ] || { echo "ERROR: package $pkg: the shipped list $list is absent or empty" >&2; return 1; }
  if grep -q '%' "$list"; then
    echo "ERROR: package $pkg: an unexpanded macro in the shipped list: $(grep -m1 '%' "$list")" >&2; return 1
  fi
  want="$(awk '!/^[[:space:]]*(#|$)/ {print (NF == 2 ? $2 : "/usr/bin") "/" $1}' "$manifest" | sort)"
  dirs="$(awk '!/^[[:space:]]*(#|$)/ && NF == 2 {print $2} END {print "/usr/bin"}' "$manifest")"
  got="$(awk 'NR == FNR { d[$0]; next } { p = $0; sub(/\/[^\/]*$/, "", p); if (p in d) print }' <(printf '%s\n' "$dirs") "$list" | sort)"
  [ -n "$want" ] && [ "$got" = "$want" ] || {
    echo "ERROR: package $pkg: its binaries ($(echo $got)) are not exactly $manifest ($(echo $want))" >&2; return 1; }
  echo "set check: $pkg ships $(echo $got | wc -w | tr -d ' ') binary/binaries matching $manifest"
  want="$( { ls -1 "$assets" ${sub:+"$assets/$sub"}; [ ! -d "$assets/user" ] || ls -1 "$assets/user" | sed 's|^|user/|'; } \
    | awk '/\.(service|socket|path)$/' | sort)"
  got="$(sed -n -e 's|^/usr/lib/systemd/system/\([^/]*\)$|\1|p' -e 's|^/usr/lib/systemd/\(user/[^/]*\)$|\1|p' "$list" | sort)"
  [ -n "$want" ] && [ "$got" = "$want" ] || {
    echo "ERROR: package $pkg: its units ($(echo $got)) are not exactly those in $assets ($(echo $want))" >&2; return 1; }
  echo "set check: $pkg ships $(echo $got | wc -w | tr -d ' ') unit(s) matching $assets"
  [ -n "$sub" ] || return 0
  [ -d "$assets/$sub" ] || { echo "ERROR: package $pkg: $assets/$sub is not a directory" >&2; return 1; }
  [ -n "$root" ] && [ -d "$root" ] || { echo "ERROR: package $pkg: no payload root to compare $sub against" >&2; return 1; }
  for f in "$assets/$sub"/*; do
    [ -f "$f" ] || continue
    m=0
    while IFS= read -r p; do
      m=$((m + 1))
      if [ "$p" = /DEBIAN/control ]; then
        cmp -s <(stamp_neutral <"$f") <(stamp_neutral <"$root$p")
      else
        cmp -s "$f" "$root$p"
      fi || { echo "ERROR: package $pkg: $p is not $sub/${f##*/}" >&2; return 1; }
    done < <(awk -v b="${f##*/}" '{ k = split($0, q, "/"); if (q[k] == b) print }' "$list")
    [ "$m" -gt 0 ] || { echo "ERROR: package $pkg: $sub/${f##*/} is not in its payload" >&2; return 1; }
    n=$((n + 1))
  done
  [ "$n" -gt 0 ] || { echo "ERROR: package $pkg: $assets/$sub holds no file; nothing was checked" >&2; return 1; }
  echo "set check: $pkg ships all $n file(s) of $assets/$sub, each matching its source"
}

trust_fragment_check() {
  local bad
  [ -s "$1" ] || { echo "ERROR: trust fragment $1 is absent or empty" >&2; return 1; }
  bad="$(grep -nEv '^[[:space:]]*(#|$)|^/[^[:space:]]+ [0-9]+ [0-9a-f]{64}$' "$1")"
  [ -z "$bad" ] || { echo "ERROR: trust fragment $1 has a line that is not a comment or a <path> <size> <sha256> record: $bad" >&2; return 1; }
  echo "trust check: $1 holds only comments and records"
}

stamp_neutral() {
  sed -E -e 's/^Version:.*/Version: -/' -e 's/^Architecture:.*/Architecture: -/' -e 's/maknae \(= [^)]*\)/maknae (= -)/'
}
