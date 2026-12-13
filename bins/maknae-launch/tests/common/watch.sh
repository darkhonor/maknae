trap '' TERM INT HUP
read _
sleep 1
podman=$1 base=$2 n=$3
shift 3
names=""
while [ "$n" -gt 0 ]; do names="$names $1"; shift; n=$((n - 1)); done
for name in $names; do
  "$podman" "$@" rm --force --time=0 "$name" >/dev/null 2>&1
done
pause=$(cat "$base/xdg/libpod/tmp/pause.pid" 2>/dev/null)
"$podman" "$@" unshare /usr/bin/rm -rf -- "$base" >/dev/null 2>&1
[ -n "$pause" ] && [ "$(cat "/proc/$pause/comm" 2>/dev/null)" = catatonit ] && kill "$pause" 2>/dev/null
/usr/bin/rm -rf -- "$base"
