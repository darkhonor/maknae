#!/usr/bin/env bash
# The launch package's polkit rule (#809), evaluated under node with stub polkit, action and
# subject objects: a member of maknae may start only maknae-launch@<own uid>.service, every
# other verb on the template is NO, and everything else falls through.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../../.." && pwd)"
here="$repo/ci/gates/tests/polkit-launch"
rules="$repo/packaging/launch/50-maknae-launch.rules"
command -v node >/dev/null 2>&1 || { echo "FAIL: polkit-launch: node is required to evaluate the rule"; exit 1; }
scratch="$(mktemp -d "${TMPDIR:-/tmp}/maknae-polkit-launch.XXXXXXXX")"
trap 'rm -rf -- "${scratch:?}"' EXIT INT TERM

out="$(node "$here/harness.js" "$rules")" || { printf '%s\n' "$out"; echo "FAIL: polkit-launch: the shipped rule failed a case"; exit 1; }
printf '%s\n' "$out"
cases="$(printf '%s\n' "$out" | grep -c '^fixture-ok: ')"
[ "$cases" -ge 19 ] || { echo "FAIL: polkit-launch: only $cases cases ran"; exit 1; }

mutant() { # $1=label $2=sed expression applied to the rule $3=the case its failure must name
  local out
  sed "$2" "$rules" >"$scratch/m.rules"
  cmp -s "$scratch/m.rules" "$rules" && { echo "FAIL: polkit-launch: mutant $1 changed nothing"; exit 1; }
  out="$(node "$here/harness.js" "$scratch/m.rules" || :)"
  printf '%s\n' "$out" | grep -q "^FIXTURE-FAIL: $3 ->" \
    && echo "mutant-ok: $1 fails '$3'" \
    || { echo "FAIL: polkit-launch: mutant $1 did not fail '$3'"; printf '%s\n' "$out"; exit 1; }
  muts=$((muts+1))
}
muts=0
mutant wrong-action 's/"org.freedesktop.systemd1.manage-units"/"org.freedesktop.systemd1.reload-daemon"/' 'own uid start is YES'
mutant any-action 's/if (action.id !== "org.freedesktop.systemd1.manage-units")/if (false)/' 'another action is NOT_HANDLED'
mutant prefix-without-at 's/indexOf("maknae-launch@")/indexOf("maknae-launch")/' 'maknae-launch-runtime@ is NOT_HANDLED'
mutant every-verb 's/if (action.lookup("verb") !== "start")/if (false)/' 'own uid stop is NO'
mutant verb-falls-through 's/if (action.lookup("verb") !== "start") {/if (action.lookup("verb") !== "start") { return polkit.Result.NOT_HANDLED;/' 'own uid kill is NO'
mutant no-trim 's/\.trim()//' 'own uid start is YES'
mutant no-end-of-options 's/"-u", "--", subject.user/"-u", subject.user/' 'own uid start is YES'
mutant throw-falls-through '/} catch (e) {/{n;s/polkit.Result.NO/polkit.Result.NOT_HANDLED/;}' 'an id lookup that throws is NO'
mutant any-uid 's/if (unit !== "maknae-launch@" + uid + ".service")/if (false)/' "another uid's start is NO"
mutant prefix-uid 's/if (unit !== "maknae-launch@" + uid + ".service")/if (unit.indexOf("maknae-launch@" + uid) !== 0)/' 'a uid that begins with the own uid is NO'
mutant no-group 's/if (subject.isInGroup("maknae"))/if (true)/' "a non-member's own start is NOT_HANDLED"
mutant non-member-no 's/^    return polkit.Result.NOT_HANDLED;$/    return polkit.Result.NO;/' "a non-member's own start is NOT_HANDLED"

echo "PASS: polkit-launch: $cases cases, and $muts mutants each fail their own case"
