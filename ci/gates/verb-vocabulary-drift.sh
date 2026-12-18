#!/usr/bin/env bash
# Exact-inventory gate over the action vocabulary (#67, spec R7).
#
# Six closed vocabularies must each match the manifest exactly, BOTH
# directions: a term with no manifest entry fails, and a manifest entry with no
# term fails. The gate asserts a DECISION WAS RECORDED for every term — it never
# asserts a grant exists; "not-granted" is a valid and usually correct entry.
set -euo pipefail
cd "$(dirname "$0")/../.."

HANDLER=crates/maknae-kernel/src/handler.rs
AUTHZ=crates/maknae-config/src/authz.rs
DECIDE=crates/maknae-authz-basic/src/decide.rs
MANIFEST=ci/gates/verb-manifest.txt

# $DECIDE joins this loop, not just the input list: without the existence
# check a missing file makes awk abort under `set -euo pipefail` with exit 2
# and no FAIL line, which expect_reject reports as "crash, not a rejection".
for f in "$HANDLER" "$AUTHZ" "$DECIDE" "$MANIFEST"; do
  [ -f "$f" ] || { echo "FAIL: missing $f"; exit 1; }
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/maknae-verb-vocabulary-drift.XXXXXXXX"); trap 'rm -rf "$tmp"' EXIT

# 1. action strings — the arms of verb_to_action
awk '/^pub fn verb_to_action/{f=1} f && /=> "/{ if (match($0, /"[a-z0-9_.]+"/)) { s=substr($0,RSTART+1,RLENGTH-2); print "action\t" s } } f && /^}/{f=0}' \
  "$HANDLER" | sort -u > "$tmp/code"

# 2. kernel actions — the KERNEL_ACTIONS constant
awk '/^pub const KERNEL_ACTIONS/{ while (match($0, /"[a-z0-9_.]+"/)) { print "kernel-action\t" substr($0,RSTART+1,RLENGTH-2); $0=substr($0,RSTART+RLENGTH) } }' \
  "$HANDLER" | sort -u >> "$tmp/code"

# 3. grammar capabilities — the arms of parse_pattern
awk '/fn parse_pattern/{f=1} f && /^        "[A-Z]/{ if (match($0, /"[A-Za-z]+"/)) { s=substr($0,RSTART+1,RLENGTH-2); print "capability\t" s } } f && /^}/{f=0}' \
  "$AUTHZ" | sort -u >> "$tmp/code"

# 4. grantable action terms — the GRANTABLE_ACTIONS constant (#162)
#
# The anchor ESCAPES the parens: awk is ERE, so an unescaped `(crate)` is a
# group and would match `pubcrate`, never the real constant. Unanchored
# `/GRANTABLE_ACTIONS/` is also wrong — it picks up the const-pin's own
# `admin.whoami` literal and inventories a term that is deliberately NOT
# grantable. The constant carries #[rustfmt::skip] and is declared on one
# line because this reads terms only off the matched line.
awk '/^pub\(crate\) const GRANTABLE_ACTIONS/{ while (match($0, /"[a-z0-9_.]+"/)) { print "grantable\t" substr($0,RSTART+1,RLENGTH-2); $0=substr($0,RSTART+RLENGTH) } }' \
  "$DECIDE" | sort -u >> "$tmp/code"

# 5. the action vocabulary — the ACTION_VOCABULARY constant (#608), one line like
# GRANTABLE_ACTIONS. Zero rows fails: a reflowed constant must not read as empty.
awk '/^pub\(crate\) const ACTION_VOCABULARY/{ while (match($0, /"[a-z0-9_.]+"/)) { print "action-vocab\t" substr($0,RSTART+1,RLENGTH-2); $0=substr($0,RSTART+RLENGTH) } }' \
  "$DECIDE" | sort -u > "$tmp/vocab"
if [ ! -s "$tmp/vocab" ]; then
  echo "FAIL: no ACTION_VOCABULARY terms read from $DECIDE (want one line: pub(crate) const ACTION_VOCABULARY ...)"
  exit 1
fi
cat "$tmp/vocab" >> "$tmp/code"

# 6. channel actions — the CHANNEL_ACTIONS constant (#566): decided on a channel of their own,
# never for a Verb. One line, and zero rows fails, as for the vocabulary.
awk '/^pub const CHANNEL_ACTIONS/{ while (match($0, /"[a-z0-9_.]+"/)) { print "channel-action\t" substr($0,RSTART+1,RLENGTH-2); $0=substr($0,RSTART+RLENGTH) } }' \
  "$HANDLER" | sort -u > "$tmp/channel"
if [ ! -s "$tmp/channel" ]; then
  echo "FAIL: no CHANNEL_ACTIONS terms read from $HANDLER (want one line: pub const CHANNEL_ACTIONS ...)"
  exit 1
fi
cat "$tmp/channel" >> "$tmp/code"

sort -u "$tmp/code" -o "$tmp/code"
grep -v '^#' "$MANIFEST" | grep -v '^[[:space:]]*$' | cut -f1,2 | sort -u > "$tmp/manifest"

if ! diff -u "$tmp/manifest" "$tmp/code" > "$tmp/diff"; then
  echo "FAIL: the action vocabulary and ci/gates/verb-manifest.txt disagree."
  echo "  '-' = in the manifest, not in the code (stale entry: a retired term)"
  echo "  '+' = in the code, not in the manifest (a term with NO recorded disposition)"
  echo "  Every term needs an entry. 'not-granted' is a valid disposition — the"
  echo "  gate requires a DECISION, not a grant."
  sed -n '3,$p' "$tmp/diff"
  exit 1
fi

# grantable MUST be a subset of `action` (#162). A grantable term with no Verb
# variant behind it is a grant an operator can write, that validates, that boots
# -- and that decides nothing, because no request ever carries that action. The
# manifest exactness above does NOT catch it: both kinds would simply carry
# their own rows and agree with the code.
awk -F'\t' '$1=="grantable"{print $2}' "$tmp/code" | sort -u > "$tmp/grantable"
awk -F'\t' '$1=="action"{print $2}' "$tmp/code" | sort -u > "$tmp/actions"
if [ -s "$tmp/grantable" ] && ! orphans=$(comm -23 "$tmp/grantable" "$tmp/actions") || [ -n "${orphans:-}" ]; then
  echo "FAIL: grantable term(s) with no matching action term:"
  printf '  %s\n' $orphans
  echo "  A grantable term must name a real action, or an operator can grant"
  echo "  something no request will ever carry."
  exit 1
fi

# --- #181: the RECORD is checkable, not just present. Both checks run LAST,
# deliberately: the inventory diff and the subset check above fire first, so
# their negative-control fixtures keep their short rationales and reject for
# their OWN reasons. Order is load-bearing — moving these earlier makes five
# probes reject on clause text instead of the checks they exist to prove.

# ARITY first: exactly four non-empty TAB-separated fields per data row. New
# coverage in itself — before this, a row with no disposition and no rationale
# passed green (`cut -f1,2` never read fields 3-4) — and it rules out
# tab-bearing rationales by construction, which the clause table relies on.
bad_arity=$(awk -F'	' '!/^#/ && NF && !(NF==4 && $1!="" && $2!="" && $3!="" && $4!="")' "$MANIFEST")
if [ -n "$bad_arity" ]; then
  echo "FAIL: manifest row(s) without exactly four non-empty fields:"
  printf '%s
' "$bad_arity" | sed 's/^/  /'
  echo "  kind<TAB>name<TAB>disposition<TAB>rationale — a row missing its"
  echo "  disposition or rationale is not a recorded decision."
  exit 1
fi

# Then the (kind, disposition) → clause table. `index()` CONTAINMENT, never
# regex (two clauses carry parens — an ERE false-accepts `a(b)` against `ab`)
# and never field-equality (the true rows carry the clause inside longer
# text). An UNRECOGNIZED pair FAILS — fail-closed includes this gate: a row
# `action<TAB>x<TAB>pending<TAB>...` matching no rule must never pass by
# falling off the table (#181; the rationale-accuracy defect this closes was
# 51 rows asserting behaviour that does not occur).
bad_clause=$(awk -F'	' '
  BEGIN {
    clause["action|granted"]            = "shipped;"
    clause["capability|granted"]        = "grammar capability"
    clause["capability|not-granted"]    = "grammar capability; no shipped allow"
    clause["action|not-granted"]        = "answers Unauthorized like every refusal"
    clause["kernel-action|not-granted"] = "no Verb variant"
    clause["action|not-granted-but-grantable"]  = "Ungranted by default; operator MAY grant per-role"
    clause["grantable|grantable-not-granted"]   = "operator MAY grant per-role via `roles:`"
    clause["action|granted-in-shipped-file"]      = "granted to admin by the shipped authz.yaml; an install'\''s own authz.yaml decides"
    clause["grantable|grantable-shipped-granted"] = "operator MAY grant per-role via `roles:`; the shipped authz.yaml grants it to admin"
    clause["grantable|grantable-shipped-granted-admin-and-user"] = "operator MAY grant per-role via roles:; the shipped authz.yaml grants it to admin and user"
    clause["action-vocab|subject-limitable"]      = "a `subjects:` actions list may limit it; it never grants"
    clause["channel-action|grant-action"]         = "decided on its own channel, never for a Verb; permitted only on the role'\''s grant of the action the proxy grant was minted for"
    clause["channel-action|launch-grant"]         = "decided on its own channel, never for a Verb; permitted only on the role'\''s tool.invoke grant, for a report bound to a launch the kernel signed"
  }
  /^#/ || !NF { next }
  {
    key = $1 "|" $3
    if (!(key in clause)) { print "unrecognized (kind, disposition): " $0; next }
    if (index($4, clause[key]) == 0) { print "rationale lacks its clause (" clause[key] "): " $0 }
  }
' "$MANIFEST")
if [ -n "$bad_clause" ]; then
  echo "FAIL: manifest disposition/rationale disagreement(s):"
  printf '%s
' "$bad_clause" | sed 's/^/  /'
  echo "  Each (kind, disposition) pair requires its clause in the rationale,"
  echo "  so the record cannot assert behaviour that does not occur (#181)."
  exit 1
fi

# The shipped grants (#490): the terms the shipped authz.yaml grants must be
# exactly the manifest's shipped-file dispositions, both directions. Only
# `roles.admin.allow` may carry them, and `roles.user.allow` exactly the terms
# whose grantable row is `grantable-shipped-granted-admin-and-user` (#609).
SHIPPED_AUTHZ=packaging/common/authz.yaml
[ -f "$SHIPPED_AUTHZ" ] || { echo "FAIL: missing $SHIPPED_AUTHZ"; exit 1; }
other_roles_key=$(grep -nEv '^[[:space:]]*(#.*)?$' "$SHIPPED_AUTHZ" | grep -Ev '^[0-9]+:roles:' \
  | grep -E "[\"']roles[\"'][[:space:]]*:|\\?[[:space:]]*[\"']?roles([^a-z_.]|$)|(^[0-9]+:|[^a-z_.\"'])roles[[:space:]]+:|^[0-9]+:[[:space:]]*\\{" || true)
if [ -n "$other_roles_key" ]; then
  echo "FAIL: $SHIPPED_AUTHZ spells the roles key in a form this gate cannot read; write it as a bare roles: block:"
  printf '%s\n' "$other_roles_key" | sed 's/^/  /'; exit 1
fi
roles_block() { awk '/^roles:/{r=1; print; next} r && /^[^ #]/{r=0} r' "$SHIPPED_AUTHZ"; }
if roles_block | grep -Eq '^roles:[[:space:]]*[^[:space:]#]|(allow|deny):[[:space:]]*\['; then
  echo "FAIL: $SHIPPED_AUTHZ writes a roles list inline; write one term per line"; exit 1
fi
unparsed=$(roles_block | grep -Ev '^roles:[[:space:]]*$|^[[:space:]]*(#.*)?$|^  [a-z_]+:[[:space:]]*$|^    (allow|deny):[[:space:]]*$|^      - "[a-z0-9_.]+"[[:space:]]*$' || true)
if [ -n "$unparsed" ]; then
  echo "FAIL: $SHIPPED_AUTHZ has a roles line this gate cannot read:"; printf '%s\n' "$unparsed" | sed 's/^/  /'; exit 1
fi
roles_block | awk '
     /^  [a-z_]+:/{ role=$1; sub(/:$/, "", role) }
     /^    [a-z_]+:/{ list=$1; sub(/:$/, "", list) }
     /^      - "/{ if (match($0, /"[a-z0-9_.]+"/)) print role "\t" list "\t" substr($0, RSTART+1, RLENGTH-2) }' \
  | sort -u > "$tmp/shipped"
grep -v '^#' "$MANIFEST" | awk -F'\t' '$1 == "grantable" && $3 == "grantable-shipped-granted-admin-and-user" { print $2 }' | sort -u > "$tmp/m_user"
bad_role=$(awk -F'\t' 'FILENAME == ARGV[1] { user[$1] = 1; next }
  !($2 == "allow" && ($1 == "admin" || ($1 == "user" && ($3 in user))))' "$tmp/m_user" "$tmp/shipped")
if [ -n "$bad_role" ]; then
  echo "FAIL: $SHIPPED_AUTHZ may grant only roles.admin.allow, and roles.user.allow only a term whose grantable row is grantable-shipped-granted-admin-and-user:"
  printf '%s\n' "$bad_role" | sed 's/^/  /'; exit 1
fi
one_sided=$(while IFS= read -r term; do
  for role in admin user; do
    grep -qxF "$role	allow	$term" "$tmp/shipped" || printf '%s\t%s\n' "$role" "$term"
  done
done < "$tmp/m_user")
if [ -n "$one_sided" ]; then
  echo "FAIL: $SHIPPED_AUTHZ must grant each grantable-shipped-granted-admin-and-user term to both admin and user; missing:"
  printf '%s\n' "$one_sided" | sed 's/^/  /'; exit 1
fi
cut -f3 "$tmp/shipped" | sort -u > "$tmp/shipped_terms"
grep -v '^#' "$MANIFEST" | awk -F'\t' '$1 == "action" && $3 == "granted-in-shipped-file" { print $2 }' | sort -u > "$tmp/m_action"
grep -v '^#' "$MANIFEST" | awk -F'\t' '$1 == "grantable" && ($3 == "grantable-shipped-granted" || $3 == "grantable-shipped-granted-admin-and-user") { print $2 }' | sort -u > "$tmp/m_grantable"
for m in m_action m_grantable; do
  if ! diff -u "$tmp/$m" "$tmp/shipped_terms" > "$tmp/d_$m"; then
    echo "FAIL: the shipped authz.yaml grants and the manifest's shipped-file dispositions disagree ($m):"; sed -n '3,$p' "$tmp/d_$m" | sed 's/^/  /'; exit 1
  fi
done

echo "verb-vocabulary-drift: $(wc -l < "$tmp/code" | tr -d ' ') terms, manifest exact, $(wc -l < "$tmp/shipped_terms" | tr -d ' ') shipped grants"
