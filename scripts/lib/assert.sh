# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The integration suites' assertions, and what they say when one fails.
#
# Every suite had its own byte-identical copy of ok/bad/assert_eq/
# assert_contains, and all of them threw away what they would need to tell a
# race from a real break: the database's own words went to /dev/null, several
# readings were joined with '|' and compared as one string, and a failure named
# neither the section nor the line it came from. A nightly would report ten
# failures that could not be diagnosed without running it again with the
# evidence put back, at forty-five minutes a turn.
#
# Nothing here changes what an assertion asserts, or the first line it prints.
# It adds lines after that line, only when one fails.
#
# Source it after lib/brand.sh:
#   . "$(cd "$(dirname "$0")" && pwd)/lib/assert.sh"

PASS=${PASS:-0}
FAIL=${FAIL:-0}

# Two files, because nearly every assertion reads its value in a command
# substitution -- assert_eq "x" "$(pg pg-main 'SELECT …')" 1 -- and psql runs
# in that subshell. A variable it set would be gone before assert_eq was even
# called, so a file is the only thing that crosses back. The missing-command
# handler keeps its count the same way, and for the same reason.
ASSERT_ERRLOG="${ASSERT_ERRLOG:-$(mktemp -t fox-assert-err.XXXXXX)}"
ASSERT_FAILLOG="${ASSERT_FAILLOG:-$(mktemp -t fox-assert-fail.XXXXXX)}"
: > "$ASSERT_ERRLOG"
: > "$ASSERT_FAILLOG"
# $0 is the suite, not this file: a sourced file does not change it.
ASSERT_SCRIPT="${ASSERT_SCRIPT:-$0}"
ASSERT_DETAIL=""

# assert_site -> integration_test.sh:6779, section "11bq. cdc …", 02:58:11Z
#
# The line is walked out of the call stack rather than read from
# ${BASH_LINENO[0]}, because bad() is reached both directly and through
# assert_eq, so in the second case the suite's own line is one frame further
# up. BASH_LINENO[i] is where FUNCNAME[i] was called, so the answer is the
# frame below the first one that is not an assertion helper.
assert_site() {
  local i=1 line=""
  while [ "$i" -lt "${#FUNCNAME[@]}" ]; do
    case "${FUNCNAME[$i]}" in
      ok | bad | assert_eq | assert_contains | assert_site) ;;
      *)
        line="${BASH_LINENO[$((i - 1))]}"
        break
        ;;
    esac
    i=$((i + 1))
  done
  [ -n "$line" ] || return 0
  # The section is the nearest header above that line, read from the script
  # itself so no suite has to pass its section along by hand. Both spellings
  # the suites use: `echo "### 11bq. …"` and, in the realtime suite, a bare
  # `echo "4. …"`.
  local sec=""
  if [ -r "$ASSERT_SCRIPT" ]; then
    sec="$(awk -v n="$line" '
      NR > n { exit }
      /^[[:space:]]*echo "(###|[0-9]+[a-z]*\.)/ {
        s = $0
        sub(/^[[:space:]]*echo "/, "", s)
        sub(/"[[:space:]]*$/, "", s)
        sub(/^###[[:space:]]*/, "", s)
        gsub(/\\"/, "\"", s)
      }
      END { print s }' "$ASSERT_SCRIPT" 2>/dev/null)"
  fi
  # The clock, so a failure can be lined up against the engine's own log, which
  # CI keeps for exactly this and which is the only place a panic or a refused
  # connection is written down.
  printf '%s:%s%s, %s' "${ASSERT_SCRIPT##*/}" "$line" \
    "${sec:+, section \"$sec\"}" "$(date -u +%H:%M:%SZ)"
}

# assert_fields names the reading that was wrong.
#
# A great many assertions join several readings with '|' and compare the one
# string, so a failure read
#   (got '0|items:cdc:0/0/0/0|0|41|82', want '0|items:cdc:0/0/0/1|2|41|82')
# and whoever read it had to line the two up by eye to find which reading was
# the wrong one -- in a whole section that then looks like a single wrong value.
assert_fields() {
  local got="$1" want="$2"
  case "$want" in *'|'*) ;; *) return 0 ;; esac
  # read takes one line, so a value with a newline in it would be cut short and
  # counted wrong. Those are left alone.
  case "$got$want" in *"
"*) return 0 ;; esac
  local -a g=() w=()
  # The '|' appended to each keeps a trailing empty reading, which read would
  # otherwise drop: 'got' of '1|41|' is three readings, the last one empty, not
  # two.
  IFS='|' read -r -a g <<<"$got|"
  IFS='|' read -r -a w <<<"$want|"
  if [ "${#g[@]}" != "${#w[@]}" ]; then
    printf '        %s reading(s) joined by %s, wanted %s\n' "${#g[@]}" "'|'" "${#w[@]}"
    return 0
  fi
  local i=0
  while [ "$i" -lt "${#w[@]}" ]; do
    [ "${g[$i]}" = "${w[$i]}" ] ||
      printf '        reading %s of %s differs: got %s, want %s\n' \
        "$((i + 1))" "${#w[@]}" "'${g[$i]}'" "'${w[$i]}'"
    i=$((i + 1))
  done
}

ok() {
  echo "  PASS: $1"
  PASS=$((PASS + 1))
  # What the database said belongs to the assertion it happened under. Cleared
  # here so a failure is never shown an error that something else already
  # passed in spite of -- most of this suite's expected errors are provoked on
  # purpose.
  : > "$ASSERT_ERRLOG"
  ASSERT_DETAIL=""
}

bad() {
  local site said=""
  site="$(assert_site)"
  if [ -s "$ASSERT_ERRLOG" ]; then
    # NOTICE is the DO blocks talking; everything else is psql saying something
    # went wrong, which is what used to go to /dev/null.
    said="$(grep -v '^NOTICE:' "$ASSERT_ERRLOG" | tail -12)"
  fi
  # Built once and printed twice: here, and again in the replay at the end, so
  # the tail of the log CI shows is the whole diagnosis and not a list of names
  # to go and look up.
  local -a lines=("  FAIL: $1")
  # Spelled out rather than `[ -n … ] && …`, so a suite that one day runs under
  # `set -e` is not killed by a failure having nothing to add.
  if [ -n "$ASSERT_DETAIL" ]; then lines+=("$ASSERT_DETAIL"); fi
  if [ -n "$site" ]; then lines+=("        at $site"); fi
  if [ -n "$said" ]; then
    lines+=("        the database said, since the last assertion:")
    lines+=("$(echo "$said" | sed 's/^/          /')")
  fi
  printf '%s\n' "${lines[@]}"
  printf '%s\n' "${lines[@]}" >> "$ASSERT_FAILLOG"
  FAIL=$((FAIL + 1))
  : > "$ASSERT_ERRLOG"
  ASSERT_DETAIL=""
}

assert_eq() {
  if [ "$2" = "$3" ]; then
    ok "$1"
    return 0
  fi
  ASSERT_DETAIL="$(assert_fields "$2" "$3")"
  bad "$1 (got '$2', want '$3')"
}

assert_contains() {
  case "$2" in
    *"$3"*) ok "$1" ;;
    *) bad "$1 (got '$2', want something containing '$3')" ;;
  esac
}

# assert_note puts a line of a suite's own evidence under the next failure,
# for a command whose output it already keeps.
assert_note() { printf '%s\n' "$*" >> "$ASSERT_ERRLOG"; }

# assert_replay prints every failure again, together, at the end. A suite's log
# is tens of thousands of lines and its failures are scattered through all of
# it; CI shows the tail. Run it before the counts.
assert_replay() {
  [ -s "$ASSERT_FAILLOG" ] || return 0
  echo
  echo "---- every failure of this run, in order ----"
  cat "$ASSERT_FAILLOG"
  echo "--------------------------------------------"
}

assert_cleanup() { rm -f "$ASSERT_ERRLOG" "$ASSERT_FAILLOG"; }
