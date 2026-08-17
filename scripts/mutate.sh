#!/usr/bin/env bash
#
# mutate.sh — deliberately break the source one edit at a time and check that
# the test suite notices.
#
# A passing test suite only proves the tests agree with the code as written.
# It does not prove the tests would object if the code were wrong. This does:
# every mutation in mutations.txt is a bug a reviewer could plausibly ship, and
# a mutation that survives is a hole in the tests, never a hint to change the
# code.
#
#   ./scripts/mutate.sh                 # run every mutation
#   ./scripts/mutate.sh policy          # only mutations whose file or
#                                       # description matches "policy"
#
# Exits non-zero if anything survived, failed to apply, or failed to build, so
# it can gate a commit.
#
# The harness checks itself before it checks anything else — see "controls"
# below. A mutation tool that silently reports a false survivor is worse than
# no tool, because it sends you writing tests for holes that do not exist.

set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

MUTATIONS="scripts/mutations.txt"
FILTER="${1:-}"

# -count=1 defeats the test result cache. Without it a mutated package can
# resolve to a cached PASS from an earlier run and read as a survivor. This is
# the one mechanism that can silently turn a failing test green, so it is not
# optional.
GOTEST=(go test -count=1 ./...)

BACKUP_DIR="$(mktemp -d)"
declare -A BACKUP_OF=()

restore_all() {
	local f
	for f in "${!BACKUP_OF[@]}"; do
		cp "${BACKUP_OF[$f]}" "$f"
	done
}

# Every exit path lands here, including Ctrl-C and a failure mid-run, so the
# working tree is never left holding a deliberate bug. This trap is the single
# most important line in the file.
cleanup() {
	restore_all
	rm -rf "$BACKUP_DIR"
}
trap cleanup EXIT INT TERM

back_up() {
	local f=$1
	[[ -n "${BACKUP_OF[$f]:-}" ]] && return 0
	if [[ ! -f $f ]]; then
		echo "mutations.txt names a file that does not exist: $f" >&2
		return 1
	fi
	local dest="$BACKUP_DIR/${f//\//_}"
	cp "$f" "$dest"
	BACKUP_OF[$f]=$dest
}

trim() {
	local v=$1
	v="${v#"${v%%[![:space:]]*}"}"
	printf '%s' "${v%"${v##*[![:space:]]}"}"
}

# Apply one mutation and report what happened.
#   0 = killed (tests caught it)      1 = survived (tests did not)
#   2 = unusable (no-op, or does not compile — not a test result either way)
run_mutation() {
	local file=$1 expr=$2

	back_up "$file" || return 2
	restore_all
	sed -i "$expr" "$file"

	# A sed expression that matched nothing leaves the file untouched. The
	# tests then pass, and without this check the run would report a survivor
	# and send you hunting for a gap that does not exist. Silent no-ops are a
	# main way a mutation harness lies to you.
	if cmp -s "${BACKUP_OF[$file]}" "$file"; then
		LAST_REASON="expression matched nothing in $file"
		return 2
	fi

	# A mutant that does not compile is not a test result. Counting it as
	# killed would be false credit — the compiler caught it, not your tests.
	if ! go build ./... >/dev/null 2>&1; then
		LAST_REASON="mutant does not compile"
		return 2
	fi

	if "${GOTEST[@]}" >/dev/null 2>&1; then
		return 1
	fi
	return 0
}

# ---- baseline ----
#
# If the suite is red before we touch anything, every mutation would "die" for
# reasons that have nothing to do with the mutation, and the run would report
# total success while proving nothing.
echo "baseline: building and testing unmutated tree"
if ! go build ./... 2>&1 | sed 's/^/  /'; then
	echo "baseline build FAILED — fix that first" >&2
	exit 1
fi
if ! "${GOTEST[@]}" >/dev/null 2>&1; then
	echo "baseline tests FAILED — fix that first, a red suite proves nothing" >&2
	"${GOTEST[@]}" 2>&1 | sed 's/^/  /' >&2
	exit 1
fi
echo "baseline green"

# ---- controls ----
#
# Two mutations whose outcome is known in advance, proving the harness can tell
# the two answers apart before its real answers are trusted.
#
#   positive: panic in a constructor every test calls. MUST be killed.
#             If it survives, the harness is not running the tests it thinks
#             it is, and every "killed" in the report below is meaningless.
#   negative: a comment. MUST survive. If it is reported killed, the harness
#             is finding failures that the mutation did not cause.
CONTROL_FILE="internal/domain/request.go"
echo "controls: checking the harness can tell killed from survived"

run_mutation "$CONTROL_FILE" '/^func New(/a\\tpanic("mutation canary")'
case $? in
0) echo "  positive control killed (correct)" ;;
1)
	echo "  positive control SURVIVED — harness is broken, results below would be meaningless" >&2
	exit 1
	;;
*)
	echo "  positive control unusable: ${LAST_REASON:-unknown} — harness is broken" >&2
	exit 1
	;;
esac

run_mutation "$CONTROL_FILE" '/^func New(/a\\t// mutation canary'
case $? in
1) echo "  negative control survived (correct)" ;;
0)
	echo "  negative control KILLED — the suite fails for reasons unrelated to the mutation" >&2
	exit 1
	;;
*)
	echo "  negative control unusable: ${LAST_REASON:-unknown} — harness is broken" >&2
	exit 1
	;;
esac
echo

# ---- the real run ----

killed=0
survived=0
broken=0
declare -a SURVIVORS=()

while IFS= read -r line || [[ -n $line ]]; do
	[[ -z ${line//[[:space:]]/} ]] && continue
	[[ $(trim "$line") == \#* ]] && continue

	# Fields are separated by "::" so that sed expressions are free to use
	# "/" and "|" as their own delimiters.
	file=$(trim "${line%%::*}")
	rest=${line#*::}
	expr=$(trim "${rest%%::*}")
	desc=$(trim "${rest#*::}")

	if [[ -z $file || -z $expr || -z $desc ]]; then
		echo "malformed line (want file::sed::description): $line" >&2
		exit 1
	fi
	if [[ -n $FILTER && $file != *"$FILTER"* && $desc != *"$FILTER"* ]]; then
		continue
	fi

	LAST_REASON=""
	run_mutation "$file" "$expr"
	case $? in
	0)
		echo "killed    $desc"
		killed=$((killed + 1))
		;;
	1)
		echo "SURVIVED  $desc"
		survived=$((survived + 1))
		SURVIVORS+=("$desc")
		;;
	*)
		echo "UNUSABLE  $desc"
		echo "          ${LAST_REASON:-unknown}: $expr"
		broken=$((broken + 1))
		;;
	esac
done <"$MUTATIONS"

restore_all

echo
echo "killed $killed  survived $survived  unusable $broken"

if ((survived > 0)); then
	echo
	echo "These bugs can be introduced without any test objecting:"
	for s in "${SURVIVORS[@]}"; do echo "  - $s"; done
fi

(((survived + broken) == 0))
