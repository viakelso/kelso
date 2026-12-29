#!/usr/bin/env bash
# The step durations make check prints at its end.
#
#   scripts/checktimes.sh run <lane> <step> <command...>   runs the command; with CHECK_TIMES set, appends
#                                                          "<lane> <step> <ms> <ok|FAIL>" to that file
#   scripts/checktimes.sh report <file> <start-ms>         prints the table: every step that ran, in the order it
#                                                          finished, each lane's sum and the wall time since start
#
# Lines are appended with one short write each, so the parallel lanes share the file.
set -uo pipefail

now() { date +%s%3N; }

fmt() {
	local ms=$1 s
	s=$((ms / 1000))
	if [ "$s" -ge 60 ]; then
		printf '%dm%02ds' $((s / 60)) $((s % 60))
	else
		printf '%d.%ds' "$s" $(((ms % 1000) / 100))
	fi
}

case ${1:-} in
run)
	lane=$2 step=$3
	shift 3
	if [ -z "${CHECK_TIMES:-}" ]; then exec "$@"; fi
	t0=$(now)
	"$@"
	rc=$?
	status=ok
	if [ "$rc" -ne 0 ]; then status=FAIL; fi
	printf '%s\t%s\t%d\t%s\n' "$lane" "$step" $(($(now) - t0)) "$status" >>"$CHECK_TIMES"
	exit "$rc"
	;;
report)
	file=$2 start=$3
	[ -f "$file" ] || exit 0
	declare -A skipped=() sum=()
	lanes=()
	while IFS=$'\t' read -r lane step ms status; do
		if [ "$lane" = skip ]; then skipped[$step]=1; fi
	done <"$file"
	echo
	echo "make check: step durations"
	while IFS=$'\t' read -r lane step ms status; do
		[ "$lane" = skip ] && continue
		note=
		if [ -n "${skipped[$step]:-}" ]; then note=" (skipped: inputs unchanged)"; fi
		if [ "$status" != ok ]; then note=" $status"; fi
		printf '  %-8s %-28s %9s%s\n' "$lane" "$step" "$(fmt "$ms")" "$note"
		if [ -z "${sum[$lane]:-}" ]; then lanes+=("$lane"); fi
		sum[$lane]=$((${sum[$lane]:-0} + ms))
	done <"$file"
	line=
	for l in "${lanes[@]}"; do line+="  $l $(fmt "${sum[$l]}")"; done
	echo "  by lane:$line"
	echo "  total    $(fmt $(($(now) - start)))"
	;;
*)
	echo "usage: checktimes.sh run <lane> <step> <command...> | report <file> <start-ms>" >&2
	exit 2
	;;
esac
