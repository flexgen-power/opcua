#!/usr/bin/env bash
# Runs the asyncua interop check against a server built from this checkout.
# Usage: tests/interop/asyncua/run.sh
# Environment: BASE_PORT (default 48400), PYTHON (default python3).
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
base_port="${BASE_PORT:-48400}"
python="${PYTHON:-python3}"
work="$(mktemp -d)"
pids=()
cleanup() {
	# Expanded this way because bash before 4.4 treats an empty array as unset.
	for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null; done
	rm -rf "$work"
}
trap cleanup EXIT

"$python" -m venv "$work/venv" || exit 2
"$work/venv/bin/pip" install -q -r "$here/requirements.txt" || exit 2
(cd "$root" && go build -o "$work/server" ./tests/interop/asyncua/server) || exit 2

# start <name> <port> [server flags...]
start() {
	local name="$1" port="$2"
	shift 2
	"$work/server" -port "$port" "$@" >"$work/$name.log" 2>&1 &
	pids+=("$!")
	for _ in $(seq 1 50); do
		grep -q READY "$work/$name.log" && return 0
		sleep 0.2
	done
	echo "server '$name' did not start:" >&2
	tail -5 "$work/$name.log" >&2
	exit 2
}
ns() { grep -o 'READY ns=[0-9]*' "$work/$1.log" | cut -d= -f2; }

start encrypt "$base_port"
start sign "$((base_port + 1))" -mode Sign
start chain "$((base_port + 2))" -chain
start insecure "$((base_port + 3))" -allow-insecure

out="$work/results.txt"
client_log="$work/client-stderr.log"
: >"$out"
: >"$client_log"
expected=0
client_died=0
# run <label> <server name> <port> <mode> <case>...
# Each case prints one RESULT line. The cases asked for are counted, so that a
# client that stops early, or never starts, is not mistaken for a pass.
run() {
	local label="$1" name="$2" port="$3" mode="$4"
	shift 4
	expected=$((expected + $#))
	echo "== $label" | tee -a "$out"
	echo "== $label" >>"$client_log"
	"$work/venv/bin/python" "$here/client.py" "opc.tcp://localhost:$port" "$(ns "$name")" "$mode" "$@" 2>>"$client_log" |
		grep --line-buffered '^RESULT' | tee -a "$out"
	# The client exits 1 when a case failed, which its RESULT line already
	# says. Any other status means it did not get through its cases.
	local rc="${PIPESTATUS[0]}"
	if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
		client_died=1
		echo "the client exited with status $rc" | tee -a "$client_log"
	fi
}

run "SignAndEncrypt" encrypt "$base_port" SignAndEncrypt basic wrong_password anonymous renewal_idle renewal
run "Sign" sign "$((base_port + 1))" Sign basic wrong_password renewal
run "Server certificate is a chain" chain "$((base_port + 2))" SignAndEncrypt basic wrong_password
run "None endpoint enabled beside the secured one" insecure "$((base_port + 3))" SignAndEncrypt none basic

passed="$(grep -c ': PASS' "$out")"
failed="$(grep -c ': FAIL' "$out")"
echo
echo "passed: $passed  failed: $failed  expected: $expected"
status=0
if [ "$failed" -ne 0 ]; then
	status=1
fi
if [ "$client_died" -ne 0 ] || [ $((passed + failed)) -ne "$expected" ]; then
	echo "only $((passed + failed)) of $expected cases reported a result" >&2
	status=1
fi
if [ "$status" -ne 0 ]; then
	# The logs are in a directory that is removed on exit, so show them now.
	echo
	echo "---- client stderr"
	tail -n 60 "$client_log"
	for log in "$work"/*.log; do
		[ "$log" = "$client_log" ] && continue
		echo "---- server log: $(basename "$log" .log)"
		# Without the lines every start-up prints, which would push an
		# early case's lines out of what is shown.
		grep -v 'Duplicate reference type' "$log" | tail -n 80
	done
fi
exit "$status"
