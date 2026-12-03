#!/usr/bin/env bash
# Runs the sensor's embedded Zeek scripts in a Zeek Docker image against the records package's
# synthetic capture and compares the JSON logs with the golden fixtures, so a Zeek release that
# rejects a script or changes a field fails CI before a customer upgrades (B1CF-2335).
#
# Fails on a non-zero Zeek exit, on any Zeek stderr output, or on a record that differs from the
# golden log in any golden field. Fields a newer Zeek adds are ignored. Needs docker and jq.
#   bash scripts/check-zeek-scripts.sh zeek/zeek:9.0.2
#   bash scripts/check-zeek-scripts.sh --self-test    # proves the comparison catches a change
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
golden="$root/internal/records/testdata/json"
logs=(conn.log dns.log dhcp.log ja3_ja4.log ja4s.log)

# compare <golden> <actual>: prints up to 5 differences, nothing when every golden record's
# golden fields match the actual record at the same position.
compare() {
  jq -nr --slurpfile g "$1" --slurpfile a "$2" '
    if ($g | length) != ($a | length) then
      "record count: golden \($g | length), got \($a | length)"
    else
      [range(0; $g | length) as $i | $g[$i] | to_entries[]
        | select($a[$i][.key] != .value)
        | "record \($i + 1) field \(.key): golden \(.value | tojson), got \($a[$i][.key] | tojson)"]
      | .[0:5][]
    end'
}

# check_logs <dir>: compares every log in dir with its golden copy; returns 1 on any mismatch.
check_logs() {
  local failed=0 log diff
  for log in "${logs[@]}"; do
    if [ ! -f "$1/$log" ]; then
      echo "FAIL $log: not written"
      failed=1
      continue
    fi
    diff="$(compare "$golden/$log" "$1/$log")"
    if [ -n "$diff" ]; then
      echo "FAIL $log:"
      echo "$diff" | sed 's/^/  /'
      failed=1
    else
      echo "ok   $log"
    fi
  done
  return "$failed"
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [ "${1:-}" = "--self-test" ]; then
  cp "$golden"/*.log "$work/"
  # Change one value in one log; the check must name that log and only that log.
  jq -c 'if .query == "example.com" then .query = "changed.example" else . end' \
    "$golden/dns.log" > "$work/dns.log"
  if out="$(check_logs "$work")"; then
    echo "$out"
    echo "self-test FAILED: a changed dns.log value was not caught"
    exit 1
  fi
  echo "$out"
  if ! grep -q '^FAIL dns.log:' <<<"$out" || [ "$(grep -c '^FAIL' <<<"$out")" -ne 1 ]; then
    echo "self-test FAILED: expected exactly one mismatch, in dns.log"
    exit 1
  fi
  echo "self-test passed: the changed dns.log value was caught"
  exit 0
fi

image="${1:?usage: check-zeek-scripts.sh <zeek-image> | --self-test}"
scripts=/src/internal/processor/common/zeekscripts
echo "Zeek image: $image ($(docker run --rm "$image" zeek --version))"

set +e
docker run --rm -u "$(id -u):$(id -g)" -v "$root:/src:ro" -v "$work:/out" -w /out "$image" \
  zeek -D -C -r /src/internal/records/testdata/synthetic.pcap \
  "$scripts/dhcp-fingerprint.zeek" "$scripts/ja3-ja4-fingerprinting.zeek" \
  LogAscii::use_json=T 2>"$work/zeek.stderr"
status=$?
set -e

if [ "$status" -ne 0 ] || [ -s "$work/zeek.stderr" ]; then
  echo "FAIL zeek exited $status with stderr:"
  sed 's/^/  /' "$work/zeek.stderr"
  exit 1
fi

check_logs "$work"
echo "all logs match the golden fixtures"
