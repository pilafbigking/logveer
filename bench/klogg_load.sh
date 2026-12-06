#!/bin/bash
# Time klogg opening a file, from klogg's own log ("Indexing done, took ..."),
# plus its peak memory. klogg is a GUI app: it opens a window and is closed
# by this script once indexing is done.
#
#   bench/klogg_load.sh /path/to/klogg.app/Contents/MacOS/klogg big.log [runs]
set -u
KLOGG=$1
FILE=$2
RUNS=${3:-3}
TMP=${TMPDIR:-/tmp}
for r in $(seq 1 "$RUNS"); do
  mark=$(mktemp)
  out=$(mktemp)
  start=$(perl -MTime::HiRes=time -e 'printf "%.3f", time')
  /usr/bin/time -l "$KLOGG" -m -n -l -dddd "$FILE" >/dev/null 2>"$out" &
  log=""
  for _ in $(seq 1 240); do
    sleep 0.25
    log=$(find "$TMP" /tmp -maxdepth 2 -name 'klogg*.log' -newer "$mark" 2>/dev/null | head -1)
    [ -n "$log" ] && grep -q "Indexing done" "$log" && break
  done
  end=$(perl -MTime::HiRes=time -e 'printf "%.3f", time')
  took=$(grep -o 'Indexing done, took [^,]*' "$log" 2>/dev/null | tail -1)
  # Stop klogg itself (not /usr/bin/time, whose command line also names it),
  # so time still prints the memory figures.
  pkill -TERM -x klogg 2>/dev/null
  wait 2>/dev/null
  rss=$(awk '/maximum resident set size/ {printf "%.0f MB", $1/1048576}' "$out")
  foot=$(awk '/peak memory footprint/ {printf "%.0f MB", $1/1048576}' "$out")
  echo "run $r: ${took:-no 'Indexing done' line found (log: ${log:-none})}; launch-to-done $(echo "$end - $start" | bc) s (includes app start-up); max RSS $rss; peak footprint $foot"
  rm -f "$mark" "$out"
done
