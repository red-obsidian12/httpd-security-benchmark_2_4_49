#!/usr/bin/env bash
# Usage: bash scripts/patch_lab/build.sh [path/to/sources]
# Extracts ap_normalize_path() verbatim from server/util.c of 2.4.49, 2.4.50, 2.4.51,
# compiles it with harness.c and runs the same test paths through each version.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=${1:-"$HERE/../../sources"}
OUT="$HERE/out"; mkdir -p "$OUT"
for v in 2.4.49 2.4.50 2.4.51; do
  cp "$SRC/httpd-$v/server/util.c" "$OUT/util_$v.c"
  start=$(grep -n '^AP_DECLARE(int) ap_normalize_path' "$OUT/util_$v.c" | cut -d: -f1)
  end=$(awk -v s="$start" 'NR>s && /^}/ {print NR; exit}' "$OUT/util_$v.c")
  [[ -n "$start" && -n "$end" ]] || { echo "Function extraction failed for $v" >&2; exit 1; }
  sed -n "${start},${end}p" "$OUT/util_$v.c" > "$OUT/normalize.c"
  cp "$OUT/normalize.c" "$OUT/normalize_$v.c"
  gcc -O0 -Wall -Wextra -I"$OUT" -o "$OUT/lab_$v" "$HERE/harness.c"
  echo "=== httpd $v (ap_normalize_path = server/util.c lines $start-$end) ==="
  "$OUT/lab_$v" "$v" < "$HERE/paths.txt"
  echo
done
