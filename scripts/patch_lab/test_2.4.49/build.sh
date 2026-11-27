#!/usr/bin/env bash
# Build and run the local path-normalization laboratory.
# Keep util.c, harness.c, paths.txt, and this script in the same directory.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
SRC=${1:-../../../sources/httpd-2.4.49/server/util.c}
[[ -f "$SRC" ]] || { echo "Missing $SRC; run scripts/fetch_httpd.py first" >&2; exit 1; }
for file in harness.c paths.txt; do
  [[ -f "$file" ]] || { printf 'ERROR: missing %s in the lab directory\n' "$file" >&2; exit 1; }
done
command -v gcc >/dev/null 2>&1 || { echo 'ERROR: gcc is required' >&2; exit 1; }
mkdir -p out
matches=$(grep -n -E '^AP_DECLARE\(int\)[[:space:]]+ap_normalize_path\(' "$SRC" || true)
if [[ -z "$matches" || "$matches" == *$'\n'* ]]; then
  echo "ERROR: expected exactly one ap_normalize_path() definition; found zero or multiple" >&2
  exit 1
fi
start=${matches%%:*}
end=$(awk -v s="$start" 'NR>s && /^}[[:space:]]*$/ {print NR; exit}' "$SRC")
[[ -n "$end" ]] || { echo 'ERROR: function closing brace not found' >&2; exit 1; }
sed -n "${start},${end}p" "$SRC" > out/normalize.c
gcc -std=c11 -O0 -Wall -Wextra -Werror -Iout -o out/lab harness.c
printf 'Source: %s\n' "$SRC"
printf 'Extracted ap_normalize_path(): lines %s-%s\n' "$start" "$end"
for mode in legacy keep-unreserved; do
  printf '\n=== URL decoding mode: %s ===\n' "$mode"
  ./out/lab "$mode" < paths.txt
done
