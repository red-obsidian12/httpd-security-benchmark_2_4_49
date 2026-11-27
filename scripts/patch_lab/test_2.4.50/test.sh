#!/usr/bin/env bash
# Generic regression/smoke tests, independent of the Apache release.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
mkdir -p out
bash build.sh "$@" > out/results.txt
python3 - <<'PY'
from pathlib import Path
s = Path('out/results.txt').read_text(encoding='utf-8')
checks = {
    'local source is used': any(line.startswith('Source: ') for line in s.splitlines()),
    'function extracted': 'Extracted ap_normalize_path(): lines ' in s,
    'legacy mode executed': '=== URL decoding mode: legacy ===' in s,
    'keep-unreserved mode executed': '=== URL decoding mode: keep-unreserved ===' in s,
}
if checks['legacy mode executed'] and checks['keep-unreserved mode executed']:
    legacy = s.split('=== URL decoding mode: legacy ===', 1)[1].split('=== URL decoding mode: keep-unreserved ===', 1)[0]
    fixed = s.split('=== URL decoding mode: keep-unreserved ===', 1)[1]
    for mode, result in [('legacy', legacy), ('keep-unreserved', fixed)]:
        checks[f'{mode}: normal path accepted'] = any(
            '/icons/readme.txt' in line and line.rstrip().endswith('safe')
            for line in result.splitlines()
        )
        checks[f'{mode}: plain above-root traversal rejected'] = any(
            '/icons/../../secret.txt' in line and '400 rejected by normalization' in line
            for line in result.splitlines()
        )
for label, ok in checks.items():
    print(f"{'PASS' if ok else 'FAIL'}: {label}")
if not all(checks.values()):
    raise SystemExit(1)
print('NOTE: These smoke tests verify the lab, not that util.c is vulnerability-free.')
PY
