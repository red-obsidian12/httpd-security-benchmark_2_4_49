#!/usr/bin/env python3
"""Generate and validate registry-based scanner reports."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ('2.4.49', '2.4.50', '2.4.54', '2.4.57', '2.4.59', '2.4.62', '2.4.65', '2.4.67', '2.4.69')
TAGS = tuple(t for v in VERSIONS for t in (v, v + '-alpine'))
KEYS = {'sbom': 'components', 'trivy': 'Results', 'grype': 'matches'}


def valid(path, kind):
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        return isinstance(data, dict) and (isinstance(data.get(KEYS[kind]), list) or
            (kind == 'trivy' and data.get('Results') is None and 'SchemaVersion' in data))
    except (OSError, ValueError):
        return False


def scan(tag, raw, platform, force):
    image = f'httpd:{tag}'
    sbom = raw / f'sbom_{tag}.json'
    fresh_sbom = False
    for kind in ('sbom', 'trivy', 'grype'):
        dest = raw / f'{kind}_{tag}.json'
        if not force and not (kind == 'grype' and fresh_sbom) and valid(dest, kind):
            continue
        tmp = dest.with_suffix('.tmp.json')
        tmp.unlink(missing_ok=True)
        if kind == 'sbom':
            cmd = ['syft', f'registry:{image}', '--platform', platform, '-q', '-o', f'cyclonedx-json={tmp}']
        elif kind == 'trivy':
            cmd = ['trivy', 'image', '--image-src', 'remote', '--platform', platform, '--scanners', 'vuln', '-q', '-f', 'json', '-o', str(tmp), image]
        else:
            cmd = ['grype', f'sbom:{sbom}', '-q', '-o', 'json', '--file', str(tmp)]
        try:
            subprocess.run(cmd, check=True)
            if not valid(tmp, kind):
                raise ValueError(f'Invalid {kind} report')
            tmp.replace(dest)
            if kind == 'sbom':
                fresh_sbom = True
                # The previous Grype report belongs to a different SBOM.
                (raw / f'grype_{tag}.json').unlink(missing_ok=True)
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            tmp.unlink(missing_ok=True)
            print(f'FAILED {tag} {kind}: {exc}', flush=True)
            return False
    print(f'done {tag}', flush=True)
    return True


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('tags', nargs='*', choices=None, help='httpd tags; default: all 18 benchmark tags')
    p.add_argument('--raw-dir', type=Path, default=ROOT / 'raw')
    p.add_argument('--platform', default='linux/amd64')
    p.add_argument('--force', action='store_true', help='regenerate reports; use a new directory for new experiments')
    p.add_argument('--workers', type=int, default=1)
    a = p.parse_args()
    tags = list(dict.fromkeys(a.tags or TAGS))
    if any(t not in TAGS for t in tags) or a.workers < 1:
        p.error('Use benchmark tags and a positive worker count')
    for tool in ('syft', 'trivy', 'grype'):
        if not shutil.which(tool):
            p.error(f'{tool} not found on PATH')
    a.raw_dir.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        ok = list(pool.map(lambda t: scan(t, a.raw_dir, a.platform, a.force), tags))
    return 0 if all(ok) else 1


if __name__ == '__main__':
    raise SystemExit(main())
