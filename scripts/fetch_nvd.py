#!/usr/bin/env python3
"""Cache NVD records for Apache httpd findings (Grype)."""
import csv
import json
import os
from pathlib import Path
import time
import requests

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / 'raw' / 'nvd'


def valid(data, cve):
    return any(v.get('cve', {}).get('id') == cve for v in data.get('vulnerabilities', []))


def main():
    CACHE.mkdir(parents=True, exist_ok=True)
    key = os.getenv('NVD_API_KEY')
    delay = 0.7 if key else 6.5
    with (ROOT / 'results' / 'findings.csv').open(newline='', encoding='utf-8') as f:
        ids = sorted({r['id'] for r in csv.DictReader(f) if r['kind'] == 'app' and r['pkg'] == 'httpd' and r['tool'] == 'grype' and r['id'].startswith('CVE-')})
    failed = []
    with requests.Session() as session:
        if key:
            session.headers['apiKey'] = key
        for i, cve in enumerate(ids, 1):
            path = CACHE / f'{cve}.json'
            try:
                if valid(json.loads(path.read_text(encoding='utf-8')), cve):
                    continue
            except (OSError, ValueError, AttributeError):
                pass
            for attempt in range(5):
                try:
                    response = session.get('https://services.nvd.nist.gov/rest/json/cves/2.0', params={'cveId': cve}, timeout=60)
                    response.raise_for_status()
                    data = response.json()
                    if not valid(data, cve):
                        raise ValueError('NVD record missing')
                    tmp = path.with_suffix('.tmp')
                    tmp.write_text(json.dumps(data), encoding='utf-8')
                    tmp.replace(path)
                    print(f'{i}/{len(ids)} {cve} OK', flush=True)
                    time.sleep(delay)
                    break
                except (requests.RequestException, ValueError) as exc:
                    print(f'{cve}: attempt {attempt+1} failed ({type(exc).__name__})', flush=True)
                    time.sleep(30)
            else:
                failed.append(cve)
    if failed:
        raise SystemExit('Missing NVD records: ' + ', '.join(failed))
    print(f'{len(ids)} NVD records available')


if __name__ == '__main__':
    main()
