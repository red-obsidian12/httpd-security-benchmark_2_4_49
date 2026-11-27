"""Fetch Apache httpd history and export three independent source trees."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'sources'
REPO = BASE / 'httpd-src'
URL = 'https://github.com/apache/httpd.git'
VERSIONS = ('2.4.49', '2.4.50', '2.4.51')


def git(*args):
    return subprocess.check_output(['git', *map(str, args)], text=True).strip()


def main():
    BASE.mkdir(exist_ok=True)
    if not REPO.exists():
        subprocess.run(['git', 'clone', '--no-checkout', URL, str(REPO)], check=True)
    else:
        if git('-C', REPO, 'remote', 'get-url', 'origin') != URL:
            raise RuntimeError(f'Unexpected repository origin: {REPO}')
        subprocess.run(['git', '-C', str(REPO), 'fetch', '--tags', 'origin'], check=True)
    for version in VERSIONS:
        commit = git('-C', REPO, 'rev-parse', '--verify', f'refs/tags/{version}^{{commit}}')
        dest = BASE / f'httpd-{version}'
        if dest.exists():
            if git('-C', dest, 'rev-parse', 'HEAD') != commit or not (dest / '.git').is_file():
                raise RuntimeError(f'Existing directory does not match expected worktree: {dest}')
        else:
            subprocess.run(['git', '-C', str(REPO), 'worktree', 'add', '--detach', str(dest), commit], check=True)
        print(f'{version}: {commit} -> {dest}')


if __name__ == '__main__':
    main()
