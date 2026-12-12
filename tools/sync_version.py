#!/usr/bin/env python3
"""
Sync the version badges in index.html from package.json.

package.json is the single source of truth for the app version. index.html
shows it twice (sidebar logo and About card), each as a `v1.2.3` token right
before a `<!-- BUILD_SHA -->` marker. This rewrites those tokens.

  python3 tools/sync_version.py           rewrite index.html in place
  python3 tools/sync_version.py --check   exit 1 if index.html is out of sync

Run it after bumping package.json, and commit the result: self-hosted copies
serve index.html straight from the repo, so the committed badge must be right,
not only the one the Pages deploy stamps. CI runs --check (verify.yml) and the
deploy runs the rewrite (deploy.yml).
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOKEN = re.compile(r'>v\d+\.\d+\.\d+(<!-- BUILD_SHA -->)')


def main() -> int:
    check = '--check' in sys.argv[1:]
    version = json.loads((ROOT / 'package.json').read_text(encoding='utf-8'))['version']
    path = ROOT / 'index.html'
    html = path.read_text(encoding='utf-8')
    found = TOKEN.findall(html)
    if not found:
        print('ERROR: no version badge tokens (vX.Y.Z<!-- BUILD_SHA -->) found in index.html')
        return 1
    synced, n = TOKEN.subn(lambda m: f'>v{version}{m.group(1)}', html)
    if synced == html:
        print(f'index.html version badges already at v{version} ({n} found)')
        return 0
    if check:
        stale = sorted(set(re.findall(r'>(v\d+\.\d+\.\d+)<!-- BUILD_SHA -->', html)))
        print(f'ERROR: index.html badges show {", ".join(stale)} but package.json is v{version}.')
        print('Run: python3 tools/sync_version.py   and commit index.html')
        return 1
    path.write_text(synced, encoding='utf-8')
    print(f'Rewrote {n} version badge(s) in index.html to v{version}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
