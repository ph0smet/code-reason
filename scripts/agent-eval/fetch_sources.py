#!/usr/bin/env python3
"""Fetch only frozen public archives; produce source snapshots without building targets."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tarfile
import urllib.request

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--manifest', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
a.output.mkdir(parents=True, exist_ok=True)
for repo in json.loads(a.manifest.read_text())['repositories']:
    owner_repo = repo['repository'].removeprefix('https://github.com/')
    if owner_repo == repo['repository'] or len(owner_repo.split('/')) != 2:
        raise ValueError('Only the frozen GitHub repositories are supported')
    archive = a.output / (repo['name'] + '.tar.gz')
    if not archive.exists():
        urllib.request.urlretrieve('https://codeload.github.com/' + owner_repo + '/tar.gz/' + repo['commit'], archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != repo['archive_sha256']:
        raise ValueError('Archive hash mismatch: ' + repo['name'])
    unpacked = a.output / 'archives' / repo['name']
    unpacked.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as tar:
        tar.extractall(unpacked, filter='data')
    root = unpacked / (owner_repo.split('/')[1] + '-' + repo['commit'])
    snapshot = a.output / 'sources' / repo['name']
    for relative, expected in repo['source_files_sha256'].items():
        source = root / relative
        if hashlib.sha256(source.read_bytes()).hexdigest() != expected:
            raise ValueError('Source hash mismatch: ' + relative)
        dest = snapshot / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, dest)
    print(repo['name'], repo['commit'], len(repo['source_files_sha256']), 'verified files')
