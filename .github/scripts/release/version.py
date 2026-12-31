#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Prepare and validate the http_client_server release version.

All workspace crates share the [workspace.package] version and are published
together on crates.io, so a release moves that single version.
"""

import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

VERSION = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')
WORKSPACE_VERSION = re.compile(
    r'(?ms)^(\[workspace\.package\][ \t]*\n(?:(?!\[)[^\n]*\n)*?version\s*=\s*")'
    r'OLD_VERSION(")'
)


def load(path):
    with Path(path).open('rb') as file:
        return tomllib.load(file)


def workspace_version():
    return load('Cargo.toml')['workspace']['package']['version']


def crates():
    """Names of the workspace crates, which must inherit the workspace version."""
    names = []
    for member in load('Cargo.toml')['workspace']['members']:
        package = load(Path(member) / 'Cargo.toml')['package']
        if package.get('version') != {'workspace': True}:
            sys.exit(f'{member}/Cargo.toml must use version.workspace = true.')
        names.append(package['name'])
    return names


def published(name, version):
    """True when version of name is on crates.io (yanked included); fails closed."""
    url = f'https://index.crates.io/{name[:2]}/{name[2:4]}/{name}'
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            return any(json.loads(line)['vers'] == version for line in response)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise


def prepare(old, new):
    if workspace_version() != old:
        sys.exit(f'Workspace version is {workspace_version()}, not {old}.')
    if tuple(map(int, new.split('.'))) <= tuple(map(int, old.split('.'))):
        sys.exit(f'Release version {new} must be greater than {old}.')
    crates()
    manifest = Path('Cargo.toml')
    pattern = WORKSPACE_VERSION.pattern.replace('OLD_VERSION', re.escape(old))
    text, count = re.subn(pattern, rf'\g<1>{new}\g<2>', manifest.read_text())
    if count != 1:
        sys.exit('Could not update the workspace version in Cargo.toml.')
    manifest.write_text(text)
    if workspace_version() != new:
        sys.exit('Could not update the workspace version in Cargo.toml.')


def verify(version):
    if workspace_version() != version:
        sys.exit(f'Workspace version is {workspace_version()}, not {version}.')
    names = crates()
    packages = load('Cargo.lock')['package']
    for name in names:
        if not any(p['name'] == name and p['version'] == version for p in packages):
            sys.exit(f'{name} in Cargo.lock does not match {version}.')
    changelog = Path('CHANGELOG.md').read_text()
    if not changelog.startswith('# Changelog\n'):
        sys.exit('CHANGELOG.md must start with the "# Changelog" title.')
    heading = re.search(r'(?m)^## \[([^\]]+)\]', changelog)
    if not heading or heading.group(1) != version:
        sys.exit(f'The latest CHANGELOG.md entry is not {version}.')
    for name in names:
        if published(name, version):
            sys.exit(f'{name} {version} already exists on crates.io.')


def main():
    action = sys.argv[1:]
    old = os.environ.get('OLD_VERSION', '')
    new = os.environ.get('NEW_VERSION', '')
    if not VERSION.fullmatch(old) or not VERSION.fullmatch(new):
        sys.exit('OLD_VERSION and NEW_VERSION must be X.Y.Z versions.')
    if action == ['prepare']:
        prepare(old, new)
    elif action == ['verify']:
        verify(new)
    else:
        sys.exit('Expected prepare or verify.')


if __name__ == '__main__':
    main()
