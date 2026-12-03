#!/usr/bin/env python3

# Copyright (c) 2026 bosonnetwork.io
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""Materialize and patch the pinned rice-proto crate under a driver directory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

STAMP_NAME = '.boson-patch-stamp'


def cargo_home_path(env):
    value = env.get('CARGO_HOME')
    if value:
        return Path(value).expanduser()
    return Path.home() / '.cargo'


def file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def compute_stamp(version, expected_sha256, patches):
    digest = hashlib.sha256()
    digest.update(f'rice-proto={version}\n'.encode('ascii'))
    digest.update(f'rice-proto-sha256={expected_sha256}\n'.encode('ascii'))
    for patch in patches:
        digest.update(f'patch={patch.name}\n'.encode('ascii'))
        digest.update(patch.read_bytes())
        digest.update(b'\n')
    return digest.hexdigest() + '\n'


def find_verified_cached_crate(cargo_home, version, expected_sha256):
    crate_name = f'rice-proto-{version}.crate'
    matches = sorted(cargo_home.glob(f'registry/cache/*/{crate_name}'))
    mismatched = []
    for match in matches:
        if not match.is_file():
            continue
        actual = file_sha256(match)
        if actual == expected_sha256:
            return match
        mismatched.append((match, actual))
    if mismatched:
        details = ', '.join(f'{path} (got {actual})' for path, actual in mismatched)
        raise RuntimeError(
            f'SHA-256 mismatch for cached rice-proto-{version}.crate: '
            f'expected {expected_sha256}, found {details}'
        )
    return None


def fetch_upstream_crate(driver_dir, version, cargo_executable, env):
    fetch_dir = driver_dir / '.fetch-rice-proto'
    if fetch_dir.exists():
        shutil.rmtree(fetch_dir)
    (fetch_dir / 'src').mkdir(parents=True)
    try:
        (fetch_dir / 'Cargo.toml').write_text(
            '[package]\n'
            'name = "boson-ice-fetch"\n'
            'version = "0.1.0"\n'
            'edition = "2021"\n\n'
            '[workspace]\n\n'
            '[dependencies]\n'
            f'rice-proto = {{ version = "={version}", default-features = false, features = ["std"] }}\n',
            encoding='ascii',
        )
        (fetch_dir / 'src/lib.rs').write_text('', encoding='ascii')
        subprocess.run(
            [str(cargo_executable), 'fetch', '--manifest-path', str(fetch_dir / 'Cargo.toml')],
            env=env,
            check=True,
        )
    finally:
        shutil.rmtree(fetch_dir, ignore_errors=True)


def extract_crate_tarball(crate_path, version, destination):
    prefix = f'rice-proto-{version}/'
    destination_resolved = destination.resolve()
    with tarfile.open(crate_path, 'r:gz') as archive:
        for member in archive.getmembers():
            name = member.name
            if name == prefix[:-1] or name == prefix:
                continue
            if not name.startswith(prefix):
                raise RuntimeError(f'Unexpected entry in {crate_path}: {name}')
            relative = Path(name[len(prefix):])
            if relative.is_absolute() or '..' in relative.parts:
                raise RuntimeError(f'Unsafe path in {crate_path}: {name}')
            target = (destination_resolved / relative).resolve()
            if destination_resolved not in target.parents and target != destination_resolved:
                raise RuntimeError(f'Escaping path in {crate_path}: {name}')
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise RuntimeError(f'Failed to extract {name} from {crate_path}')
                with source, target.open('wb') as out:
                    shutil.copyfileobj(source, out)
            else:
                raise RuntimeError(f'Unsupported tar entry in {crate_path}: {name}')


def apply_patch(target_dir, patch_file, env):
    result = subprocess.run(
        ['patch', '-p1', '-f', '-N', '-d', str(target_dir), '-i', str(patch_file)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f'Failed to apply patch {patch_file.name}:\n{result.stdout}'
        )


def prepare_rice_proto(manifest_dir, driver_dir, cargo_executable='cargo', env=None):
    manifest_dir = Path(manifest_dir).resolve()
    driver_dir = Path(driver_dir).resolve()
    run_env = dict(os.environ if env is None else env)

    upstream = json.loads((manifest_dir / 'rice.json').read_text(encoding='ascii'))
    version = upstream['rice_proto']
    expected_sha256 = upstream.get('rice_proto_sha256', '').strip().lower()
    if len(expected_sha256) != 64 or any(ch not in '0123456789abcdef' for ch in expected_sha256):
        raise RuntimeError('native/rice.json must pin a valid 64-hex rice_proto_sha256')
    patches_dir = manifest_dir / 'patches'
    patches = sorted(patches_dir.glob('*.patch')) if patches_dir.is_dir() else []

    stamp = compute_stamp(version, expected_sha256, patches)
    vendor_dir = driver_dir / 'vendor'
    target_dir = vendor_dir / f'rice-proto-{version}'
    stamp_file = target_dir / STAMP_NAME
    if (
        (target_dir / 'Cargo.toml').is_file()
        and stamp_file.is_file()
        and stamp_file.read_text(encoding='ascii') == stamp
    ):
        return target_dir

    cargo_home = cargo_home_path(run_env)
    crate_archive = find_verified_cached_crate(cargo_home, version, expected_sha256)
    if crate_archive is None:
        fetch_upstream_crate(driver_dir, version, cargo_executable, run_env)
        crate_archive = find_verified_cached_crate(cargo_home, version, expected_sha256)
    if crate_archive is None:
        raise RuntimeError(
            f'Unable to locate verified rice-proto-{version}.crate in {cargo_home}'
        )

    vendor_dir.mkdir(parents=True, exist_ok=True)
    staging_dir = vendor_dir / f'.rice-proto-{version}.tmp'
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
    staging_dir.mkdir(parents=True)

    try:
        extract_crate_tarball(crate_archive, version, staging_dir)
        for patch_file in patches:
            apply_patch(staging_dir, patch_file, run_env)
        (staging_dir / STAMP_NAME).write_text(stamp, encoding='ascii')
        if target_dir.exists():
            shutil.rmtree(target_dir)
        staging_dir.rename(target_dir)
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise

    return target_dir


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest-dir', required=True)
    parser.add_argument('--driver-dir', required=True)
    parser.add_argument('--cargo-executable', default='cargo')
    args = parser.parse_args(argv)
    prepare_rice_proto(args.manifest_dir, args.driver_dir, args.cargo_executable)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f'prepare_rice_proto failed: {error}', file=sys.stderr)
        sys.exit(1)
