"""Reuse intact pinned Git collections in the isolated development HOME."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import yaml


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def installed(folder):
    """Match the manifest and verify the installed payload before a cache hit."""
    try:
        manifest = folder / 'MANIFEST.json'
        files = folder / 'FILES.json'
        if digest(files) != json.loads(manifest.read_bytes())['file_manifest_file']['chksum_sha256']:
            return None
        for item in json.loads(files.read_bytes())['files']:
            if item['ftype'] != 'file':
                continue
            path = folder / item['name']
            if not path.resolve().is_relative_to(folder.resolve()) or digest(path) != item['chksum_sha256']:
                return None
        return digest(manifest)
    except (OSError, KeyError, ValueError, TypeError, RuntimeError):
        return None


def ensure(requirements, root, galaxy):
    state = root / '.controller-collection-pins.json'
    try:
        cache = json.loads(state.read_bytes())
        if not isinstance(cache, dict):
            cache = {}
    except (OSError, ValueError):
        cache = {}
    selections = {}
    missing = []
    for pin in yaml.safe_load(requirements.read_bytes())['collections']:
        # Official repository slugs match the installed FQCN except for this dependency.
        name = Path(pin['name']).stem
        if name == 'community.library_inventory_filtering':
            name += '_v1'
        folder = root / 'ansible_collections' / Path(*name.split('.'))
        selections[name] = (pin, folder)
        fingerprint = installed(folder)
        if not fingerprint or cache.get(name) != [pin, fingerprint]:
            missing.append(pin)
    if not missing:
        print('Pinned development collections checked locally.')
        return
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as work:
        request = Path(work) / 'requirements.yml'
        request.write_text(yaml.safe_dump({'collections': missing}))
        # requirements.yml explicitly pins the full dependency closure.
        subprocess.run([galaxy, 'collection', 'install', '--force', '--no-deps',
                        '-p', str(root), '-r', str(request)], check=True)
        updated = {}
        for name, (pin, folder) in selections.items():
            fingerprint = installed(folder)
            if not fingerprint:
                raise RuntimeError(f'Cannot verify installed collection {name}')
            updated[name] = [pin, fingerprint]
        receipt = Path(work) / 'pins.json'
        receipt.write_text(json.dumps(updated))
        receipt.replace(state)


if __name__ == '__main__':
    ensure(Path(__file__).resolve().parents[1] / 'requirements.yml',
           Path.home() / '.ansible/collections', sys.argv[1])
