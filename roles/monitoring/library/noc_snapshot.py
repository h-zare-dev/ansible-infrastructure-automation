#!/usr/bin/python
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile


FIELDS = ('instance', 'server_id', 'country', 'provider', 'role', 'environment', 'pool')
LIMIT = 4 * 1024 * 1024


def endpoint(host, port):
    if not isinstance(host, str) or '%' in host or not re.fullmatch(r'[0-9]{1,5}', str(port)) or not 1 <= int(port) <= 65535:
        raise ValueError('invalid endpoint')
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or re.fullmatch('[0-9.]+', host) or not all(
                re.fullmatch('[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', part) for part in host.split('.')):
            raise ValueError('invalid DNS name') from None
        address = host.lower()
    return f'[{address}]:{int(port)}' if ':' in str(address) else f'{address}:{int(port)}'


def validate(rows, full=True):
    if not isinstance(rows, list) or not rows:
        raise ValueError('missing or empty snapshot')
    ids, names, targets = set(), set(), set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'targets', 'labels'}:
            raise ValueError('invalid record')
        labels, values = row['labels'], row['targets']
        if not isinstance(labels, dict) or set(labels) != set(FIELDS if full else ['instance']):
            raise ValueError('invalid label set')
        if not all(isinstance(v, str) and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_ .,-]{0,127}', v) for v in labels.values()):
            raise ValueError('invalid label')
        if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], str):
            raise ValueError('expected one endpoint')
        host, _, port = values[0].rpartition(':')
        if host.startswith('[') and host.endswith(']') and ':' in host:
            host = host[1:-1]
        if endpoint(host, port) != values[0]:
            raise ValueError('noncanonical endpoint')
        name = labels['instance'].lower()
        sid = labels.get('server_id', name)
        if sid in ids or name in names or values[0] in targets:
            raise ValueError('duplicate identity or address')
        ids.add(sid)
        names.add(name)
        targets.add(values[0])
    data = (json.dumps(rows, sort_keys=True, indent=2) + '\n').encode()
    if len(data) > LIMIT:
        raise ValueError('snapshot too large')
    return data


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o644)
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def publish(path, data, refresh=False):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError('unsafe destination')
    previous = path.read_bytes() if path.exists() else None
    changed = previous != data
    if changed:
        if previous:
            atomic(path.with_name(path.name + '.previous'), previous)
        atomic(path, data)
    elif refresh:
        os.utime(path, None)
    return changed


def render(records, full):
    rows = []
    for item in records:
        labels = {key: item[key] for key in FIELDS if full or key == 'instance'}
        rows.append(dict(targets=[endpoint(item['address'], item['port'])], labels=labels))
    return validate(rows, full)


def main():
    from ansible.module_utils.basic import AnsibleModule
    module = AnsibleModule(argument_spec=dict(
        path=dict(type='path', required=True), records=dict(type='list', elements='dict', required=True),
        full=dict(type='bool', default=False), refresh=dict(type='bool', default=False)), supports_check_mode=True)
    try:
        args = module.params
        path = Path(args['path'])
        if not path.is_absolute():
            raise ValueError('absolute path required')
        data = render(args['records'], args['full'])
        if module.check_mode:
            changed = not path.is_file() or path.read_bytes() != data
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path.with_name('.' + path.name + '.lock'), 'a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                changed = publish(path, data, args['refresh'])
        module.exit_json(changed=changed, count=len(args['records']))
    except (ValueError, KeyError, TypeError, OSError):
        module.fail_json(msg='Invalid discovery data or unsafe/unavailable destination')


if __name__ == '__main__':
    main()
