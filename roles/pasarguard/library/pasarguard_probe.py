#!/usr/bin/python
"""Read only unless explicitly reconciling one Compose service. Never return Docker output, credentials or command diagnostics."""
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


def matches(image, repository):
    return bool(re.fullmatch(r'(?:docker\.io/)?' + re.escape(repository) + r'(?::[^/@]+)?(?:@[^/]+)?', image))


def probe(expected, name, repository, env_path, info=None):
    if not expected or expected.strip() != expected or expected == 'CHANGE_ME':
        return 'NODE_KEY_REQUIRED'
    if name and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name):
        return 'NODE_NAME_INVALID'
    try:
        # Docker resolves a literal name or ID. Confirm the full name as well.
        candidates = []
        for alias in ([name] if name else ['node', 'pg-node', 'pasarguard']):
            proc = subprocess.run(['docker', 'container', 'inspect', alias],
                                  capture_output=True, timeout=5)
            if proc.returncode:
                continue
            item, = json.loads(proc.stdout)
            if item['Name'] == '/' + alias and matches(item['Config']['Image'], repository):
                candidates.append(item)
        if not candidates:
            return 'NODE_NOT_FOUND'
        if len(candidates) != 1:
            return 'NODE_AMBIGUOUS'
        item, = candidates
        state = item['State']
        if state['Status'] != 'running' or state.get('Health', {}).get('Status', 'healthy') != 'healthy':
            return 'NODE_NOT_READY'
        path = Path(env_path)
        if path.is_symlink() or not path.is_file():
            return 'NODE_CONFIG_INVALID'
        content = path.read_bytes()
        keys = re.findall(r'^[ \t]*API_KEY[ \t]*=(.*)$', content.decode(), re.M)
        if len(keys) != 1:
            return 'NODE_CONFIG_INVALID'
        configured = keys[0].strip()
        if configured[:1] in ('"', "'") and configured.endswith(configured[0]):
            configured = configured[1:-1]
        active = [v[8:] for v in item['Config']['Env'] if v.startswith('API_KEY=')]
        labels = item['Config'].get('Labels') or {}
        if info is not None:
            info.update(project=labels.get('com.docker.compose.project', ''),
                        files=labels.get('com.docker.compose.project.config_files'),
                        id=item.get('Id', ''), content=content, configured=configured, active=active)
        if configured != expected or active != [expected]:
            # Only the standard Compose service can be reconciled automatically.
            if (labels.get('com.docker.compose.service') == 'node'
                    and labels.get('com.docker.compose.project.working_dir') == str(path.parent)
                    and path.name == '.env'):
                return 'NODE_KEY_MISMATCH'
            return 'NODE_KEY_MISMATCH_MANUAL'
        return 'NODE_OK'
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.TimeoutExpired):
        return 'NODE_CHECK_FAILED'


def compose(cmd, directory, *args):
    env = os.environ.copy()
    # Do not let the caller's environment override the node's credential.
    env.pop('API_KEY', None)
    return subprocess.run([*cmd, *args], cwd=directory, env=env, capture_output=True,
                          timeout=90, check=True).stdout.decode().strip()


def replace_env(path, content):
    owner = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        try:
            os.fchown(handle.fileno(), owner.st_uid, owner.st_gid)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def ready(params, expected, project):
    for attempt in range(6):
        if attempt:
            time.sleep(3)
        info = {}
        code = probe(**dict(params, expected=expected), info=info)
        if code not in ('NODE_NOT_READY', 'NODE_NOT_FOUND'):
            return code == 'NODE_OK' and info.get('project') == project
    return False


def reconcile(params, check_mode):
    """Return only a fixed status and change flag. Keep the prior file in memory."""
    try:
        fd = os.open(Path(params['env_path']).parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return reconcile_locked(params, check_mode)
        finally:
            os.close(fd)
    except BlockingIOError:
        return 'NODE_RECONCILE_BUSY', False
    except OSError:
        return 'NODE_CONFIG_INVALID', False


def reconcile_locked(params, check_mode):
    info = {}
    code = probe(**params, info=info)
    if code != 'NODE_KEY_MISMATCH':
        return code, False
    path = Path(params['env_path'])
    project = info.get('project', '')
    config = path.parent / 'docker-compose.yml'
    if (not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', project)
            or not re.fullmatch(r'[0-9a-f]{64}', info.get('id', ''))
            or info.get('files') != str(config) or config.is_symlink() or not config.is_file()
            or path.resolve() != path or not path.is_absolute()
            or not re.fullmatch(r'[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}', params['expected'])):
        return 'NODE_KEY_MISMATCH_MANUAL', False
    cmd = ['docker', 'compose', '-p', project, '-f', config.name]
    up = ('up', '-d', '--no-deps', '--force-recreate', 'node')
    try:
        # Prove this project/file actually selects the inspected container.
        if compose(cmd, path.parent, 'ps', '--all', '-q', 'node') != info['id']:
            return 'NODE_PROJECT_MISMATCH', False
        previous = path.read_bytes()
        if path.is_symlink() or previous != info['content']:
            return 'NODE_CONFIG_CHANGED', False
        if check_mode:
            return 'NODE_RECREATE_REQUIRED', True
        updated = re.sub(rb'(?m)^[ \t]*API_KEY[ \t]*=[^\r\n]*',
                         b'API_KEY=' + params['expected'].encode(), previous)
        replace_env(path, updated)
    except (OSError, ValueError, subprocess.SubprocessError):
        return 'NODE_PREFLIGHT_FAILED', False

    try:
        compose(cmd, path.parent, *up)
        if ready(params, params['expected'], project):
            return 'NODE_OK', True
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    try:
        # Never overwrite concurrent edits or replace a formerly divergent
        # active key with a different value from the old environment file.
        if path.is_symlink() or path.read_bytes() != updated:
            return 'NODE_RECOVERY_REVIEW_REQUIRED', True
        replace_env(path, previous)
        if info['active'] != [info['configured']] or not info['configured']:
            return 'NODE_RECOVERY_REVIEW_REQUIRED', True
        restored = {}
        status = probe(**dict(params, expected=info['configured']), info=restored)
        if status != 'NODE_OK':
            if status not in ('NODE_KEY_MISMATCH', 'NODE_NOT_FOUND') or (
                    restored and restored['project'] != project):
                return 'NODE_RECOVERY_REVIEW_REQUIRED', True
            compose(cmd, path.parent, *up)
        if ready(params, info['configured'], project):
            return 'NODE_KEY_ROLLED_BACK', True
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return 'NODE_RECOVERY_REVIEW_REQUIRED', True


def main():
    from ansible.module_utils.basic import AnsibleModule
    module = AnsibleModule(argument_spec=dict(
        expected=dict(type='str', required=True, no_log=True),
        reconcile=dict(type='bool', default=False),
        name=dict(type='str', default=''),
        repository=dict(type='str', required=True),
        env_path=dict(type='path', required=True)), supports_check_mode=True)
    args = module.params.copy()
    if args.pop('reconcile'):
        code, changed = reconcile(args, module.check_mode)
        module.exit_json(changed=changed, code=code)
    module.exit_json(changed=False, code=probe(**args))


if __name__ == '__main__':
    main()
