#!/usr/bin/python
"""Read only. Never return Docker output, credentials or command diagnostics."""
import json
from pathlib import Path
import re
import subprocess


def matches(image, repository):
    return bool(re.fullmatch(r'(?:docker\.io/)?' + re.escape(repository) + r'(?::[^/@]+)?(?:@[^/]+)?', image))


def probe(expected, name, repository, env_path):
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
        keys = re.findall(r'^[ \t]*API_KEY[ \t]*=(.*)$', path.read_text(), re.M)
        if len(keys) != 1:
            return 'NODE_CONFIG_INVALID'
        configured = keys[0].strip()
        if configured[:1] in ('"', "'") and configured.endswith(configured[0]):
            configured = configured[1:-1]
        active = [v[8:] for v in item['Config']['Env'] if v.startswith('API_KEY=')]
        if configured != expected or active != [expected]:
            # Only the standard Compose service can be reconciled automatically.
            labels = item['Config'].get('Labels') or {}
            if (labels.get('com.docker.compose.service') == 'node'
                    and labels.get('com.docker.compose.project.working_dir') == str(path.parent)
                    and path.name == '.env'):
                return 'NODE_KEY_MISMATCH'
            return 'NODE_KEY_MISMATCH_MANUAL'
        return 'NODE_OK'
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.TimeoutExpired):
        return 'NODE_CHECK_FAILED'


def main():
    from ansible.module_utils.basic import AnsibleModule
    module = AnsibleModule(argument_spec=dict(
        expected=dict(type='str', required=True, no_log=True),
        name=dict(type='str', default=''),
        repository=dict(type='str', required=True),
        env_path=dict(type='path', required=True)), supports_check_mode=True)
    module.exit_json(changed=False, code=probe(**module.params))


if __name__ == '__main__':
    main()
