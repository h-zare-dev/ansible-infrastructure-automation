#!/usr/bin/python
"""One explicit local Ansible operation for a provider-expired Linux password."""
import re


def exchange(child, current, recovery):
    # No prompt loop, no fallback account and never send a secret at an unknown prompt.
    sequence = [
        (r"(?im)^\r?[^:\r\n]*'s password: *$", current),
        (r'(?im)^(?:\(current\) UNIX password|Current password): *$', current),
        (r'(?im)^New (?:UNIX )?password: *$', recovery),
        (r'(?im)^Retype new (?:UNIX )?password: *$', recovery),
        (r'(?im)^passwd: password updated successfully\r?$', None),
    ]
    for expected, value in sequence:
        if child.expect([r'(?i)verification code|one.time|locked|denied|authentication failure|otp:|bad password', expected,
                         r'(?m)^[^\r\n]*[:?] *$'], timeout=12) != 1:
            return False
        if value is not None:
            child.sendline(value)
    return True


def main():
    from ansible.module_utils.basic import AnsibleModule
    module = AnsibleModule(argument_spec=dict(
        address=dict(type='str', required=True), user=dict(type='str', required=True),
        port=dict(type='int', required=True), known=dict(type='path', required=True),
        current=dict(type='str', required=True, no_log=True), recovery=dict(type='str', required=True, no_log=True)))
    args = module.params
    if (not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', args['user']) or
            not re.fullmatch(r'[A-Za-z0-9:][A-Za-z0-9:.-]*', args['address']) or
            not 1 <= args['port'] <= 65535 or not re.fullmatch(r'/[A-Za-z0-9_./-]+', args['known']) or
            not all(args[k] and args[k].isprintable() for k in ('current', 'recovery'))):
        module.fail_json(msg='Invalid initial access settings')
    command = ['-F', '/dev/null', '-tt', '-o', 'StrictHostKeyChecking=yes',
               '-o', 'UserKnownHostsFile=' + args['known'], '-o', 'GlobalKnownHostsFile=/dev/null',
               '-o', 'PreferredAuthentications=password', '-o', 'NumberOfPasswordPrompts=1',
               '-o', 'ConnectTimeout=8', '-p', str(args['port']), '-l', args['user'], args['address'], 'true']
    try:
        import pexpect
        with pexpect.spawn('/usr/bin/ssh', command, encoding='utf-8', echo=False) as child:
            confirmed = exchange(child, args['current'], args['recovery'])
    except Exception:
        confirmed = False
    if not confirmed:
        module.fail_json(msg='Password transition not confirmed. Inspect recovery before any retry.')
    module.exit_json(changed=True)


if __name__ == '__main__':
    main()
