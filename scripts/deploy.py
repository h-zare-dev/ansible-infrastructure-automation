#!/usr/bin/env python3
"""Explicit controller operations. Plan by default, execute only through Ansible."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
import uuid

import inventory_manager as im
from rollout import PROFILES, InsufficientEvidence, compare, evidence, waves


class Stop(Exception):
    """Only fixed, non-sensitive outcome codes may be raised."""


def require(condition, code):
    if not condition:
        raise Stop(code)


def select(limit, hosts, groups):
    names = limit.split(',')
    require(len(set(names)) == len(names) and all(
        re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', n) and n in hosts and n not in groups
        and n not in {'all', 'ungrouped', 'localhost', '127.0.0.1'} for n in names), 'INVALID_TARGET')
    return names


def save(path, value):
    im.local.atomic_bytes(path, (json.dumps(value, indent=2) + '\n').encode(), 0o600)


def credential(manager, sid, **fields):
    change = manager.credential_update((sid, fields))
    require(change, 'VAULT_UPDATE_FAILED')
    im.local.atomic_bytes(manager.credentials, change[1], 0o600)


def watch_health(sample):
    status = sample.get('status', 'UNKNOWN')
    # Preserve the audit verbatim. Only tolerate all three absent optional
    # counters when neither source exists and capacity is actually measured.
    if status != 'UNKNOWN' or sample.get('conntrack', {}).get('counter_source') != 'unsupported':
        return status
    findings = sample.get('findings') or []
    if not any(f['metric'] == 'conntrack_pct' and f['status'] == 'OK' for f in findings):
        return status
    missing = {f['metric'] for f in findings if f['status'] != 'OK'}
    if missing == {'conntrack_insert_failed', 'conntrack_drop', 'conntrack_early_drop'}:
        return 'LIMITED'
    return status


class Operation:
    def __init__(self, manager, args, name, host, user, profile, job):
        self.manager, self.args, self.name = manager, args, name
        self.sid, self.job = host['server_id'], job
        self.user, self.profile = user, profile
        self.root = im.ROOT / 'reports/operations' / job / self.sid
        self.receipt = dict(operation=job, server_id=self.sid, host=name, user=user, profile=profile,
                            action=args.action, stages=[], outcome='IN_PROGRESS')

    def record(self):
        save(self.root / 'receipt.json', self.receipt)

    def play(self, stage, playbook, proof=None, **extra):
        params = dict(deploy_target=self.name, deploy_user=self.user, **extra)
        if stage in ('deploy', 'preflight') and getattr(self.args, 'dns', None):
            params['cloudflare_dns_mode'] = self.args.dns
        if stage not in ('deploy', 'rotate', 'preflight'):
            params['ansible_user'] = self.user
            if self.args.user or self.args.provider_user:
                params['ansible_become'] = self.user != 'root'
        # Keep the effective inventory explicit, independent of automatic selection or shell overrides.
        command = ['ansible-playbook', '-i', str(self.manager.managed),
                   '--vault-password-file', str(self.manager.vault_file), 'playbooks/' + playbook + '.yml',
                   '--limit', self.name, '-e', json.dumps(params)]
        env = {k: v for k, v in os.environ.items() if not k.startswith('ANSIBLE_')}
        env['ANSIBLE_CONFIG'] = str(im.ROOT / 'ansible.cfg')
        # Bound SSH transport retries without replaying a play or the password exchange.
        if stage not in ('rotate', 'preflight'):
            env['ANSIBLE_SSH_RETRIES'] = '2'
            env['ANSIBLE_PIPELINING'] = 'True'
        self.receipt['stages'].append(dict(stage=stage, outcome='STARTED'))
        self.record()
        print(self.name, stage, flush=True)
        try:
            result = subprocess.run(command, cwd=im.ROOT, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=3600)
        except (OSError, subprocess.TimeoutExpired):
            raise Stop('RESULT_UNKNOWN') from None
        output = result.stdout.decode(errors='replace')
        if 'DISCOVERY_SYNC_RETRY' in output:
            self.receipt['discovery'] = 'DISCOVERY_SYNC_RETRY'
        if result.returncode or (proof and proof not in output):
            if stage == 'apply' and 'ADAPTIVE_CHANGED_' + self.job in output:
                raise Stop('APPLY_RECONNECT_REVIEW')
            for marker in ('HOST_IDENTITY_CHANGED', 'ONBOARDING_INCOMPLETE', 'PASSWORD_REQUIRED',
                           'DNS_PREFLIGHT_FAILED', 'NODE_CONFIG_REQUIRED', 'NODE_KEY_MISMATCH_MANUAL',
                           'NODE_KEY_MISMATCH', 'NODE_CONFIG_INVALID', 'NODE_KEY_REQUIRED', 'NODE_NOT_FOUND',
                           'NODE_NOT_READY', 'NODE_AMBIGUOUS', 'NODE_NAME_INVALID', 'NODE_CHECK_FAILED'):
                if marker in output:
                    raise Stop(marker)
            raise Stop(stage.upper() + '_FAILED')
        if stage == 'apply':
            require('ADAPTIVE_RESULT_' + self.job in output, 'RESULT_UNKNOWN')
        self.receipt['stages'][-1]['outcome'] = 'OK'
        self.record()
        return output

    def rotate(self, creds, current):
        require(bool(current), 'PASSWORD_REQUIRED')
        new = 'aA7!' + secrets.token_urlsafe(27)
        credential(self.manager, self.sid, pending_password=new)
        try:
            self.play('rotate', 'operations/initial-password', 'ROTATION_VERIFIED_' + self.sid)
        except Stop:
            raise Stop('ROTATION_REVIEW_REQUIRED') from None
        fields = dict(password=new, pending_password=None)
        if creds.get('become_password') == current or self.args.sudo_follows_login:
            fields['become_password'] = new
        credential(self.manager, self.sid, **fields)

    def verify(self, stage):
        self.play(stage, 'operations/verify-service', 'SERVICE_VERIFIED_' + self.sid)

    def audit(self, stage):
        path = self.root / stage
        self.play(stage, 'operations/audit', audit_report_dir=str(path), audit_sample_seconds=10)
        try:
            report = json.loads((path / (hashlib.sha256(self.name.encode()).hexdigest() + '.json')).read_bytes())
            require(report['host'] == self.name and not report['failed'] and not report['unreachable'], 'AUDIT_FAILED')
            return report['result']
        except (OSError, ValueError, TypeError, KeyError):
            raise Stop('AUDIT_FAILED') from None

    def optimize(self, mode):
        return self.play(mode, 'operations/optimize', optimize_hosts=self.name,
                         optimization_transaction=self.job, optimization_mode=mode,
                         optimization_workload_profile=self.profile)

    def tune(self):
        self.verify('baseline_service')
        before = self.audit('before')
        try:
            baseline = evidence(before)
        except InsufficientEvidence as error:
            self.receipt['baseline'] = str(error)
            raise Stop(str(error)) from None
        except (KeyError, TypeError, ValueError, ArithmeticError):
            raise Stop('BASELINE_INCOMPLETE') from None
        self.receipt['baseline'] = 'BASELINE_READY'
        self.optimize('report')
        output = self.optimize('apply')
        changed = 'ADAPTIVE_CHANGED_' + self.job in output
        self.receipt['changed'] = changed
        try:
            time.sleep(self.args.settle)
            self.verify('post_service')
            after = self.audit('after')
            decision = compare(before, after)
            self.receipt['comparison'] = decision
            require(decision == 'OK', decision)
            # Describe only the sampled RTT. This is not a throughput benchmark.
            improved = baseline['rtt'] > after['runtime']['median_tcp_rtt_ms'] * 1.5 + 5
            self.receipt['rtt_trend'] = 'IMPROVED' if improved else 'STABLE'
        except Stop as problem:
            if not changed:
                raise
            self.receipt['failure'] = str(problem)
            self.optimize('rollback')
            self.verify('recovery_service')
            decision = compare(before, self.audit('recovered'))
            self.receipt['recovery'] = decision
            require(decision == 'OK', 'RECOVERY_REVIEW_REQUIRED')
            raise Stop('ROLLED_BACK') from None

    def execute(self, effective):
        self.record()
        creds = effective.get('vault_host_credentials', {}).get(self.sid, {})
        try:
            require(not creds.get('pending_password'), 'ROTATION_REVIEW_REQUIRED')
            if self.args.action == 'deploy':
                self.play('preflight', 'operations/deploy-preflight', 'PREFLIGHT_OK_' + self.sid)
            if self.args.expired:
                self.rotate(creds, creds.get('password', effective.get('vault_ansible_password')))
            if self.args.action == 'deploy':
                self.play('deploy', 'deploy', 'SERVICE_VERIFIED_' + self.sid)
            if self.args.action == 'watch':
                self.verify('service')
                sample = self.audit('watch')
                self.receipt['health'] = watch_health(sample)
                if self.receipt['health'] == 'LIMITED':
                    print(self.name, 'LIMITED: conntrack event counters unavailable')
                require(self.receipt['health'] in ('OK', 'LIMITED'), 'WATCH_REVIEW')
            if self.args.action == 'tune' or self.args.tune:
                self.tune()
            self.receipt['outcome'] = 'OK'
        except Stop as error:
            self.receipt['outcome'] = str(error)
            raise
        finally:
            self.record()
            print(self.name, self.receipt['outcome'], self.receipt.get('discovery', ''), self.root)
            if self.args.annotations:
                try:
                    save(self.root.parents[1] / 'outbox' / (self.job + '-' + self.sid + '.json'),
                         dict(operation=self.job, server_id=self.sid, time=int(time.time()*1000),
                              outcome=self.receipt['outcome']))
                except (OSError, im.local.BackupError):
                    print('ANNOTATION_QUEUE_RETRY')


def run(args, manager):
    require(manager.active_path() == manager.managed, 'MANAGED_YAML_REQUIRED')
    data = manager.load()
    effective = im.effective_inventory(manager.managed, manager.vault_file)
    variables = effective['_meta']['hostvars']
    hosts = data['hosts'] if args.action == 'decommission-preview' else im.managed_hosts(data)
    names = select(args.limit, hosts, effective)
    require(not args.expired or (args.action == 'deploy' and len(names) == 1), 'SINGLE_HOST_ROTATION_REQUIRED')
    require(not args.sudo_follows_login or args.expired, 'ROTATION_REQUIRED')
    require(not getattr(args, 'dns', None) or args.action == 'deploy', 'INVALID_DNS_REQUEST')
    require(not args.tune or args.action == 'deploy', 'INVALID_TUNING_REQUEST')
    require(not args.user or len(names) == 1, 'SINGLE_HOST_OVERRIDE_REQUIRED')
    require(5 <= args.settle <= 600, 'INVALID_SETTLE')
    job = uuid.uuid4().hex
    operations = []
    for name in waves(names, hosts):
        host = hosts[name]
        if args.action == 'decommission-preview':
            print(name, 'DNS: review', name.lower(), 'Monitoring: remove exporter target',
                  'Aliases: review controller SSH config', 'Credentials: review Vault/key references', host['server_id'])
            continue
        require(name in variables and variables[name].get('server_id') == host['server_id'], 'HOST_IDENTITY_CHANGED')
        require(not args.expired or im.verified_host_identity(host), 'PIN_REQUIRED_FOR_ROTATION')
        user = args.user or variables[name].get('ansible_user', 'root')
        hint = manager.profiles()['provider'].get(host.get('server_provider', 'custom'), ['root'])[0]
        if args.expired:
            require(host.get('controller_auth_mode') != 'ssh_key', 'PASSWORD_REQUIRED')
        if args.provider_user:
            require(not args.user and host.get('server_provider') in manager.profiles()['provider'], 'UNKNOWN_PROVIDER')
            user = hint
        require(re.fullmatch('[a-z_][a-z0-9_-]{0,31}', user), 'INVALID_USER')
        profile = None
        if args.action == 'tune' or args.tune:
            profile = PROFILES.get(args.profile or host.get('performance_profile'))
            require(profile, 'APPROVED_PROFILE_REQUIRED')
        if args.action == 'deploy':
            print(name, 'DNS mode', args.dns or variables[name].get('cloudflare_dns_mode', 'required'))
        print(name, 'pool', host.get('server_pool', 'default'), 'user', user, 'provider hint', hint,
              'profile', profile or 'off', 'trust', host['controller_trust_mode'])
        operations.append(Operation(manager, args, name, host, user, profile, job))
    if args.execute and operations:
        im.private_read(manager.vault_file)
        for operation in operations:
            operation.execute(variables[operation.name])
    elif operations:
        print('PLAN ONLY. Review targets and pass --execute to proceed.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['deploy', 'watch', 'tune', 'decommission-preview'])
    parser.add_argument('--limit', required=True, help='Exact aliases separated by commas. First is the canary.')
    parser.add_argument('--inventory-dir', type=Path, default=im.ROOT / 'inventory')
    parser.add_argument('--vault-password-file', type=Path)
    parser.add_argument('--user')
    parser.add_argument('--dns', choices=['required', 'optional', 'disabled'], help='Override DNS policy for this deployment only.')
    parser.add_argument('--profile', choices=sorted(PROFILES))
    parser.add_argument('--settle', type=int, default=30)
    for name in ('execute', 'provider-user', 'expired', 'sudo-follows-login', 'tune', 'annotations'):
        parser.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    manager = im.Manager(args.inventory_dir, args.vault_password_file)
    manager.vault_file = manager.vault_file.absolute()
    try:
        with im.inventory_lock(manager.directory):
            run(args, manager)
    except Stop as error:
        print(str(error), file=sys.stderr)
        return 2
    except (OSError, im.local.BackupError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('CONTROLLER_REVIEW_REQUIRED', file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    sys.exit(main())
