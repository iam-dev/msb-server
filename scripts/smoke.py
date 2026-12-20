"""Exercise the built dashboard and CLI on disposable team and local instances."""
import json
import os
import re
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen


def check_dashboard(origin):
    with urlopen(origin + '/', timeout=10) as res:
        assert res.headers.get_content_type() == 'text/html'
        page = res.read().decode('utf-8')
    assert 'id="root"' in page
    # Match the entry files emitted by Vite. Check the actual hashed paths in
    # the packaged HTML, independent of any build directory on this machine.
    entries = re.findall(r'(?:src|href)="(/assets/[^"/]+[.](?:js|css))"', page)
    expected = {'.js': {'application/javascript', 'text/javascript'}, '.css': {'text/css'}}
    assert {Path(entry).suffix for entry in entries} == set(expected), entries
    for entry in entries:
        with urlopen(origin + entry, timeout=10) as res:
            assert res.headers.get_content_type() in expected[Path(entry).suffix], entry
            assert res.read().strip(), entry


def run(directory, mode, binaries):
    server = binaries / 'msb-server'
    client = binaries / 'msbctl'
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    addr = f'127.0.0.1:{port}'
    url = f'http://{addr}'
    data = directory / mode
    base = [server, '--data-dir', data]
    password = secrets.token_urlsafe(32)
    if mode == 'serve':
        subprocess.run([*base, 'init-admin', 'admin', '--password-stdin'],
                       input=password, text=True, check=True)
    master = directory / f'{mode}.key'
    master.write_bytes(secrets.token_bytes(32))
    master.chmod(0o600)
    args = [*base, mode, '--listen', addr, '--demo', '--master-key-file', master]
    if mode == 'local':
        args.extend(['--no-open', '--audit-retention-days', '210'])
    process = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)
    env = dict(os.environ, XDG_CONFIG_HOME=str(directory / 'client'))

    def cli(*args, stdin='', fail=None):
        result = subprocess.run([client, *args], env=env, text=True, input=stdin,
                                capture_output=True, timeout=30)
        if fail is not None:
            assert result.returncode and str(fail) in result.stderr, result.stderr
            return result.stderr.strip()
        assert result.returncode == 0, result.stderr
        return result.stdout.strip()

    def post(path, body):
        return json.loads(cli('api', 'POST', path, '--json', '-', stdin=json.dumps(body)))

    try:
        for _ in range(300):
            if process.poll() is not None:
                raise RuntimeError('service exited before readiness')
            try:
                with urlopen(url + '/api/v1/status', timeout=1) as res:
                    assert json.load(res)['mode'] == ('server' if mode == 'serve' else mode)
                break
            except OSError:
                time.sleep(.1)
        else:
            raise TimeoutError('no API response')
        check_dashboard(url)
        cli('instance', mode, url)
        if mode == 'local':
            token = process.stdout.readline().strip().split('#token=')[1]
            cli('login', '--stdin', stdin=token)
        else:
            cli('login', 'admin', '--stdin', stdin=password)
        assert json.loads(cli('overview'))['runtime'] == 'demo'
        settings = json.loads(cli('api', 'GET', 'settings'))
        assert settings['audit_retention_days'] == (210 if mode == 'local' else 180)
        assert settings['audit_retention_locked'] == (mode == 'local')
        assert settings['gateway_audit_retention_days'] == 30
        assert settings['gateway_audit_retention_locked'] is False
        if mode == 'local':
            locked = dict(version=settings['version'], audit_retention_days=180)
            cli('api', 'PUT', 'settings', '--json', json.dumps(locked), fail=409)
        update = dict(version=settings['version'], gateway_audit_retention_days=45)
        cli('api', 'PUT', 'settings', '--json', json.dumps(update))
        cli('api', 'PUT', 'settings', '--json', json.dumps(update), fail=409)
        saved = json.loads(cli('api', 'GET', 'settings'))
        assert saved['gateway_audit_retention_days'] == 45
        assert saved['audit_retention_days'] == settings['audit_retention_days']
        assert saved['version'] == settings['version'] + 1
        capacity = dict(version=settings['version'], max_cpu=27)
        cli('api', 'PUT', 'settings', '--json', json.dumps(capacity), fail=409)
        assert json.loads(cli('api', 'GET', 'settings')) == saved
        capacity['version'] = saved['version']
        applied = json.loads(cli('api', 'PUT', 'settings', '--json', json.dumps(capacity)))
        assert applied['max_cpu'] == 27 and applied['version'] == saved['version'] + 1
        assert applied['gateway_audit_retention_days'] == 45
        # A disabled synthetic provider keeps package verification fully offline.
        provider = post('providers', dict(name='offline', url='https://provider.example.org/v1',
                                          enabled=False, key=secrets.token_urlsafe(32)))
        post('models', dict(name='sample', provider_id=provider['id'], upstream='upstream',
                            public=True, request_limit=7))
        [model] = json.loads(cli('models'))
        assert model['request_limit'] == 7 and model['requests_used'] == 0
        assert model['daily_limit'] == model['used'] == 0
        gateway = json.loads(cli('api', 'GET', 'gateway'))
        assert gateway['requests_last_minute'] == gateway['requests'] == gateway['errors'] == 0
        policy = post('policies', dict(name='private', default='deny', rules=[]))
        template = post('templates', dict(name='alpine', image='alpine:latest', cpu=1,
                                          memory_mb=256, policy_id=policy['id'], public=True))
        box = json.loads(cli('sandbox', 'create', 'alice', template['id']))['id']
        # The demo cache is private to this process and never contacts a registry.
        disposable = 'registry.example.org/cache:disposable'
        unused = 'registry.example.org/cache:unused'
        for ref in [disposable, unused]:
            assert json.loads(cli('images', 'pull', ref))['reference'] == ref
        cli('images', 'remove', 'alpine:latest', fail=409)
        cli('images', 'remove', disposable)
        cli('images', 'remove', disposable, fail=404)
        removals = json.loads(cli('api', 'GET', 'audit?q=image.remove'))
        assert [row['outcome'] for row in removals] == ['error', 'started', 'success', 'started', 'denied']
        for result, intent in [(removals[0], removals[1]), (removals[2], removals[3])]:
            assert result['versions']['operation'] == intent['versions']['operation']
        assert disposable not in json.dumps(removals)
        assert json.loads(cli('images', 'prune')) == [unused]
        assert json.loads(cli('images', 'prune')) == []
        [protected] = json.loads(cli('images'))
        assert protected['reference'] == 'docker.io/library/alpine:latest'
        assert protected['templates'] == ['alpine'] and protected['sandboxes'] == ['alice']
        # A stale launch request must never stop an active sandbox.
        stale_launch = 'aed2485c-d8cf-4bbf-9f32-f1fa83193aaa'
        cli('sandbox', 'cancel', box, stale_launch, fail=409)
        assert json.loads(cli('sandbox', 'show', box))['state'] == 'running'
        source, copy = data / 'sample', data / 'copy'
        source.write_bytes(bytes(range(256)))
        remote = f'{box}:/tmp/sample'
        cli('cp', str(source), remote)
        cli('cp', remote, str(copy))
        assert source.read_bytes() == copy.read_bytes()
        unaffected_policy = post('policies', dict(name='separate', default='deny', rules=[]))
        unaffected_template = post('templates', dict(name='separate', image='alpine:latest',
                                                     cpu=1, memory_mb=256,
                                                     policy_id=unaffected_policy['id']))
        unaffected_box = json.loads(cli('sandbox', 'create', 'separate', unaffected_template['id']))['id']
        for selected in (policy, unaffected_policy):
            cli('api', 'PUT', 'policies/' + selected['id'], '--json', json.dumps(selected))
        scope = 'sandboxes/restart-outdated?kind=policies&id=' + policy['id']
        restarted = post(scope, None)
        assert restarted == [box], restarted
        assert json.loads(cli('sandbox', 'show', unaffected_box))['outdated'] is True
        assert post(scope, None) == []
        assert post('sandboxes/restart-outdated', None) == [unaffected_box]
        cli('api', 'POST', 'sandboxes/restart-outdated?kind=policies', fail=400)
        cli('sandbox', 'stop', unaffected_box)
        cli('sandbox', 'delete', unaffected_box)
        if mode == 'serve':
            user = post('users', dict(username='guest', password=password))
            stop_user = 'users/' + user['id'] + '/stop-sandboxes'
            team = post('groups', dict(name='engineering'))
            cli('api', 'PUT', f"groups/{team['id']}/members/{user['id']}")
            group_limit = 'quotas/groups/' + team['id']
            user_limit = 'quotas/users/' + user['id']
            cli('api', 'PUT', group_limit, '--json', '{"count":1}')
            assert json.loads(cli('api', 'GET', 'quotas'))['groups'][team['id']] == {'count': 1}
            cli('instance', 'guest', url)
            cli('login', 'guest', '--stdin', stdin=password)
            assert json.loads(cli('sandbox', 'list')) == []
            [visible] = json.loads(cli('images'))
            assert visible['sandboxes'] == [] and visible['templates'] == ['alpine']
            cli('images', 'pull', disposable, fail=403)
            cli('images', 'remove', 'alpine:latest', fail=403)
            cli('images', 'prune', fail=403)
            [granted] = json.loads(cli('models'))
            assert granted['requests_used'] == 0 and granted['request_limit'] == 7
            assert not {'provider_id', 'upstream', 'users', 'groups'} & granted.keys()
            for suffix in ['', '/logs', '/files?path=/']:
                cli('api', 'GET', 'sandboxes/' + box + suffix, fail=404)
            # Exercise the WebSocket handshake directly with the peer's bearer.
            cli('term', box, fail=404)
            cli('sandbox', 'cancel', box, stale_launch, fail=404)
            # Reject peer writes and host mounts. User input cannot widen policy.
            for method in ('PUT', 'DELETE'):
                cli('api', method, 'sandboxes/' + box + '/files?path=/tmp/sample', fail=404)
            cli('api', 'POST', 'sandboxes', '--json', json.dumps(dict(
                name='mount', template_id=template['id'], mounts=[dict(host='/', guest='/host')]
            )), fail=403)
            guest = post('sandboxes', dict(name='guestbox', template_id=template['id'],
                                           default='allow', rules=[dict(action='allow', host='example.org')]))
            assert guest['default'] == 'deny' and guest['rules'] == []
            guest_id = guest['id']
            cli('sandbox', 'create', 'guestother', template['id'], fail=409)
            cli('api', 'PUT', user_limit, '--json', '{"count":2}', fail=403)
            cli('api', 'GET', 'audit?q=sandbox', fail=403)
            cli('api', 'GET', 'settings', fail=403)
            cli('api', 'PUT', 'settings', '--json', json.dumps(update), fail=403)
            cli('instance', mode)
            cli('api', 'PUT', user_limit, '--json', '{"count":2}')
            tokens = json.loads(cli('api', 'GET', 'tokens?user_id=' + user['id']))
            assert len(tokens) == 1 and tokens[0]['last_used_at'] and 'token' not in tokens[0]
            cli('instance', 'guest')
            guest_other = json.loads(cli('sandbox', 'create', 'guestother', template['id']))['id']
            cli('api', 'POST', stop_user, fail=403)
            cli('api', 'POST', scope, fail=403)
            cli('instance', mode)
            cli('api', 'GET', 'sandboxes/' + guest_id + '/files?path=/')
            cli('instance', 'guest')
            access = json.loads(cli('sandbox', 'show', guest_id))['last_admin_access']
            assert access['by'] == 'admin' and access['action'] == 'files.read'
            cli('instance', mode)
            cli('sandbox', 'logs', guest_id)
            cli('instance', 'guest')
            access = json.loads(cli('sandbox', 'show', guest_id))['last_admin_access']
            assert access['by'] == 'admin' and access['action'] == 'sandbox.logs', access
            assert json.loads(cli('sandbox', 'gateway-refusals', guest_id)) == []
            cli('sandbox', 'gateway-refusals', box, fail=404)
            cli('instance', mode)
            assert json.loads(cli('sandbox', 'gateway-refusals', guest_id)) == []
            assert sorted(post(stop_user, None)) == sorted([guest_id, guest_other])
            assert post(stop_user, None) == []
            assert json.loads(cli('sandbox', 'show', box))['state'] == 'running'
            recent = json.loads(cli('api', 'GET', 'audit?q=user.stop_sandboxes&limit=1'))
            assert len(recent) == 1 and recent[0]['target'] == user['id']
            older = json.loads(cli('api', 'GET', 'audit?q=user.stop_sandboxes&limit=1&before='
                                   + recent[0]['id']))
            assert len(older) == 1 and older[0]['action'] == 'user.stop_sandboxes'
            assert older[0]['id'] != recent[0]['id']
            cli('instance', 'guest')
            assert json.loads(cli('sandbox', 'show', guest_id))['state'] == 'stopped'
            cli('sandbox', 'start', guest_id)
            cli('instance', mode)
            for value in [False, True]:
                cli('api', 'PATCH', 'users/' + user['id'], '--json', json.dumps(dict(active=value)))
            for _ in range(100):
                if json.loads(cli('sandbox', 'show', guest_id))['state'] == 'stopped':
                    break
                time.sleep(.1)
            else:
                raise AssertionError('disabled workload survived')
            cli('sandbox', 'start', guest_id)
            restricted = dict(template, public=False)
            cli('api', 'PUT', 'templates/' + template['id'], '--json', json.dumps(restricted))
            partial = cli('api', 'POST', scope, fail=503)
            outcome = json.loads(partial[partial.index('{'):])
            assert outcome['completed'] == [box], outcome
            assert outcome['affected'] == [guest_id], outcome
            assert json.loads(cli('sandbox', 'show', guest_id))['state'] == 'stopped'
        else:
            assert json.loads(cli('sandbox', 'gateway-refusals', box)) == []
            cli('api', 'POST', 'users/local/stop-sandboxes', fail=404)
            cli('api', 'GET', 'quotas', fail=404)
        cli('sandbox', 'stop', box)
        cli('sandbox', 'start', box)
        cli('sandbox', 'stop', box)
        cli('sandbox', 'delete', box)
        cli('logout')
        print(mode, 'smoke passed')
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


if __name__ == '__main__':
    binaries = Path(sys.argv[1] if len(sys.argv) > 1 else 'target/debug').resolve()
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ('local', 'serve'):
            run(Path(tmp), mode, binaries)
