"""Exercise the built dashboard and CLI on disposable team and local instances."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

binaries = Path(sys.argv[1] if len(sys.argv) > 1 else 'target/debug').resolve()
server = binaries / 'msb-server'
client = binaries / 'msbctl'


def run(directory, mode):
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
    args = [*base, mode, '--listen', addr, '--demo']
    if mode == 'local':
        args.append('--no-open')
    process = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)
    env = dict(os.environ, XDG_CONFIG_HOME=str(directory / 'client'))

    def cli(*args, stdin='', fail=False):
        result = subprocess.run([client, *args], env=env, text=True, input=stdin,
                                capture_output=True, timeout=30)
        if fail:
            assert result.returncode and '404' in result.stderr, result.stderr
        else:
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
        with urlopen(url + '/') as res:
            assert b'id="root"' in res.read()
        cli('instance', mode, url)
        if mode == 'local':
            token = process.stdout.readline().strip().split('#token=')[1]
            cli('login', '--stdin', stdin=token)
        else:
            cli('login', 'admin', '--stdin', stdin=password)
        assert json.loads(cli('overview'))['runtime'] == 'demo'
        policy = post('policies', dict(name='private', default='deny', rules=[]))
        template = post('templates', dict(name='alpine', image='alpine:latest', cpu=1,
                                          memory_mb=256, policy_id=policy['id'], public=True))
        box = json.loads(cli('sandbox', 'create', 'alice', template['id']))['id']
        source, copy = data / 'sample', data / 'copy'
        source.write_bytes(bytes(range(256)))
        remote = f'{box}:/tmp/sample'
        cli('cp', str(source), remote)
        cli('cp', remote, str(copy))
        assert source.read_bytes() == copy.read_bytes()
        if mode == 'serve':
            user = post('users', dict(username='guest', password=password))
            cli('instance', 'guest', url)
            cli('login', 'guest', '--stdin', stdin=password)
            assert json.loads(cli('sandbox', 'list')) == []
            for suffix in ['', '/logs', '/files?path=/']:
                cli('api', 'GET', 'sandboxes/' + box + suffix, fail=True)
            # Exercise the WebSocket handshake directly with the peer's bearer.
            cli('term', box, fail=True)
            guest_id = json.loads(cli('sandbox', 'create', 'guestbox', template['id']))['id']
            cli('instance', mode)
            for value in [False, True]:
                cli('api', 'PATCH', 'users/' + user['id'], '--json', json.dumps(dict(active=value)))
            for _ in range(100):
                if json.loads(cli('sandbox', 'show', guest_id))['state'] == 'stopped':
                    break
                time.sleep(.1)
            else:
                raise AssertionError('disabled workload survived')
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
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ('local', 'serve'):
            run(Path(tmp), mode)
