"""commands/rmake-bus-certs (rmake/lib/buscerts.py): the CA and certificates
of the message bus, with the right modes, names and a working TLS handshake.

The keys made here are throwaway files in pytest's temporary directory."""
import os
import socket
import ssl
import subprocess
import sys
import threading

import pytest

from rmake.lib import buscerts
from rmake.messagebus import bustls

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, 'commands', 'rmake-bus-certs')


def run(*args, check=True):
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(
        [ROOT] + [p for p in os.environ.get('PYTHONPATH', '').split(
            os.pathsep) if p]))
    r = subprocess.run([sys.executable, SCRIPT] + [str(a) for a in args],
                       stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, env=env)
    if check:
        assert r.returncode == 0, r.stderr
    return r


def openssl(*args):
    r = subprocess.run(['openssl'] + list(args), stdin=subprocess.DEVNULL,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout


def mode(path):
    return os.stat(str(path)).st_mode & 0o7777


def sans(cert):
    out = openssl('x509', '-noout', '-ext', 'subjectAltName', '-in',
                  str(cert))
    entries = out.split('\n', 1)[1]
    return sorted(e.strip() for e in entries.split(',') if e.strip())


def subject(cert):
    out = openssl('x509', '-noout', '-subject', '-in', str(cert))
    return out.strip().split('=', 1)[1].strip().replace('CN = ', 'CN=')


@pytest.fixture
def bus(tmp_path):
    d = tmp_path / 'bus'
    run('ca', d)
    return d


def keyLines(d):
    lines = []
    for p in sorted(d.glob('*.key')):
        lines += [l for l in p.read_text().splitlines() if len(l) == 64]
    return lines


def test_ca_creates_private_directory_and_files(tmp_path):
    d = tmp_path / 'new'
    r = run('ca', d)
    assert mode(d) == 0o700
    assert mode(d / 'ca.key') == 0o600
    assert mode(d / 'ca.crt') & 0o022 == 0
    assert r.stdout.split() == [str(d / 'ca.crt'), str(d / 'ca.key')]
    assert 'CA:TRUE' in openssl('x509', '-noout', '-ext', 'basicConstraints',
                                '-in', str(d / 'ca.crt'))


def test_existing_ca_is_not_overwritten_without_force(bus):
    before = (bus / 'ca.key').read_bytes()
    r = run('ca', bus, check=False)
    assert r.returncode != 0 and 'exists' in r.stderr
    assert (bus / 'ca.key').read_bytes() == before
    run('ca', bus, '--force')
    assert (bus / 'ca.key').read_bytes() != before
    assert mode(bus / 'ca.key') == 0o600


@pytest.mark.parametrize('names, extra, expect', [
    ([], [], ['DNS:localhost', 'IP Address:127.0.0.1']),
    (['bus.example', '10.1.2.3'], [],
     ['DNS:bus.example', 'DNS:localhost', 'IP Address:10.1.2.3',
      'IP Address:127.0.0.1']),
    (['bus.example', '10.1.2.3', 'localhost'], ['--no-default-names'],
     ['DNS:bus.example', 'DNS:localhost', 'IP Address:10.1.2.3']),
    (['bus.example', 'fd00::1'], ['--no-default-names'],
     ['DNS:bus.example', 'IP Address:FD00:0:0:0:0:0:0:1']),
])
def test_server_certificate_names(bus, names, extra, expect):
    run('server', bus, *(extra + names))
    assert sans(bus / 'server.crt') == expect
    openssl('verify', '-CAfile', str(bus / 'ca.crt'),
            str(bus / 'server.crt'))
    assert mode(bus / 'server.key') == 0o600
    assert mode(bus / 'server.crt') & 0o022 == 0


def test_server_without_any_name_is_refused(bus):
    r = run('server', bus, '--no-default-names', check=False)
    assert r.returncode != 0 and 'name' in r.stderr
    assert not (bus / 'server.crt').exists()


@pytest.mark.parametrize('cmd', ['node', 'client'])
def test_node_and_client_certificates(bus, cmd):
    r = run(cmd, bus, 'build-1')
    assert r.stdout.split() == [str(bus / 'build-1.crt'),
                                str(bus / 'build-1.key')]
    assert subject(bus / 'build-1.crt') == 'CN=build-1'
    assert sans(bus / 'build-1.crt') == ['DNS:build-1']
    openssl('verify', '-CAfile', str(bus / 'ca.crt'),
            str(bus / 'build-1.crt'))
    assert mode(bus / 'build-1.key') == 0o600
    # a node certificate is not a CA
    assert 'CA:FALSE' in openssl('x509', '-noout', '-ext',
                                 'basicConstraints', '-in',
                                 str(bus / 'build-1.crt'))


@pytest.mark.parametrize('name', ['../x', 'a/b', '-x', '', '.hidden',
                                  'a b', 'x' * 65, 'a;b'])
def test_bad_names_are_refused(bus, name):
    # after "--" so that argparse does not take '-x' for an option
    for cmd in ('node', 'client'):
        r = run(cmd, bus, '--', name, check=False)
        assert r.returncode != 0 and 'bad name' in r.stderr
    r = run('server', bus, '--', name, check=False)
    assert r.returncode != 0 and 'bad name' in r.stderr
    assert run('node', bus, name, check=False).returncode != 0
    assert sorted(p.name for p in bus.iterdir()) == ['ca.crt', 'ca.key']
    assert not os.path.exists(str(bus.parent / 'x.crt'))


def test_certificates_need_a_ca(tmp_path):
    d = tmp_path / 'empty'
    d.mkdir(mode=0o700)
    r = run('node', d, 'n1', check=False)
    assert r.returncode != 0 and 'ca.crt' in r.stderr


@pytest.mark.parametrize('bad', [0o755, 0o750, 0o701])
def test_open_directory_is_refused(tmp_path, bad):
    d = tmp_path / 'open'
    d.mkdir()
    os.chmod(str(d), bad)
    r = run('ca', d, check=False)
    assert r.returncode != 0 and '0700' in r.stderr
    assert os.listdir(str(d)) == []


def test_umask_is_closed_even_when_the_caller_is_open(bus):
    old = os.umask(0)
    try:
        run('node', bus, 'n2')
    finally:
        os.umask(old)
    assert mode(bus / 'n2.key') == 0o600
    # created under umask 077 whatever the caller's umask: closed from the start
    assert mode(bus / 'n2.crt') & 0o077 == 0
    assert mode(bus / 'ca.key') == 0o600


def test_output_has_only_paths_and_no_key_material(bus):
    outputs = []
    outputs.append(run('server', bus, 'bus.example'))
    outputs.append(run('node', bus, 'n1'))
    outputs.append(run('client', bus, 'cli'))
    outputs.append(run('ca', bus, '--force'))
    outputs.append(run('node', bus, 'ghost', '--days', 'x', check=False))
    lines = keyLines(bus)
    assert lines
    for r in outputs:
        for line in r.stdout.splitlines():
            assert line.startswith(str(bus) + os.sep), line
        for line in lines:
            assert line not in r.stdout and line not in r.stderr
        assert 'PRIVATE KEY' not in r.stdout + r.stderr


def grepCount(pattern, path):
    r = subprocess.run(['grep', '-cF', '-f', str(pattern), str(path)],
                       capture_output=True, text=True)
    return r.stdout.strip()


def test_key_pattern_finds_planted_keys_and_skips_the_rest(bus, tmp_path):
    run('server', bus)
    run('node', bus, 'n1')
    pat = tmp_path / 'pattern'
    r = run('key-pattern', bus, pat)
    assert r.stdout.split() == [str(pat)]
    assert mode(pat) == 0o600
    written = pat.read_text().splitlines()
    assert written and set(written) == set(keyLines(bus))
    assert all(len(l) == 64 and not l.startswith('-') for l in written)
    # one pattern line per full body line of every key, CA included
    assert len(written) == len(keyLines(bus))
    victim = (bus / 'n1.key').read_text().splitlines()[1]
    log = tmp_path / 'fake.log'
    log.write_text('noise\nkey was %s here\n=\n-----END PRIVATE KEY-----\n'
                   % victim)
    assert grepCount(pat, log) == '1'
    clean = tmp_path / 'clean.log'
    clean.write_text('nothing\n==\n-----BEGIN PRIVATE KEY-----\n'
                     '-----END PRIVATE KEY-----\n')
    assert grepCount(pat, clean) == '0'


def test_key_pattern_fails_without_keys(tmp_path):
    d = tmp_path / 'nokeys'
    d.mkdir(mode=0o700)
    r = run('key-pattern', d, tmp_path / 'p', check=False)
    assert r.returncode != 0
    assert not (tmp_path / 'p').exists()


# -- the produced files work with the bus's TLS contexts --------------------

def tlsFor(d, name, ca=None):
    """BusTls of the certificate NAME in directory d, trusting ca (a
    directory; default d)."""
    return bustls.BusTls(str(d / (name + '.crt')), str(d / (name + '.key')),
                         str((ca or d) / 'ca.crt'))


def handshake(serverTls, clientTls, host='127.0.0.1'):
    """One TLS handshake on loopback.  Returns (peer names the server saw or
    the server's error, client error or None)."""
    sctx = bustls.makeServerContext(serverTls)
    cctx = bustls.makeClientContext(clientTls)
    lsock = socket.socket()
    lsock.bind(('127.0.0.1', 0))
    lsock.listen(1)
    port = lsock.getsockname()[1]
    result = {}

    def serve():
        conn, _ = lsock.accept()
        conn.settimeout(5)
        try:
            with sctx.wrap_socket(conn, server_side=True) as s:
                result['names'] = bustls.peerNames(s.getpeercert())
                s.sendall(b'x')
        except (ssl.SSLError, OSError) as err:
            result['error'] = err

    t = threading.Thread(target=serve)
    t.start()
    cerr = None
    try:
        raw = socket.create_connection(('127.0.0.1', port), timeout=5)
        with cctx.wrap_socket(raw, server_hostname=host) as c:
            c.recv(1)
    except (ssl.SSLError, OSError) as err:
        cerr = err
    t.join(10)
    lsock.close()
    return result, cerr


@pytest.mark.parametrize('host', ['127.0.0.1', 'localhost'])
def test_handshake_with_the_produced_files(bus, host):
    run('server', bus)
    run('node', bus, 'node-7')
    srv = tlsFor(bus, 'server')
    node = tlsFor(bus, 'node-7')
    result, cerr = handshake(srv, node, host)
    assert cerr is None and 'error' not in result
    assert 'node-7' in result['names']


def test_client_certificate_from_another_ca_is_refused(bus, tmp_path):
    other = tmp_path / 'other'
    run('ca', other)
    run('node', other, 'node-7')
    run('server', bus)
    srv = tlsFor(bus, 'server')
    stranger = tlsFor(other, 'node-7', ca=bus)
    result, cerr = handshake(srv, stranger)
    assert 'names' not in result
    assert result.get('error') is not None or cerr is not None


def test_server_name_outside_the_certificate_is_refused(bus):
    run('server', bus, '--no-default-names', 'bus.example')
    run('node', bus, 'n1')
    srv = tlsFor(bus, 'server')
    node = tlsFor(bus, 'n1')
    result, cerr = handshake(srv, node, '127.0.0.1')
    assert cerr is not None


def test_library_helpers_used_by_the_tests_make_short_lived_certs(tmp_path):
    cert, key = str(tmp_path / 'c.crt'), str(tmp_path / 'c.key')
    buscerts.makeCa(cert, key, 'x', days=2)
    assert mode(key) == 0o600
