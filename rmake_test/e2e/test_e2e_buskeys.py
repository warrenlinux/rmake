"""
Fast checks (no driver run, no CAP_SYS_ADMIN) of the bus private key scan in
the shared host library (extra/rmake-host.sh): its rmake_scan_files finds a
key line planted in a file, the driver builds the pattern file all its
scanners use with the library's rmake_secret_pattern (password and key
lines), and none of it prints key data.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DRIVER = os.path.join(HERE, 'driver.sh')
LIB = os.path.join(ROOT, 'extra', 'rmake-host.sh')
SCRIPT = os.path.join(ROOT, 'commands', 'rmake-bus-certs')


def _certs(tmp_path):
    env = dict(os.environ, PYTHONPATH=ROOT)
    bus = tmp_path / 'buscerts'
    for args in (['ca', bus], ['server', bus], ['node', bus, 'e2e-node'],
                 ['client', bus, 'cli']):
        subprocess.run([sys.executable, SCRIPT] + [str(a) for a in args],
                       check=True, capture_output=True, env=env,
                       stdin=subprocess.DEVNULL)
    pat = tmp_path / 'pattern'
    subprocess.run([sys.executable, SCRIPT, 'key-pattern', str(bus),
                    str(pat)], check=True, capture_output=True, env=env,
                   stdin=subprocess.DEVNULL)
    return bus, pat


def _scanFiles(pat, *paths):
    r = subprocess.run(['bash', '-c', 'source "$1"; shift; rmake_scan_files "$@"',
                        'x', LIB, str(pat)] + [str(p) for p in paths],
                       capture_output=True, text=True,
                       stdin=subprocess.DEVNULL)
    return r.stdout.split()


def test_scan_finds_a_planted_bus_key_line(tmp_path):
    bus, pat = _certs(tmp_path)
    logs = tmp_path / 'logs'
    logs.mkdir()
    (logs / 'clean.log').write_text('started\n-----BEGIN PRIVATE KEY-----\n==\n')
    assert _scanFiles(pat, logs) == []
    body = [l for l in (bus / 'e2e-node.key').read_text().splitlines()
            if len(l) == 64]
    (logs / 'leak.log').write_text('config dump: %s\n' % body[0])
    assert _scanFiles(pat, logs) == [str(logs / 'leak.log')]
    # and every key in the certificate directory itself
    assert sorted(_scanFiles(pat, bus)) == sorted(
        str(p) for p in bus.glob('*.key'))


def _secretPattern(out, pw, bus):
    env = dict(os.environ, RMAKE_SRC=ROOT, PYTHONPATH=ROOT)
    return subprocess.run(['bash', '-c', 'source "$1"; rmake_secret_pattern "$2" "$3" "$4"',
                           'x', LIB, str(out), str(pw), str(bus)], env=env,
                          capture_output=True, text=True,
                          stdin=subprocess.DEVNULL)


def test_secret_pattern_holds_password_and_key_lines(tmp_path):
    bus, _ = _certs(tmp_path)
    pw = tmp_path / 'pw'
    pw.write_text('hunter-%s\n' % os.getpid())
    out = tmp_path / 'pattern'
    r = _secretPattern(out, pw, bus)
    assert r.returncode == 0, r.stderr
    assert r.stdout == ''
    assert (out.stat().st_mode & 0o777) == 0o600
    lines = out.read_text().splitlines()
    assert lines[0] == 'hunter-%s' % os.getpid()
    assert len(lines) > 3
    # no key material: it fails and leaves no pattern file
    for k in bus.glob('*.key'):
        k.unlink()
    out.unlink()
    r = _secretPattern(out, pw, bus)
    assert r.returncode != 0 and not out.exists()
    assert 'no bus key material' in r.stderr


def test_driver_uses_the_shared_pattern_and_scanners():
    text = open(DRIVER).read()
    assert 'rmake_secret_pattern "$SCRATCH/pattern" "$PWFILE" "$BUS"' in text
    assert 'buskey-control' in text
    # one implementation: the driver defines none of the scanners itself
    for name in ('scan_files', 'scan_db', 'scan_argv', 'sqlite_files',
                 'check_bus_bind'):
        defined = re.search(r'^%s\(\) \{' % name, text, re.M)
        assert (name == 'check_bus_bind') == bool(defined), name
