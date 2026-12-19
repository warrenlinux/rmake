"""
Fast checks (no driver run, no CAP_SYS_ADMIN) of the bus private key scan in
driver.sh: its scan_files finds a key line planted in a file, the driver adds
the key pattern to the pattern file all its scanners use, and it never
prints key data.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DRIVER = os.path.join(HERE, 'driver.sh')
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
    text = open(DRIVER).read()
    m = re.search(r'^scan_files\(\) \{.*?^\}\n', text, re.S | re.M)
    assert m, 'driver.sh has no scan_files'
    r = subprocess.run(['bash', '-c', m.group(0) + '\nscan_files "$@"', 'x',
                        str(pat)] + [str(p) for p in paths],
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


def test_driver_adds_the_key_pattern_to_the_scan_pattern():
    text = open(DRIVER).read()
    assert re.search(r'rmake-bus-certs" key-pattern "\$BUS" "\$SCRATCH/keypattern"',
                     text)
    assert re.search(r'^\s*cat "\$SCRATCH/keypattern" >> "\$SCRATCH/pattern"$',
                     text, re.M)
    assert 'buskey-control' in text
