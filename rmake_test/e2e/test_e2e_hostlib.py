"""
Fast checks (no driver run, no CAP_SYS_ADMIN, Linux /proc) of extra/rmake-host.sh,
the start-up and scanning library of the end-to-end driver and Warren's
build-source.sh: the bus bind check, the argv sampler and its control, and
the default scan directories.
"""
import os
import socket
import subprocess
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LIB = os.path.join(ROOT, 'extra', 'rmake-host.sh')
needs_proc = pytest.mark.skipif(not os.path.exists('/proc/net/tcp'),
                                reason='needs Linux /proc')


def _bash(script, *args, env=None, timeout=60):
    return subprocess.run(['bash', '-c', 'source "%s"\n%s' % (LIB, script),
                           'x'] + list(args),
                          capture_output=True, text=True, env=env,
                          stdin=subprocess.DEVNULL, timeout=timeout)


def _listen(host, family=socket.AF_INET):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, 0))
    s.listen(1)
    return s


def test_default_scan_directories():
    r = _bash('printf "%s" "$RMAKE_SCAN_DIRS"', env={'PATH': os.environ['PATH']})
    assert r.stdout == '/var/log/rmake /srv/rmake /var/lib/rmake'


def test_library_defines_only_rmake_names():
    r = _bash('declare -F | sed "s/^declare -f //"',
              env={'PATH': os.environ['PATH']})
    names = [n for n in r.stdout.split() if not n.startswith('_')]
    assert names and all(n.startswith('rmake') for n in names), names


@needs_proc
def test_bus_bind_accepts_exactly_the_address():
    s = _listen('127.0.0.1')
    port = s.getsockname()[1]
    try:
        r = _bash('rmake_check_bus_bind 127.0.0.1 "$1"', str(port))
        assert (r.returncode, r.stdout) == (0, '127.0.0.1\n')
    finally:
        s.close()


@needs_proc
def test_bus_bind_rejects_a_wildcard_listener():
    s = _listen('0.0.0.0')
    port = s.getsockname()[1]
    try:
        r = _bash('rmake_check_bus_bind 127.0.0.1 "$1"', str(port))
        assert r.returncode != 0
        assert r.stdout.startswith('open tcp:')
    finally:
        s.close()


@needs_proc
def test_bus_bind_rejects_an_additional_ipv6_listener():
    s = _listen('127.0.0.1')
    port = s.getsockname()[1]
    try:
        try:
            s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s6.bind(('::', port))
            s6.listen(1)
        except OSError:
            pytest.skip('no IPv6 listener possible')
        try:
            r = _bash('rmake_check_bus_bind 127.0.0.1 "$1"', str(port))
            assert r.returncode != 0
            assert 'tcp6:' in r.stdout
        finally:
            s6.close()
    finally:
        s.close()


@needs_proc
def test_bus_bind_reports_no_listener():
    s = _listen('127.0.0.1')
    port = s.getsockname()[1]
    s.close()
    r = _bash('rmake_check_bus_bind 127.0.0.1 "$1"', str(port))
    assert (r.returncode, r.stdout) == (1, 'none\n')


@needs_proc
def test_sampler_records_pid_and_comm_of_a_canary_process(tmp_path):
    pat = tmp_path / 'pattern'
    pat.write_text('canary-sampler-test\n')
    out = tmp_path / 'hits'
    env = {'PATH': os.environ['PATH'], 'CANARY': 'canary-sampler-test'}
    script = ('rmake_sampler_start "$1" "$2"\n'
              'bash -c \'exec -a "$0" sleep 5\' "$CANARY" & p=$!\n'
              'sleep 1.5\n'
              'rmake_sampler_stop; rmake_sampler_stop\n'
              'echo "$p"; kill $p; wait $p 2>/dev/null; true')
    r = _bash(script, str(pat), str(out), env=env)
    assert r.returncode == 0, r.stderr
    pid = r.stdout.split()[0]
    hits = set(out.read_text().split())
    assert '%s:sleep' % pid in hits, hits
    assert {h.split(':')[0] for h in hits} == {pid}, hits
    size = out.stat().st_size
    time.sleep(0.6)
    assert out.stat().st_size == size  # stopped


@needs_proc
def test_sampler_stays_empty_without_a_match(tmp_path):
    pat = tmp_path / 'pattern'
    pat.write_text('canary-never-in-any-argv-%d\n' % os.getpid())
    out = tmp_path / 'hits'
    r = _bash('rmake_sampler_start "$1" "$2"; sleep 1; rmake_sampler_stop',
              str(pat), str(out), env={'PATH': os.environ['PATH']})
    assert r.returncode == 0, r.stderr
    assert out.read_text() == ''


@needs_proc
def test_argv_control_finds_its_canary_and_fails_otherwise(tmp_path):
    canary = tmp_path / 'canary'
    canary.write_text('canary-argv-control-%d\n' % os.getpid())
    r = _bash('rmake_argv_control "$1"', str(canary),
              env={'PATH': os.environ['PATH']})
    assert r.returncode == 0, r.stderr
    # a canary file that is empty matches nothing the control started
    empty = tmp_path / 'empty'
    empty.write_text('')
    r = _bash('rmake_argv_control "$1"', str(empty),
              env={'PATH': os.environ['PATH']})
    assert r.returncode != 0
    assert 'missed a canary' in r.stderr
