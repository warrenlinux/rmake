"""
Fast checks (no driver run, no CAP_SYS_ADMIN needed) that the local e2e test
always runs driver.sh in local mode, whatever hosted settings the caller
exported.
"""
import os
import subprocess

import pytest

import test_e2e
import test_e2e_hosted

HOSTED = {'E2E_REPO': 'hosted', 'REPO_URL': 'https://x/conary/',
        'REPO_MODE': 'hosted', 'REPO_CA': '/c', 'REPO_PWFILE': '/p',
        'REPO_USER': 'admin', 'E2E_TOOLCHAIN': 'warren'}


def test_local_env_overrides_exported_hosted():
    env = test_e2e._localEnv(dict(HOSTED, PATH='/bin', E2E_STATE='/s',
            REPO_PORT='1'))
    assert env['E2E_REPO'] == 'local'
    for name in test_e2e.HOSTED_ONLY:
        assert name not in env
    assert env['PATH'] == '/bin'
    assert env['E2E_STATE'] == '/s'
    assert env['REPO_PORT'] == '1'


@pytest.mark.parametrize('name', test_e2e.HOSTED_ONLY)
def test_every_hosted_only_name_is_covered(name):
    assert name in HOSTED
    assert name not in test_e2e._localEnv(HOSTED)


MULTIHOST = {'E2E_ROLE': 'node', 'E2E_SELF': 'a', 'E2E_PEER': 'b',
        'E2E_HANDOFF': '/build/x', 'E2E_NODE_WAIT': '1'}


def test_local_env_overrides_exported_multihost_role():
    env = test_e2e._localEnv(dict(MULTIHOST, PATH='/bin'))
    assert env['E2E_ROLE'] == 'local'
    for name in test_e2e.MULTIHOST_ONLY:
        assert name not in env
    assert env['PATH'] == '/bin'


@pytest.mark.parametrize('name', test_e2e.MULTIHOST_ONLY)
def test_every_multihost_name_is_covered(name):
    assert name in MULTIHOST
    assert name not in test_e2e._localEnv(MULTIHOST)


def test_fixture_hands_driver_the_local_env(monkeypatch):
    for k, v in dict(HOSTED, **MULTIHOST).items():
        monkeypatch.setenv(k, v)
    seen = {}

    def fakeRun(args, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(args, 0, stdout='')

    monkeypatch.setattr(test_e2e.subprocess, 'run', fakeRun)
    assert test_e2e._runDriver() == (0, '')
    env = seen.get('env')
    assert env is not None
    assert env['E2E_REPO'] == 'local'
    assert env['E2E_ROLE'] == 'local'
    for name in test_e2e.HOSTED_ONLY:
        assert name not in env
    assert env['PATH'] == os.environ['PATH']


def _runDriverWith(extra):
    env = {k: v for k, v in os.environ.items()
           if k not in test_e2e.MULTIHOST_ONLY + test_e2e.HOSTED_ONLY}
    env.update(extra)
    return subprocess.run(['bash', os.path.join(test_e2e.HERE, 'driver.sh')],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            env=env, timeout=60)


@pytest.mark.parametrize('extra', [
    {'E2E_ROLE': 'bogus'},
    {'E2E_ROLE': 'server', 'E2E_REPO': 'hosted', 'E2E_SELF': 'a',
     'E2E_PEER': 'b', 'E2E_HANDOFF': '/build/x'},
    {'E2E_ROLE': 'node', 'E2E_SELF': 'a;b', 'E2E_PEER': 'b',
     'E2E_HANDOFF': '/build/x'},
    {'E2E_ROLE': 'server', 'E2E_SELF': 'a', 'E2E_PEER': 'b'},
    {'E2E_ROLE': 'server', 'E2E_SELF': 'a', 'E2E_PEER': 'b',
     'E2E_HANDOFF': '/'},
    {'E2E_ROLE': 'server', 'E2E_SELF': 'a', 'E2E_PEER': 'b',
     'E2E_HANDOFF': '/rmake'},
    {'E2E_ROLE': 'server', 'E2E_SELF': 'a', 'E2E_PEER': 'b',
     'E2E_HANDOFF': '/build/rmake-multihost-'},
    {'E2E_ROLE': 'server', 'E2E_SELF': 'a', 'E2E_PEER': 'b',
     'E2E_HANDOFF': '/build/rmake-multihost-x/../../src'},
])
def test_driver_rejects_a_bad_role_setup(extra):
    """driver.sh exits 2, before it touches anything, for an unknown role,
    a role with the hosted mode, an unsafe name or a missing variable."""
    r = _runDriverWith(extra)
    assert r.returncode == 2, r.stdout + r.stderr


def test_local_env_drops_an_exported_toolchain_choice():
    # E2E_TOOLCHAIN=warren must not turn the local test into a refused run
    env = test_e2e._localEnv({'E2E_TOOLCHAIN': 'warren', 'PATH': '/bin'})
    assert 'E2E_TOOLCHAIN' not in env


@pytest.mark.parametrize('extra', [
    {'E2E_TOOLCHAIN': 'bogus'},
    {'E2E_TOOLCHAIN': 'fc45', 'E2E_REPO': 'hosted'},
    {'E2E_TOOLCHAIN': 'warren'},
    {'E2E_TOOLCHAIN': 'warren', 'E2E_REPO': 'local'},
])
def test_driver_rejects_a_bad_toolchain_choice(extra):
    """driver.sh exits 2, before it starts anything, for an unknown toolchain
    and for the choice in local mode."""
    r = _runDriverWith(extra)
    assert r.returncode == 2, r.stdout + r.stderr
    assert 'E2E_TOOLCHAIN' in r.stderr
    assert 'E2E ' not in r.stdout


# ---- what test_e2e_hosted.py expects of an E2E_TOOLCHAIN=warren run, on a
# made-up driver output: each check must refuse what it guards against

SHA = '5' * 64
WARREN = {
    'toolchain-troves': ' '.join(
        ['%s=localhost@warren:1/1.0-1-1' % n for n in
         ('gcc', 'glibc', 'gmp', 'mpfr')]
        + ['%s=localhost@warren:1-devel/1.0-1-1' % n for n in
           ('binutils', 'kernel-headers', 'libmpc')]
        + ['libxcrypt=localhost@bootstrap:fc45/4.5-1-1']),
    'chroot-stage1': '0',
    'libc-chroot': SHA,
    'libc-label': SHA,
    'hello-runs': 'hello from rmake',
    'hello-marks': 'marked BTI PAC GCS: /hello',
    'warren-labels': 'unchanged',
    'buildreqs-devel': '12',
    'buildreqs-gcc': '',
    'buildreqs-glibc': '',
    'buildreqs-glibc-devel': '',
}
CHECKS = ('test_warren_toolchain_is_the_stage_two_one',
        'test_warren_libc_in_the_chroot_is_the_labels',
        'test_warren_hello_runs_and_is_marked',
        'test_warren_labels_unchanged',
        'test_toolchain_comes_from_the_devel_label')


def _output(markers):
    return 0, ''.join('E2E %s: %s\n' % kv for kv in markers.items())


@pytest.fixture
def warrenMode(monkeypatch):
    monkeypatch.setenv('E2E_TOOLCHAIN', 'warren')


@pytest.mark.parametrize('check', CHECKS)
def test_warren_checks_accept_a_good_run(warrenMode, check):
    getattr(test_e2e_hosted, check)(_output(WARREN))


def _troves(old, new):
    return WARREN['toolchain-troves'].replace(old, new)


@pytest.mark.parametrize('check, key, value', [
    ('toolchain_is', 'toolchain-troves',
        _troves('gcc=localhost@warren:1/', 'gcc=localhost@warren:1-stage1/')),
    ('toolchain_is', 'toolchain-troves',
        _troves('glibc=localhost@warren:1/', 'glibc=localhost@bootstrap:fc45/')),
    ('toolchain_is', 'toolchain-troves',
        WARREN['toolchain-troves'] + ' glibc=localhost@warren:1/1.0-2-1'),
    ('toolchain_is', 'toolchain-troves',
        _troves('libmpc=localhost@warren:1-devel/1.0-1-1', '')),
    ('toolchain_is', 'toolchain-troves',
        _troves('libxcrypt=localhost@bootstrap:fc45/',
                'libxcrypt=localhost@bootstrap:fc45-devel/')),
    ('toolchain_is', 'chroot-stage1', '1'),
    ('libc_in', 'libc-chroot', '6' * 64),
    ('libc_in', 'libc-label', ''),
    ('hello_runs', 'hello-runs', ''),
    ('hello_runs', 'hello-marks', 'marked BTI PAC: /hello'),
    ('labels_unchanged', 'warren-labels', 'changed'),
    ('devel_label', 'buildreqs-gcc',
        'gcc=localhost@bootstrap:fc45-devel/16-1-1'),
    ('devel_label', 'buildreqs-devel', '0'),
])
def test_warren_checks_refuse_a_bad_run(warrenMode, check, key, value):
    name = [n for n in CHECKS if check in n]
    assert len(name) == 1
    with pytest.raises(AssertionError):
        getattr(test_e2e_hosted, name[0])(_output(dict(WARREN, **{key: value})))


def test_warren_libc_check_refuses_two_missing_sums(warrenMode):
    # equal because neither was found is not equal
    with pytest.raises(AssertionError):
        test_e2e_hosted.test_warren_libc_in_the_chroot_is_the_labels(
                _output(dict(WARREN, **{'libc-chroot': '', 'libc-label': ''})))


def test_default_mode_still_wants_the_devel_toolchain(monkeypatch):
    monkeypatch.delenv('E2E_TOOLCHAIN', raising=False)
    default = {'buildreqs-devel': '12',
            'buildreqs-gcc': 'gcc=localhost@bootstrap:fc45-devel/16-1-1',
            'buildreqs-glibc': 'glibc=localhost@bootstrap:fc45/2.44-1-1',
            'buildreqs-glibc-devel':
                'glibc-devel=localhost@bootstrap:fc45-devel/2.44-1-1'}
    check = test_e2e_hosted.test_toolchain_comes_from_the_devel_label
    check(_output(default))
    with pytest.raises(AssertionError):
        check(_output(WARREN))
