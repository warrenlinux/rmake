"""
Fast checks (no driver run, no CAP_SYS_ADMIN needed) that the local e2e test
always runs driver.sh in local mode, whatever hosted settings the caller
exported.
"""
import os
import subprocess

import pytest

import test_e2e

HOSTED = {'E2E_REPO': 'hosted', 'REPO_URL': 'https://x/conary/',
        'REPO_MODE': 'hosted', 'REPO_CA': '/c', 'REPO_PWFILE': '/p',
        'REPO_USER': 'admin'}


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
    env = {k: v for k, v in os.environ.items()
           if k not in test_e2e.MULTIHOST_ONLY + test_e2e.HOSTED_ONLY}
    env.update(extra)
    r = subprocess.run(['bash', os.path.join(test_e2e.HERE, 'driver.sh')],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            env=env, timeout=60)
    assert r.returncode == 2, r.stdout + r.stderr
