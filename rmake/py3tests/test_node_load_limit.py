"""A node's load limit is loadThreshold for each of its cpus."""
import types

import pytest

from rmake.multinode import nodetypes
from rmake.multinode import workernode
from rmake.node import nodecfg


def _info(cpus):
    return types.SimpleNamespace(cpus=[object()] * cpus)


@pytest.mark.parametrize('threshold,cpus,limit', [
    (2, 16, 32), (2, 1, 2), (0.5, 4, 2),
    (2, 0, 2),      # no cpu could be read: the limit is not 0
])
def test_limit_is_per_cpu(threshold, cpus, limit):
    cfg = nodecfg.NodeConfiguration()
    cfg.loadThreshold = threshold
    assert cfg.getLoadLimit(_info(cpus)) == limit


def test_node_registers_with_the_limit(monkeypatch):
    class Registered(Exception):
        pass

    def register(**kw):
        raise Registered(kw['loadThreshold'])

    monkeypatch.setattr(nodetypes, 'WorkerNode', register)
    cfg = nodecfg.NodeConfiguration()
    with pytest.raises(Registered) as e:
        workernode.WorkerNodeClient(cfg, None, _info(16), [])
    assert e.value.args == (cfg.loadThreshold * 16,)
