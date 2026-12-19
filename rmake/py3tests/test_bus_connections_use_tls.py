"""Every connection to the message bus goes through busclient's TLS path.

Scans the production code (not the tests) for a bus client built without a
tls argument and for any raw socket creation outside a short allowlist. The
allowlist has exact counts, so adding a socket to a file that is already on
it fails the test too.
"""
import ast
import os

import rmake

ROOT = os.path.dirname(os.path.abspath(rmake.__file__))

# calls that create a socket or open a connection
SOCKET_CALLS = ('socket', 'create_connection', 'create_socket', 'socketpair',
                'fromfd', 'fromshare')

# path under rmake/ -> {call: count}; why each is not a connection to the bus
ALLOWED = {
    # the TLS client itself: all three sockets are wrapped by _connectTls
    'messagebus/busclient.py': {'socket': 3},
    # the definition of asyncore's create_socket
    'lib/_asyncore.py': {'socket': 1},
    # the bus's own listening socket
    'multinode/server/messagebus.py': {'create_socket': 1},
    # the build log server's listening socket
    'server/log_server.py': {'create_socket': 1},
    # a UDP socket used to read the local address
    'lib/procutil.py': {'socket': 1},
    # a unix domain socket to the local rMake server
    'lib/localrpc.py': {'socket': 1},
    # a TCP connection to the log server, not the bus
    'lib/logfile.py': {'socket': 1},
    # the chroot root server's own sockets
    'worker/chroot/rootserver.py': {'socket': 2},
    # the vendored telnet client
    'lib/_telnetlib.py': {'create_connection': 1},
}


def productionFiles():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames
                       if d not in ('py3tests', '__pycache__')]
        for name in filenames:
            if name.endswith('.py'):
                path = os.path.join(dirpath, name)
                with open(path, 'rb') as f:
                    yield os.path.relpath(path, ROOT), ast.parse(f.read())


def callName(node):
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def test_the_scan_finds_the_production_tree():
    paths = [p for p, _ in productionFiles()]
    assert 'messagebus/busclient.py' in paths
    assert not [p for p in paths if p.startswith('py3tests')]


def busClientSources():
    yield from productionFiles()
    # the end-to-end test's tap is not part of the package but connects too
    tap = os.path.join(os.path.dirname(ROOT), 'rmake_test', 'e2e', 'bustap.py')
    with open(tap, 'rb') as f:
        yield 'bustap.py', ast.parse(f.read())


def test_every_bus_client_is_built_with_tls():
    seen = 0
    for path, tree in busClientSources():
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and callName(node) == 'MessageBusClient'):
                seen += 1
                assert 'tls' in [k.arg for k in node.keywords], (
                    '%s:%d builds a MessageBusClient without tls'
                    % (path, node.lineno))
    assert seen >= 3


def test_no_socket_is_created_outside_the_allowlist():
    found = {}
    for path, tree in productionFiles():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = callName(node)
                if name in SOCKET_CALLS:
                    counts = found.setdefault(path, {})
                    counts[name] = counts.get(name, 0) + 1
    assert found == ALLOWED


def test_busclient_connects_only_through_the_tls_wrapper():
    path = os.path.join(ROOT, 'messagebus', 'busclient.py')
    with open(path, 'rb') as f:
        tree = ast.parse(f.read())
    connects = []
    wraps = []
    for func in ast.walk(tree):
        if isinstance(func, ast.FunctionDef):
            for node in ast.walk(func):
                if isinstance(node, ast.Call) and isinstance(
                        node.func, ast.Attribute):
                    # socket.connect((host, port)); not the bus client's own
                    # connect() methods, which take no arguments
                    if (node.func.attr == 'connect' and len(node.args) == 1
                            and isinstance(node.args[0], ast.Tuple)):
                        connects.append(func.name)
                    if node.func.attr == 'wrap_socket':
                        wraps.append(func.name)
    # sock.connect() happens in _connectTls and nowhere else, and the same
    # function wraps the socket before anything is sent
    assert sorted(set(connects)) == ['_connectTls']
    assert len(connects) == 1
    assert wraps == ['_connectTls']
