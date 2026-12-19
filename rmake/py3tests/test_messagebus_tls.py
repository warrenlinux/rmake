"""The message bus listens and connects with mutual TLS, and only that."""
import io
import os
import shutil
import socket
import ssl
import threading
import time
import types

import pytest

from rmake import errors
from rmake.build import buildcfg
from rmake.lib import logger
from rmake.messagebus import bustls
from rmake.messagebus import busclient
from rmake.messagebus import envelope
from rmake.messagebus import messageprocessor
from rmake.messagebus import messages
from rmake.lib import procutil
from rmake.multinode import messages as nodemessages
from rmake.multinode import nodetypes
from rmake.multinode.server import messagebus
from rmake.server import client as rmakeclient
from rmake.server import daemon
from rmake.server import servercfg
from rmake_test import bustlshelp

DEADLINE = 5.0


@pytest.fixture(autouse=True)
def freshLoggers():
    # the bus and client loggers are per-process singletons that would
    # otherwise keep writing to the first test's log file
    logger.shutdown()
    yield
    logger.shutdown()


@pytest.fixture(scope='module')
def certs():
    return bustlshelp.getBusCerts()


def waitFor(predicate, timeout=DEADLINE):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


class RunningBus(object):
    """A real MessageBus on 127.0.0.1, served from a thread."""

    def __init__(self, tmp_path, tls):
        self.logPath = str(tmp_path / 'bus.log')
        self.bus = messagebus.MessageBus('127.0.0.1', 0, self.logPath, tls=tls)
        self.port = self.bus.getPort()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            self.bus.handleRequestIfReady(0.05)

    def log(self):
        try:
            with open(self.logPath) as f:
                return f.read()
        except OSError:
            return ''

    def waitForLog(self, text):
        return waitFor(lambda: text in self.log())

    def sessions(self):
        return self.bus.listSessions()

    def stop(self):
        self._stop.set()
        self._thread.join(DEADLINE)
        self.bus._close()


@pytest.fixture
def runningBus(tmp_path, certs):
    rb = RunningBus(tmp_path, certs.tls())
    yield rb
    rb.stop()


def assertNoSession(rb):
    assert rb.sessions() == []
    assert rb.bus._pendingSessions == []
    # a refused handshake must not even announce a disconnect
    assert rb.bus._sessions == {}


def frozen(*msgs):
    """Wire bytes of the given messages."""
    mp = messageprocessor.MessageProcessor()
    out = []
    for m in msgs:
        mp.sendMessage(m)
    sink = types.SimpleNamespace(send=out.append)
    while mp.hasData():
        mp.sendData(sink)
    return b''.join(out)


def connectionRequest(sessionClass='Test', sessionId=None):
    m = messages.ConnectionRequest()
    m.set(None, None, sessionClass, sessionId, [])
    return m


def clientContext(cert=None, key=None, ca=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if ca:
        ctx.load_verify_locations(cafile=ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    if cert:
        ctx.load_cert_chain(cert, key)
    return ctx


def rawTlsSocket(rb, ctx):
    sock = socket.create_connection(('127.0.0.1', rb.port), timeout=DEADLINE)
    return ctx.wrap_socket(sock, server_hostname='127.0.0.1')


def drain(sock):
    """Everything the peer sends until it closes or errors, as (data, why)."""
    sock.settimeout(DEADLINE)
    data = b''
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                return data, 'eof'
            data += chunk
    except (ssl.SSLError, ConnectionError) as err:
        return data, type(err).__name__


def assertRefused(sock):
    """The bus closed the session without ever answering it."""
    data, why = drain(sock)
    sock.close()
    # OpenSSL may answer with a TLS alert record; that is not a bus response
    assert envelope.PLead.magic not in data
    assert why in ('eof', 'ConnectionResetError')


def statusMessage(statusId, sessionId):
    """A NODE_STATUS for /test as a client of the given session sends it."""
    m = messages.NodeStatus()
    m.set(statusId, 'CONNECTED')
    m.direct('/test')
    m.stamp('%s:1' % sessionId, sessionId, time.time())
    return m


# -- US-001: the listener --------------------------------------------------

def test_plain_tcp_client_gets_no_bus_response(runningBus):
    sock = socket.create_connection(('127.0.0.1', runningBus.port),
                                    timeout=DEADLINE)
    sock.sendall(frozen(connectionRequest()))
    assertRefused(sock)
    assert runningBus.waitForLog('TLS handshake refused')
    assert '127.0.0.1:' in runningBus.log()
    assertNoSession(runningBus)


@pytest.mark.parametrize('which', ['nocert', 'othercert'])
def test_client_without_a_bus_cert_is_refused(runningBus, certs, which):
    if which == 'nocert':
        ctx = clientContext(ca=certs.ca)
    else:
        ctx = clientContext(certs.otherCert, certs.otherKey, ca=certs.ca)
    try:
        sock = rawTlsSocket(runningBus, ctx)
    except ssl.SSLError:
        pass            # TLS 1.2 reports the rejection from the handshake
    else:
        # TLS 1.3: the handshake returns first, the alert comes on the read
        try:
            sock.sendall(frozen(connectionRequest()))
        except (ssl.SSLError, ConnectionError):
            pass
        data, why = drain(sock)
        sock.close()
        assert data == b''
        assert why != 'timeout'
    assert runningBus.waitForLog('TLS handshake refused')
    assertNoSession(runningBus)


def test_client_with_a_bus_cert_registers_and_exchanges_a_message(
        runningBus, certs):
    tls = certs.tls()
    a = busclient.MessageBusClient('127.0.0.1', runningBus.port, None,
                                   subscriptions=['/test'], tls=tls)
    b = busclient.MessageBusClient('127.0.0.1', runningBus.port, None,
                                   subscriptions=['/test'], tls=tls)
    try:
        start = time.time()
        a.connect()
        b.connect()
        assert waitFor(lambda: (a.poll(), b.poll(), a.isRegistered()
                                and b.isRegistered())[2])
        assert len(runningBus.sessions()) == 2
        m = messages.NodeStatus()
        m.set('x', 'CONNECTED')
        a.sendMessage('/test', m)
        a.flush()
        assert waitFor(lambda: (b.poll(), b.hasMessages())[1])
        assert time.time() - start < DEADLINE
        got = [m for m in b.popMessages() if isinstance(m, messages.NodeStatus)]
        assert len(got) == 1
        assert got[0].getSessionId() == a.getSessionId()
    finally:
        a.disconnect()
        b.disconnect()


def test_two_messages_in_one_write_are_both_delivered(runningBus, certs):
    """The second message sits decrypted in the SSL buffer, the socket never
    becomes readable again, so the read path has to drain pending()."""
    b = busclient.MessageBusClient('127.0.0.1', runningBus.port, None,
                                   subscriptions=['/test'], tls=certs.tls())
    ctx = clientContext(certs.cert, certs.key, ca=certs.ca)
    sock = rawTlsSocket(runningBus, ctx)
    try:
        b.connect()
        assert waitFor(lambda: (b.poll(), b.isRegistered())[1])
        sock.sendall(frozen(connectionRequest(),
                            statusMessage('y', 'raw-session')))
        got = []

        def arrived():
            b.poll()
            # the bus restamps the sender with the session it registered
            got.extend(m for m in b.popMessages()
                       if isinstance(m, messages.NodeStatus)
                       and m.getSessionId().startswith('Test-'))
            return got
        assert waitFor(arrived)
    finally:
        sock.close()
        b.disconnect()


class FakeTlsSocket(object):
    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)

    def getpeercert(self, binary_form=False):
        return b'der' if binary_form else {}

    def do_handshake(self):
        out = self.outcomes.pop(0)
        if out is not None:
            raise out

    def setblocking(self, flag):
        pass

    def pending(self):
        return 0


class RecordingBus(object):
    def __init__(self):
        self.new = []
        self.closed = []

    def isServerCert(self, der):
        return False

    def newSession(self, session):
        self.new.append(session)

    def closeSession(self, session):
        self.closed.append(session)


class QuietLogger(object):
    def __init__(self):
        self.errors = []

    def error(self, msg, *args):
        self.errors.append(msg % args if args else msg)


def test_handshake_want_read_want_write_does_not_busy_loop():
    bus = RecordingBus()
    sock = FakeTlsSocket(ssl.SSLWantReadError(), ssl.SSLWantWriteError(), None)
    sm = messagebus.SessionManager(bus, sock, ('127.0.0.1', 4000), {},
                                   QuietLogger())
    sm.messageProcessor.messageQueue.append(object())
    # waiting for the peer to speak: only readable, never writable
    sm.doHandshake()
    assert sm.writable() is False and bus.new == []
    sm.doHandshake()
    assert sm.writable() is True and bus.new == []
    sm.doHandshake()
    # done: writable follows the queue, and only now is there a session
    assert bus.new == [sm]
    assert sm.writable() is True
    sm.messageProcessor.messageQueue.clear()
    assert sm.writable() is False


def test_failed_handshake_never_reaches_close_session():
    bus = RecordingBus()
    log = QuietLogger()
    sock = FakeTlsSocket(ssl.SSLError(1, '[SSL: CERTIFICATE_VERIFY_FAILED]'))
    sm = messagebus.SessionManager(bus, sock, ('10.1.2.3', 4000), {}, log)
    with pytest.raises(messagebus.ConnectionClosed):
        sm.doHandshake()
    assert 'TLS handshake refused' in log.errors[0]
    assert '10.1.2.3:4000' in log.errors[0]
    sm.socket = types.SimpleNamespace(close=lambda: None)
    sm._fileno = None
    sm.close()
    assert bus.new == [] and bus.closed == []


def test_tls_1_1_client_is_refused(runningBus, certs):
    ctx = clientContext(certs.cert, certs.key, ca=certs.ca)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        with pytest.raises(ssl.SSLError):
            rawTlsSocket(runningBus, ctx)
    except ValueError:
        pass    # this OpenSSL cannot offer TLS 1.1 at all
    assertNoSession(runningBus)


def test_server_context_requires_tls_1_2_and_client_certs(certs):
    # On the Fedora DEFAULT crypto policy the client refuses to offer TLS 1.1
    # by itself, so this is what pins the listener's own floor.
    ctx = bustls.makeServerContext(certs.tls())
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    ctx = bustls.makeClientContext(certs.tls())
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_contexts_set_the_tls_floor_explicitly(certs, monkeypatch):
    """The platform default is TLS 1.2 here (Fedora DEFAULT policy, OpenSSL
    4), so deleting the assignment would change nothing observable; pin that
    both contexts set it themselves instead of inheriting it."""
    assigned = []

    class Spy(ssl.SSLContext):
        def __setattr__(self, name, value):
            assigned.append((name, value))
            super().__setattr__(name, value)

    # only bustls sees the spy; the ssl module itself must keep the real class
    fake = types.SimpleNamespace(**{n: getattr(ssl, n) for n in dir(ssl)})
    fake.SSLContext = Spy
    monkeypatch.setattr(bustls, 'ssl', fake)
    bustls.makeServerContext(certs.tls())
    bustls.makeClientContext(certs.tls())
    floors = [v for n, v in assigned if n == 'minimum_version']
    assert floors == [ssl.TLSVersion.TLSv1_2] * 2


# -- US-001 #5: refusing to start -------------------------------------------

SETTINGS = ('messageBusCert', 'messageBusKey', 'messageBusCA')


def makeCfg(certs, **override):
    cfg = servercfg.rMakeConfiguration(False)
    certs.setConfig(cfg)
    for key, value in override.items():
        setattr(cfg, key, value)
    return cfg


def breakSetting(certs, tmp_path, setting, how):
    if how == 'unset':
        return None
    if how == 'missing':
        return str(tmp_path / 'nope.pem')
    src = {'messageBusCert': certs.cert, 'messageBusKey': certs.key,
           'messageBusCA': certs.ca}[setting]
    dst = str(tmp_path / ('locked-' + setting))
    shutil.copy(src, dst)
    os.chmod(dst, 0)
    if os.access(dst, os.R_OK):
        pytest.skip('running as root, chmod 000 stays readable')
    return dst


@pytest.mark.parametrize('how', ['unset', 'missing', 'unreadable'])
@pytest.mark.parametrize('setting', SETTINGS)
def test_check_config_names_the_setting(certs, tmp_path, setting, how):
    cfg = makeCfg(certs, **{setting: breakSetting(certs, tmp_path, setting,
                                                  how)})
    with pytest.raises(errors.RmakeError) as exc:
        bustls.checkConfig(cfg)
    assert setting in str(exc.value)


@pytest.mark.parametrize('how', ['unset', 'missing', 'unreadable'])
@pytest.mark.parametrize('setting', SETTINGS)
def test_server_refuses_to_start_naming_the_setting(certs, tmp_path, setting,
                                                    how):
    cfg = makeCfg(certs, **{setting: breakSetting(certs, tmp_path, setting,
                                                  how)})
    log = QuietLogger()
    d = daemon.rMakeDaemon.__new__(daemon.rMakeDaemon)
    d.cfg = cfg
    d.logger = log
    with pytest.raises(SystemExit) as exc:
        d.doWork()
    assert exc.value.code == 1
    assert setting in ' '.join(str(e) for e in log.errors)


def test_check_config_accepts_a_complete_config(certs):
    bustls.checkConfig(makeCfg(certs))


def test_bus_and_client_require_tls_settings(tmp_path):
    with pytest.raises(TypeError):
        messagebus.MessageBus('127.0.0.1', 0, str(tmp_path / 'b.log'))
    with pytest.raises(TypeError):
        busclient.MessageBusClient('127.0.0.1', 1, None)


# -- US-002: the client side --------------------------------------------------

def badBusClientError(tmp_path, certs, busTls):
    """Connect a good client to a bus using busTls; return the error that
    polling raises and the client log, after checking the bus never saw a session."""
    rb = RunningBus(tmp_path, busTls)
    try:
        logPath = str(tmp_path / 'client.log')
        c = busclient.MessageBusClient('127.0.0.1', rb.port, None,
                                       tls=certs.tls(), logPath=logPath)
        c.connect()
        with pytest.raises(ssl.SSLCertVerificationError) as exc:
            end = time.time() + DEADLINE
            while time.time() < end:
                c.poll()
        assert c.isConnected() is False
        assert rb.sessions() == []
        with open(logPath) as f:
            return exc.value, f.read()
    finally:
        rb.stop()


@pytest.mark.parametrize('which,reason', [
    ('othercert', 'certificate verify failed'),
    ('wrongname', 'mismatch'),
])
def test_client_rejects_an_untrusted_or_misnamed_bus(tmp_path, certs, which,
                                                     reason):
    if which == 'othercert':
        busTls = bustls.BusTls(certs.otherCert, certs.otherKey, certs.otherCa)
    else:
        busTls = bustls.BusTls(certs.wrongNameCert, certs.wrongNameKey,
                               certs.ca)
    err, log = badBusClientError(tmp_path, certs, busTls)
    assert reason in str(err)
    assert reason in log


# -- US-002: the client read path drains the SSL buffer ----------------------

class FakeTlsBus(object):
    """A TLS listener that accepts one client and writes `data` to it in a
    single sendall, as a bus does when several messages are queued."""

    def __init__(self, tls, data):
        self._ctx = bustls.makeServerContext(tls)
        self._data = data
        self._done = threading.Event()
        self._lsock = socket.socket()
        self._lsock.bind(('127.0.0.1', 0))
        self._lsock.listen(1)
        self.port = self._lsock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self._lsock.settimeout(DEADLINE)
        try:
            conn, _ = self._lsock.accept()
            with self._ctx.wrap_socket(conn, server_side=True) as tconn:
                tconn.sendall(self._data)
                self._done.wait(DEADLINE)
        except OSError:
            pass
        finally:
            self._lsock.close()

    def stop(self):
        self._done.set()
        self._thread.join(DEADLINE)


def test_client_delivers_two_messages_that_arrive_in_one_record(certs):
    """The second message is already decrypted in the SSL layer when the
    first is read, so the socket never becomes readable again: the client's
    read handler has to drain pending() itself."""
    status = statusMessage('x', 'fake-session')
    connected = nodemessages.ConnectedResponse()
    connected.set('Test-127.0.0.1:1')
    bus = FakeTlsBus(certs.tls(), frozen(connected, status))
    c = busclient.MessageBusClient('127.0.0.1', bus.port, None, tls=certs.tls())
    try:
        c.connect()
        got = []

        def arrived():
            c.poll()
            got.extend(c.popMessages())
            return any(isinstance(m, nodemessages.NodeStatus) for m in got)
        assert waitFor(arrived)
        assert isinstance(got[0], nodemessages.ConnectedResponse)
    finally:
        c.disconnect()
        bus.stop()


# -- US-003: sessions are bound to their certificate --------------------------

def workerNode(name, nodeType=None):
    node = nodetypes.WorkerNode(name, 'localhost', 1, [], [], 1,
                                procutil.MachineInformation(), [], 1)
    if nodeType:
        node.nodeType = nodeType
    return node


def registerMessage(node):
    m = nodemessages.RegisterNodeMessage()
    m.set(node)
    m.direct('/register')
    m.stamp('raw:2', 'raw-session', time.time())
    return m


def rawSession(rb, tls, *msgs):
    """Connect with the given certificate, send msgs, return the socket."""
    sock = rawTlsSocket(rb, clientContext(tls.cert, tls.key, ca=tls.ca))
    sock.sendall(frozen(*msgs))
    return sock


@pytest.fixture
def busErrors(runningBus, monkeypatch):
    """The error lines the bus logs. In this process the logger is shared
    with the test's own clients, so the bus log file is not reliable once
    one is connected."""
    seen = []
    real = runningBus.bus._logger.error

    def error(msg, *args):
        seen.append(msg % args if args else msg)
        real(msg, *args)
    monkeypatch.setattr(runningBus.bus._logger, 'error', error)
    return seen


def refusalLog(seen):
    assert waitFor(lambda: any('certificate names' in e for e in seen))
    return '\n'.join(seen)


@pytest.fixture
def registerWatcher(runningBus, certs):
    """A server-side subscriber to /register, as the dispatcher is."""
    c = busclient.MessageBusClient('127.0.0.1', runningBus.port, None,
                                   sessionClass='RPC', tls=certs.tls(),
                                   subscriptions=['/register'])
    c.connect()
    assert waitFor(lambda: (c.poll(), c.isRegistered())[1])
    yield c
    c.disconnect()


def registered(watcher, *senders):
    for c in senders:
        c.poll()
    watcher.poll()
    return [m for m in watcher.popMessages()
            if m.headers.messageType == 'REGISTER_NODE']


@pytest.mark.parametrize('which,name', [
    ('nodeTls', 'node-a'),            # the common name
    ('nodeTls', 'node-a.example'),    # a DNS SAN
    ('sanNodeTls', 'node-b2'),        # a DNS SAN that is not the CN
    ('sanNodeTls', 'node-x'),         # the CN
])
def test_node_registering_under_its_certificate_name_is_accepted(
        runningBus, certs, registerWatcher, which, name):
    c = busclient.MessageBusClient('127.0.0.1', runningBus.port, None,
                                   sessionClass='WORKER',
                                   tls=getattr(certs, which)())
    try:
        c.connect()
        assert waitFor(lambda: (c.poll(), c.isRegistered())[1])
        c.sendMessage('/register', registerMessage(workerNode(name)))
        got = []
        assert waitFor(lambda: got.extend(registered(registerWatcher, c)) or got)
        # the bus forwards the payload untouched
        got[0].thawPayloadStream()
        assert got[0].getNode().name == name
        assert len(runningBus.sessions()) == 2
    finally:
        c.disconnect()


@pytest.mark.parametrize('claimed', ['node-b', 'node-a.exampl', 'NODE-A', ''])
def test_node_registering_under_another_name_is_refused(
        runningBus, certs, registerWatcher, busErrors, claimed):
    sock = rawSession(runningBus, certs.nodeTls(),
                      connectionRequest('WORKER'),
                      registerMessage(workerNode(claimed)))
    assertRefused(sock)
    log = refusalLog(busErrors)
    assert repr(claimed) in log and "'node-a'" in log
    assert registered(registerWatcher) == []
    assert [s.getSessionClass() for s in runningBus.sessions()] == ['RPC']
    assert runningBus.bus._pendingSessions == []
    # it had registered as a worker; the slot is released like any other
    assert runningBus.bus.getSession('WORKER-127.0.0.1:2') is None


def test_node_cannot_register_under_a_server_node_type(
        runningBus, certs, registerWatcher):
    # the header is what the dispatcher filters on, the payload is what it
    # trusts: they must agree
    sock = rawSession(runningBus, certs.nodeTls(),
                      connectionRequest('WORKER'),
                      registerMessage(workerNode('node-a', 'DISPATCH')))
    assertRefused(sock)
    node = workerNode('node-a')
    msg = registerMessage(node)
    msg.headers.nodeType = 'CLIENT'
    assertRefused(rawSession(runningBus, certs.nodeTls(),
                             connectionRequest('WORKER'), msg))
    assert registered(registerWatcher) == []


def test_unparseable_registration_is_refused(runningBus, certs,
                                              registerWatcher):
    m = nodemessages.RegisterNodeMessage()
    m.headers.nodeType = 'WORKER'
    m.payload.setStream(io.BytesIO(b'not xml'), 7)
    m.direct('/register')
    m.stamp('raw:2', 'raw-session', time.time())
    assertRefused(rawSession(runningBus, certs.nodeTls(),
                             connectionRequest('WORKER'), m))
    assert registered(registerWatcher) == []


def test_cli_registration_needs_no_name(runningBus, certs, registerWatcher):
    c = busclient.MessageBusClient('127.0.0.1', runningBus.port, None,
                                   sessionClass='CLI', tls=certs.nodeTls())
    try:
        c.connect()
        assert waitFor(lambda: (c.poll(), c.isRegistered())[1])
        m = nodemessages.RegisterNodeMessage()
        m.set(nodetypes.Client())
        c.sendMessage('/register', m)
        got = []
        assert waitFor(lambda: got.extend(registered(registerWatcher, c)) or got)
    finally:
        c.disconnect()


@pytest.mark.parametrize('sessionClass', ['DSP', 'SRV', 'RPC', 'BLD', '', 'TAP',
                                          'worker'])
def test_node_certificate_cannot_take_a_server_side_class(
        runningBus, certs, busErrors, sessionClass):
    sock = rawSession(runningBus, certs.nodeTls(),
                      connectionRequest(sessionClass))
    assertRefused(sock)
    log = refusalLog(busErrors)
    # an empty class is the admin's, logged under the name the bus gives it
    assert repr(sessionClass or 'Anonymous') in log and "'node-a'" in log
    assertNoSession(runningBus)


@pytest.mark.parametrize('sessionClass', ['DSP', 'SRV', 'RPC', 'BLD', '',
                                          'TAP', 'WORKER', 'CLI'])
def test_server_certificate_may_take_any_class(runningBus, certs,
                                               sessionClass):
    c = busclient.MessageBusClient('127.0.0.1', runningBus.port, None,
                                   sessionClass=sessionClass, tls=certs.tls())
    try:
        c.connect()
        assert waitFor(lambda: (c.poll(), c.isRegistered())[1])
        assert len(runningBus.sessions()) == 1
    finally:
        c.disconnect()


def test_server_certificate_may_register_any_node_name(
        runningBus, certs, registerWatcher):
    # the functional harness runs every component on the one bus certificate
    c = busclient.MessageBusClient('127.0.0.1', runningBus.port, None,
                                   sessionClass='WORKER', tls=certs.tls())
    try:
        c.connect()
        assert waitFor(lambda: (c.poll(), c.isRegistered())[1])
        c.sendMessage('/register', registerMessage(workerNode('anything')))
        got = []
        assert waitFor(lambda: got.extend(registered(registerWatcher, c)) or got)
    finally:
        c.disconnect()


def droppedDispatcher(runningBus, certs):
    """Register a dispatcher session, drop it, return its session id."""
    dsp = busclient.MessageBusClient('127.0.0.1', runningBus.port, None,
                                     sessionClass='DSP', tls=certs.tls())
    dsp.connect()
    assert waitFor(lambda: (dsp.poll(), dsp.isRegistered())[1])
    dspId = dsp.getSessionId()
    dsp.disconnect()
    assert waitFor(lambda: runningBus.bus.getSession(dspId) is None
                   and dspId in runningBus.bus._sessions)
    return dspId


def test_node_certificate_cannot_take_over_a_dropped_dispatcher_session(
        runningBus, certs):
    dspId = droppedDispatcher(runningBus, certs)
    sock = rawSession(runningBus, certs.nodeTls(),
                      connectionRequest('WORKER', dspId))
    try:
        assert waitFor(lambda: len(runningBus.sessions()) == 1)
        session = runningBus.sessions()[0]
        assert session.getSessionId() != dspId
        assert session.getSessionClass() == 'WORKER'
        assert runningBus.bus.getSession(dspId) is None
    finally:
        sock.close()


def test_the_owner_can_reconnect_to_its_session(runningBus, certs):
    # the same certificate asks for the id again once the slot is free
    dspId = droppedDispatcher(runningBus, certs)
    sock = rawSession(runningBus, certs, connectionRequest('DSP', dspId))
    try:
        assert waitFor(lambda: [s.getSessionId() for s in
                                runningBus.sessions()] == [dspId])
    finally:
        sock.close()


def test_the_bus_stamps_the_sender_of_every_message(runningBus, certs,
                                                    registerWatcher):
    """A client cannot claim to be another session: the bus overwrites the
    sessionId header with the session the message arrived on."""
    sock = rawSession(runningBus, certs.nodeTls(),
                      connectionRequest('WORKER'),
                      registerMessage(workerNode('node-a')))
    try:
        got = []
        assert waitFor(lambda: got.extend(registered(registerWatcher)) or got)
        assert got[0].getSessionId().startswith('WORKER-')
        assert got[0].getSessionId() != 'raw-session'
    finally:
        sock.close()


# -- US-002: the command-line client -------------------------------------------

class QuietListener(object):
    def _primeOutput(self, jobId):
        pass

    def _serveLoopHook(self):
        pass


def clientCfg(tls=None):
    cfg = buildcfg.BuildConfiguration(False)
    if tls:
        cfg.messageBusCert, cfg.messageBusKey = tls.cert, tls.key
        cfg.messageBusCA = tls.ca
    return cfg


def test_event_receiver_connects_with_the_clients_bus_settings(
        runningBus, certs):
    cfg = clientCfg(certs.nodeTls())
    receiver = rmakeclient.EventReceiver(7, '127.0.0.1', runningBus.port,
                                         QuietListener(), cfg=cfg)
    try:
        assert [s.getSessionClass() for s in runningBus.sessions()] == ['CLI']
    finally:
        receiver.disconnect()


@pytest.mark.parametrize('setting', SETTINGS)
def test_event_receiver_without_a_bus_setting_names_it(certs, setting):
    cfg = clientCfg(certs.tls())
    cfg[setting] = None
    with pytest.raises(errors.RmakeError) as exc:
        rmakeclient.EventReceiver(7, '127.0.0.1', 1, QuietListener(), cfg=cfg)
    assert '%s is not set' % setting in str(exc.value)


def test_event_receiver_and_listen_to_events_require_cfg():
    with pytest.raises(TypeError):
        rmakeclient.EventReceiver(7, '127.0.0.1', 1, QuietListener())
    with pytest.raises(TypeError):
        rmakeclient.rMakeClient.listenToEvents(None, 'uri', 7, None)


def test_bus_settings_do_not_cross_the_bus_in_a_job_config(certs):
    cfg = clientCfg(certs.nodeTls())
    frozen_ = buildcfg.SanitizedBuildConfiguration.__freeze__(cfg)
    assert not [k for k in frozen_ if k.startswith('messageBus')]
