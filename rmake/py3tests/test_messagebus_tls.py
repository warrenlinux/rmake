"""The message bus listens and connects with mutual TLS, and only that."""
import os
import shutil
import socket
import ssl
import threading
import time
import types

import pytest

from rmake import errors
from rmake.lib import logger
from rmake.messagebus import bustls
from rmake.messagebus import busclient
from rmake.messagebus import envelope
from rmake.messagebus import messageprocessor
from rmake.messagebus import messages
from rmake.multinode.server import messagebus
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


def connectionRequest():
    m = messages.ConnectionRequest()
    m.set(None, None, 'Test', None, [])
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


# -- US-001: the listener --------------------------------------------------

def test_plain_tcp_client_gets_no_bus_response(runningBus):
    sock = socket.create_connection(('127.0.0.1', runningBus.port),
                                    timeout=DEADLINE)
    sock.sendall(frozen(connectionRequest()))
    data, why = drain(sock)
    sock.close()
    # OpenSSL may answer with a TLS alert record; that is not a bus response
    assert envelope.PLead.magic not in data
    assert why in ('eof', 'ConnectionResetError')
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
        first = connectionRequest()
        second = messages.NodeStatus()
        second.set('y', 'CONNECTED')
        second.direct('/test')
        second.stamp('raw:1', 'raw-session', time.time())
        sock.sendall(frozen(first, second))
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
