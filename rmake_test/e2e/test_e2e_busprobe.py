"""
Fast checks (no driver run, no root) that the refusal probes of the
multi-host proof (busprobe.py, used by driver.sh and multihost.sh) really
tell a refusing bus from an accepting one.  Each probe runs against

  * a listener that accepts what the bus must refuse (plain TCP echo, an
    HTTP server, a TLS server that asks for no client certificate), where it
    must report "not refused" (exit 1), and
  * a TLS listener that demands a client certificate of the CA, where the
    plain probe and the wrong-CA probe must report "refused" (exit 0) and a
    probe with a certificate of the right CA must not.

So an assertion built on the probe would fail if the bus accepted the
connection.
"""
import os
import socket
import ssl
import subprocess
import sys
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PROBE = os.path.join(HERE, 'busprobe.py')
CERTS = os.path.join(ROOT, 'commands', 'rmake-bus-certs')


def _certs(path, *roles):
    env = dict(os.environ, PYTHONPATH=ROOT)
    path = str(path)
    subprocess.run([sys.executable, CERTS, 'ca', path], check=True,
            capture_output=True, env=env, stdin=subprocess.DEVNULL)
    for role in roles:
        subprocess.run([sys.executable, CERTS, role.split()[0], path] + role.split()[1:],
                check=True, capture_output=True, env=env,
                stdin=subprocess.DEVNULL)


def _probe(*args):
    r = subprocess.run([sys.executable, PROBE] + [str(a) for a in args],
            capture_output=True, text=True, stdin=subprocess.DEVNULL,
            env=dict(os.environ, BUSPROBE_TIMEOUT='2'), timeout=60)
    return r.returncode, r.stdout + r.stderr


class _Listener:
    """A TCP listener on 127.0.0.1; handler(conn) runs per connection."""

    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        self.stop = False
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        self.sock.settimeout(0.2)
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def _one(self, conn):
        try:
            self.handler(conn)
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()

    def close(self):
        self.stop = True
        self.thread.join(2)
        self.sock.close()


@pytest.fixture
def listeners():
    made = []

    def make(handler):
        lst = _Listener(handler)
        made.append(lst)
        return lst
    yield make
    for lst in made:
        lst.close()


def _echo(conn):
    conn.settimeout(5)
    data = conn.recv(4096)
    conn.sendall(data or b'x')


def _httpReply(conn):
    conn.settimeout(5)
    conn.recv(4096)
    conn.sendall(b'HTTP/1.0 200 OK\r\n\r\nhello\r\n')


def _tlsServer(tmp_path, require, serve):
    """handler: TLS server certified by the CA of tmp_path/good."""
    good = tmp_path / 'good'
    _certs(good, 'server')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(good / 'server.crt'), str(good / 'server.key'))
    if require:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(str(good / 'ca.crt'))

    def handler(conn):
        conn.settimeout(5)
        with ctx.wrap_socket(conn, server_side=True) as tls:
            serve(tls)
    return good, handler


def _hold(tls):
    # a bus keeps the session open and waits for the client
    time.sleep(4)


def _greet(tls):
    tls.sendall(b'hello\n')
    time.sleep(1)


def test_plain_probe_reports_an_echo_listener_as_not_refused(listeners):
    rc, out = _probe('plain', '127.0.0.1', listeners(_echo).port)
    assert rc == 1, out


def test_plain_probe_reports_an_http_server_as_not_refused(listeners):
    rc, out = _probe('plain', '127.0.0.1', listeners(_httpReply).port)
    assert rc == 1, out


def test_plain_probe_reports_a_tls_listener_as_refused(tmp_path, listeners):
    good, handler = _tlsServer(tmp_path, True, _hold)
    rc, out = _probe('plain', '127.0.0.1', listeners(handler).port)
    assert rc == 0, out


def test_plain_probe_reports_a_closed_port_as_a_probe_error(listeners):
    lst = listeners(_echo)
    port = lst.port
    lst.close()
    rc, out = _probe('plain', '127.0.0.1', port)
    assert rc == 2, out


def _client(tmp_path, name):
    other = tmp_path / name
    _certs(other, 'client cli')
    return other


def test_wrongca_probe_is_refused_by_a_bus_that_demands_the_ca(tmp_path, listeners):
    good, handler = _tlsServer(tmp_path, True, _hold)
    other = _client(tmp_path, 'other')
    rc, out = _probe('wrongca', '127.0.0.1', listeners(handler).port,
            other / 'cli.crt', other / 'cli.key', good / 'ca.crt')
    assert rc == 0, out


def test_wrongca_probe_passes_a_certificate_of_the_right_ca(tmp_path, listeners):
    """The control: with a certificate of the CA the bus accepts, the probe
    must not report a refusal, or it would refuse everything."""
    good, handler = _tlsServer(tmp_path, True, _hold)
    # a client certificate issued by the same CA as the server's
    env = dict(os.environ, PYTHONPATH=ROOT)
    subprocess.run([sys.executable, CERTS, 'client', str(good), 'cli'],
            check=True, capture_output=True, env=env, stdin=subprocess.DEVNULL)
    rc, out = _probe('wrongca', '127.0.0.1', listeners(handler).port,
            good / 'cli.crt', good / 'cli.key', good / 'ca.crt')
    assert rc == 1, out


def test_wrongca_probe_reports_a_bus_that_asks_for_no_certificate(tmp_path, listeners):
    good, handler = _tlsServer(tmp_path, False, _greet)
    other = _client(tmp_path, 'other')
    rc, out = _probe('wrongca', '127.0.0.1', listeners(handler).port,
            other / 'cli.crt', other / 'cli.key', good / 'ca.crt')
    assert rc == 1, out


def test_wrongca_probe_does_not_pass_on_an_untrusted_server(tmp_path, listeners):
    """If the server certificate itself does not verify, the probe is broken
    (it would prove nothing about the client certificate): exit 2."""
    good, handler = _tlsServer(tmp_path, True, _hold)
    other = _client(tmp_path, 'other')
    rc, out = _probe('wrongca', '127.0.0.1', listeners(handler).port,
            other / 'cli.crt', other / 'cli.key', other / 'ca.crt')
    assert rc == 2, out
