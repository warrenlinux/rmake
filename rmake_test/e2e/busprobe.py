#!/usr/bin/env python3
#
# Copyright (c) SAS Institute Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""Refusal probes for the rMake message bus (driver.sh, multihost.sh).

    busprobe.py plain HOST PORT
    busprobe.py wrongca HOST PORT CERT KEY CA

plain sends a plain HTTP request to the bus port.  wrongca opens a TLS
session that verifies the server with CA (the real bus CA, so a failure
cannot come from the client's side) and presents CERT and KEY, a certificate
of some other CA.  Paths only: key material is never read into argv or output.

Exit status 0: the bus refused (printed "refused: ..."); 1: it did not
(printed "accepted: ..."); 2: the probe itself could not do its job
(connection failed, or the server certificate did not verify).

Under TLS 1.3 the client handshake completes before the server judges the
client certificate, so the refusal shows up as an alert or an end of stream on
the first read.  Only a handshake error, an alert, a reset or EOF count as
refused: a reply or a session that stays open is not.
"""
import os
import socket
import ssl
import sys

TIMEOUT = float(os.environ.get('BUSPROBE_TIMEOUT', '10'))
TLS_ALERT = 21


def _refused(why):
    print('refused: %s' % why)
    return 0


def _accepted(why):
    print('accepted: %s' % why)
    return 1


def _connect(host, port):
    try:
        return socket.create_connection((host, port), timeout=TIMEOUT)
    except OSError as err:
        print('probe error: cannot connect to %s:%s: %s' % (host, port, err))
        return None


def plain(host, port):
    sock = _connect(host, port)
    if sock is None:
        return 2
    data = b''
    try:
        sock.sendall(b'GET / HTTP/1.0\r\n\r\n')
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        return _accepted('no answer and no close within %ss' % TIMEOUT)
    except OSError as err:
        return _refused('closed (%s)' % type(err).__name__)
    finally:
        sock.close()
    # a TLS alert (record type 21) is the bus refusing, not a reply
    if data and data[0] != TLS_ALERT:
        return _accepted('replied with %d bytes' % len(data))
    return _refused('closed without a reply')


def wrongca(host, port, cert, key, ca):
    sock = _connect(host, port)
    if sock is None:
        return 2
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.load_verify_locations(ca)
    ctx.load_cert_chain(cert, key)
    try:
        try:
            tls = ctx.wrap_socket(sock, server_hostname=host)
        except ssl.SSLCertVerificationError as err:
            print('probe error: the server certificate did not verify: %s' % err)
            return 2
        except (ssl.SSLError, OSError) as err:
            return _refused('handshake: %s' % type(err).__name__)
        try:
            data = tls.recv(4096)
        except socket.timeout:
            return _accepted('the session stayed open for %ss' % TIMEOUT)
        except (ssl.SSLError, OSError) as err:
            return _refused('after the handshake: %s' % (getattr(err, 'reason', None) or type(err).__name__))
        if not data:
            return _refused('end of stream after the handshake')
        return _accepted('received %d bytes' % len(data))
    finally:
        sock.close()


def main(argv):
    if len(argv) == 3 and argv[0] == 'plain':
        return plain(argv[1], int(argv[2]))
    if len(argv) == 6 and argv[0] == 'wrongca':
        return wrongca(argv[1], int(argv[2]), *argv[3:])
    print(__doc__.strip().split('\n\n')[0], file=sys.stderr)
    return 64


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
