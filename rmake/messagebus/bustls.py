"""
Mutual TLS for the rMake message bus.

This is the only place that builds TLS contexts for the bus. Both sides
require TLS 1.2 or newer and a certificate signed by the bus CA
(messageBusCA); there is no way to turn any of it off and no plaintext
fallback. Private key material is only ever handled as a path.
"""
import os
import re
import ssl

from rmake import errors

# the config keys, in the order they are checked
_SETTINGS = (('cert', 'messageBusCert'),
             ('key', 'messageBusKey'),
             ('ca', 'messageBusCA'))


def _noPassword():
    # an encrypted key must fail, never prompt on a terminal
    raise ssl.SSLError('the message bus key must not be passphrase protected')


class BusTls(object):
    """Paths of the certificate, private key and CA for one bus endpoint."""

    __slots__ = ('cert', 'key', 'ca')

    def __init__(self, cert, key, ca):
        self.cert = cert
        self.key = key
        self.ca = ca

    @classmethod
    def fromConfig(cls, cfg):
        """
        Build the settings from a server or node configuration. Raises
        RmakeError naming the first setting that is missing or unreadable.
        """
        tls = cls(*[getattr(cfg, name, None) for _, name in _SETTINGS])
        tls.validate()
        return tls

    def validate(self):
        for attr, name in _SETTINGS:
            path = getattr(self, attr)
            if not path:
                raise errors.RmakeError('%s is not set' % name)
            try:
                if not os.access(path, os.R_OK):
                    raise OSError('not readable')
                with open(path, 'rb'):
                    pass
            except OSError:
                raise errors.RmakeError(
                    '%s (%s) cannot be read' % (name, path))


def checkConfig(cfg):
    """Raise RmakeError naming a missing or unreadable bus TLS setting."""
    BusTls.fromConfig(cfg)


_PEM_CERT = re.compile(
    r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', re.S)


def certDer(path):
    """
    DER encoding of the first certificate in a PEM file (the leaf, when the
    file holds a chain). Reads the certificate only, never the key.
    """
    with open(path) as f:
        found = _PEM_CERT.search(f.read())
    if not found:
        raise errors.RmakeError('%s holds no certificate' % path)
    return ssl.PEM_cert_to_DER_cert(found.group(0))


def peerNames(peercert):
    """
    The names a peer certificate vouches for, from SSLSocket.getpeercert():
    its subject commonName values and its DNS subjectAltName entries. IP and
    other SAN types are not names. Comparison is exact and case sensitive.
    """
    names = []
    for rdn in peercert.get('subject', ()):
        names.extend(value for key, value in rdn if key == 'commonName')
    names.extend(value for kind, value in peercert.get('subjectAltName', ())
                 if kind == 'DNS')
    return tuple(dict.fromkeys(names))


def _loadedContext(protocol, tls):
    tls.validate()
    ctx = ssl.SSLContext(protocol)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # only the bus CA is trusted, never the system store
    ctx.load_verify_locations(cafile=tls.ca)
    ctx.load_cert_chain(tls.cert, tls.key, password=_noPassword)
    return ctx


def makeServerContext(tls):
    """Context for the bus listener: clients must present a bus-CA cert."""
    ctx = _loadedContext(ssl.PROTOCOL_TLS_SERVER, tls)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def makeClientContext(tls):
    """Context for a bus client: verify the bus cert and its host name."""
    ctx = _loadedContext(ssl.PROTOCOL_TLS_CLIENT, tls)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class NonBlockingTlsMixin(object):
    """
    TLS for an asyncore dispatcher whose socket is a non-blocking SSLSocket
    created with do_handshake_on_connect=False. Put it before the dispatcher
    class, and set _handshaking = True when the socket is attached.

    The handshake is driven from the read and write handlers: writable()
    reports the socket as writable during the handshake only when OpenSSL
    asked for a write, so the loop never spins. A subclass supplies
    handshakeFailed(err), which must raise, and handshakeDone().

    SSL error codes are not in asyncore's disconnect set, so the want-read
    and want-write conditions are caught in send and recv, before asyncore
    sees them.
    """

    _handshaking = False
    _wantWrite = False

    def doHandshake(self):
        """Advance the handshake; True once it is complete."""
        try:
            self.socket.do_handshake()
        except ssl.SSLWantReadError:
            self._wantWrite = False
            return False
        except ssl.SSLWantWriteError:
            self._wantWrite = True
            return False
        except (ssl.SSLError, OSError) as err:
            self.handshakeFailed(err)
            raise
        self._handshaking = False
        self._wantWrite = False
        self.handshakeDone()
        return True

    def handshakeReady(self):
        """
        For a read handler: True when it should go on to read messages
        (the handshake is done and decrypted data is already waiting).
        """
        if self._handshaking:
            return self.doHandshake() and self.tlsPending()
        return True

    def writable(self):
        if self._handshaking:
            return self._wantWrite
        return self.messageProcessor.hasData()

    def recv(self, bufferSize):
        try:
            return super().recv(bufferSize)
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
            # a short read; the envelope reader treats b'' as "not yet"
            return b''
        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
            self.handle_close()
            return b''

    def send(self, data):
        try:
            return super().send(data)
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
            return 0

    def tlsPending(self):
        """True when decrypted bytes are buffered in the SSL layer."""
        try:
            return bool(self.connected and self.socket.pending())
        except (ssl.SSLError, OSError, ValueError):
            return False
