"""
Throwaway certificates for the message bus tests.

Everything is generated at test time with the openssl command line into a
private temporary directory (mode 0700, keys 0600) that is removed at exit.
Key files are only ever passed to openssl by path. Nothing here is committed
and nothing is a real credential.
"""
import atexit
import os
import shutil
import subprocess
import tempfile

from rmake.messagebus import bustls

# every name the tests use to reach a bus: nodes get 127.0.0.1, local
# components 'localhost', the helper binds '::'
_SAN = 'DNS:localhost,IP:127.0.0.1,IP:::1'

_cache = None


def _run(*args):
    r = subprocess.run(['openssl'] + list(args), stdin=subprocess.DEVNULL,
                       capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError('openssl %s failed: %s' % (args[0], r.stderr))


def _makeCa(d, name):
    key = os.path.join(d, name + '-ca.key')
    cert = os.path.join(d, name + '-ca.pem')
    _run('req', '-x509', '-newkey', 'ec', '-pkeyopt',
         'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', key,
         '-out', cert, '-subj', '/CN=rmake test %s CA' % name, '-days', '2',
         '-config', '/dev/null', '-addext',
         'basicConstraints=critical,CA:TRUE', '-addext',
         'keyUsage=critical,keyCertSign,cRLSign', '-addext',
         'subjectKeyIdentifier=hash')
    os.chmod(key, 0o600)
    return cert, key


def _makeLeaf(d, name, caCert, caKey, san):
    key = os.path.join(d, name + '.key')
    csr = os.path.join(d, name + '.csr')
    cert = os.path.join(d, name + '.pem')
    ext = os.path.join(d, name + '.ext')
    with open(ext, 'w') as f:
        f.write('basicConstraints = critical,CA:FALSE\n'
                'keyUsage = critical,digitalSignature\n'
                'extendedKeyUsage = serverAuth,clientAuth\n'
                'subjectKeyIdentifier = hash\n'
                'authorityKeyIdentifier = keyid\n'
                'subjectAltName = %s\n' % san)
    _run('req', '-new', '-newkey', 'ec', '-pkeyopt',
         'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', key,
         '-out', csr, '-subj', '/CN=%s' % name, '-config', '/dev/null')
    os.chmod(key, 0o600)
    _run('x509', '-req', '-in', csr, '-CA', caCert, '-CAkey', caKey,
         '-CAcreateserial', '-out', cert, '-days', '2', '-extfile', ext)
    return cert, key


class BusCerts(object):
    """
    Paths of the generated material.

    ca, cert, key       the bus CA and a cert/key it signed (server and client)
    otherCa, otherCert, otherKey
                        a second, unrelated CA and a cert/key it signed
    wrongNameCert, wrongNameKey
                        signed by the bus CA but valid only for other.example
    nodeCert, nodeKey   a build node's cert: CN node-a, DNS SANs node-a and
                        node-a.example
    sanNodeCert, sanNodeKey
                        CN node-x, but its only DNS SAN is node-b2
    """

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix='rmake-bustls-')
        os.chmod(self.dir, 0o700)
        d = self.dir
        self.ca, caKey = _makeCa(d, 'bus')
        self.cert, self.key = _makeLeaf(d, 'bus', self.ca, caKey, _SAN)
        self.otherCa, otherKey = _makeCa(d, 'other')
        self.otherCert, self.otherKey = _makeLeaf(d, 'other', self.otherCa,
                                                  otherKey, _SAN)
        self.wrongNameCert, self.wrongNameKey = _makeLeaf(
            d, 'wrongname', self.ca, caKey, 'DNS:other.example')
        self.nodeCert, self.nodeKey = _makeLeaf(
            d, 'node-a', self.ca, caKey, 'DNS:node-a,DNS:node-a.example')
        self.sanNodeCert, self.sanNodeKey = _makeLeaf(
            d, 'node-x', self.ca, caKey, 'DNS:node-b2')

    def tls(self):
        """BusTls for a certificate the bus CA signed."""
        return bustls.BusTls(self.cert, self.key, self.ca)

    def otherCaTls(self):
        """BusTls whose cert is from another CA (trusting the bus CA)."""
        return bustls.BusTls(self.otherCert, self.otherKey, self.ca)

    def wrongNameTls(self):
        """BusTls whose cert has the bus CA but a name that is not ours."""
        return bustls.BusTls(self.wrongNameCert, self.wrongNameKey, self.ca)

    def nodeTls(self):
        """BusTls for the build node certificate (node-a)."""
        return bustls.BusTls(self.nodeCert, self.nodeKey, self.ca)

    def sanNodeTls(self):
        """BusTls for the node certificate whose only DNS SAN is node-b2."""
        return bustls.BusTls(self.sanNodeCert, self.sanNodeKey, self.ca)

    def setConfig(self, cfg):
        cfg.messageBusCert = self.cert
        cfg.messageBusKey = self.key
        cfg.messageBusCA = self.ca


def _cleanup(ownerPid):
    # A forked child that exits through sys.exit runs inherited atexit
    # handlers; only the process that made the certificates removes them.
    global _cache
    if _cache is not None and os.getpid() == ownerPid:
        shutil.rmtree(_cache.dir, ignore_errors=True)
        _cache = None


def getBusCerts():
    """The per-process certificates, generated on first use."""
    global _cache
    if _cache is None:
        _cache = BusCerts()
        atexit.register(_cleanup, os.getpid())
    return _cache


def busTls():
    return getBusCerts().tls()


def configureBusTls(cfg):
    """Point a server or node config at the throwaway certificates."""
    getBusCerts().setConfig(cfg)
