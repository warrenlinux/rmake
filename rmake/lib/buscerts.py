"""
Certificates for the rMake message bus, made with the openssl command line.

One generator for every user of the bus: the rmake-bus-certs command, the
end-to-end driver, Warren and the unit tests (rmake_test/bustlshelp.py).  It
makes an EC (prime256v1) CA and the certificates the bus needs (see
docs/message-bus-tls.md): a server certificate for the bus, the server side
components and the tap, a certificate per build node (CN and DNS SAN equal the
node's name) and a certificate for command-line clients.

Private keys are written by openssl straight to a file (-keyout) and are
only ever passed on by path.  Nothing here prints, logs or returns key data;
the commands print the paths they wrote.  Keys are mode 0600 and are created
under umask 077, so there is no moment when they are readable by others.
"""
import argparse
import contextlib
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile

CA_CERT = 'ca.crt'
CA_KEY = 'ca.key'
SERVER = 'server'
# the names a local component or the node on the same host reaches the bus by
DEFAULT_NAMES = ('localhost', '127.0.0.1')
CA_DAYS = 3650
LEAF_DAYS = 825

_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*$')
_MAX_NAME = 64


class CertError(Exception):
    """A request that cannot be honoured; the message is safe to print."""


@contextlib.contextmanager
def _private():
    old = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(old)


def _openssl(*args):
    try:
        r = subprocess.run(['openssl'] + list(args), stdin=subprocess.DEVNULL,
                           capture_output=True, text=True)
    except OSError as err:
        raise CertError('cannot run openssl: %s' % err)
    if r.returncode:
        # openssl never echoes key material on stderr
        raise CertError('openssl %s failed: %s' % (args[0], r.stderr.strip()))


def makeCa(certPath, keyPath, cn, days=CA_DAYS):
    """Write a self-signed CA certificate and its key."""
    with _private():
        _openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt',
                 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', keyPath,
                 '-out', certPath, '-subj', '/CN=%s' % cn, '-days',
                 str(days), '-config', '/dev/null', '-addext',
                 'basicConstraints=critical,CA:TRUE', '-addext',
                 'keyUsage=critical,keyCertSign,cRLSign', '-addext',
                 'subjectKeyIdentifier=hash')
    os.chmod(keyPath, 0o600)


def makeLeaf(certPath, keyPath, caCert, caKey, cn, san, days=LEAF_DAYS):
    """
    Write a certificate (CN cn, subjectAltName san, an openssl list such as
    'DNS:a,IP:127.0.0.1') signed by the CA, and its key.
    """
    with _private():
        tmp = tempfile.mkdtemp(prefix='.certs-', dir=os.path.dirname(
            os.path.abspath(keyPath)))
        try:
            csr = os.path.join(tmp, 'req')
            ext = os.path.join(tmp, 'ext')
            with open(ext, 'w') as f:
                f.write('basicConstraints = critical,CA:FALSE\n'
                        'keyUsage = critical,digitalSignature\n'
                        'extendedKeyUsage = serverAuth,clientAuth\n'
                        'subjectKeyIdentifier = hash\n'
                        'authorityKeyIdentifier = keyid\n'
                        'subjectAltName = %s\n' % san)
            _openssl('req', '-new', '-newkey', 'ec', '-pkeyopt',
                     'ec_paramgen_curve:prime256v1', '-nodes', '-keyout',
                     keyPath, '-out', csr, '-subj', '/CN=%s' % cn,
                     '-config', '/dev/null')
            os.chmod(keyPath, 0o600)
            _openssl('x509', '-req', '-in', csr, '-CA', caCert, '-CAkey',
                     caKey, '-CAcreateserial', '-out', certPath, '-days',
                     str(days), '-extfile', ext)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


def checkName(name):
    """A node or client name: a file name part and a DNS name, nothing else."""
    if not _NAME.match(name) or len(name) > _MAX_NAME:
        raise CertError('bad name %r: letters, digits, ".", "_" and "-", '
                        'starting with a letter or digit, at most %d '
                        'characters' % (name, _MAX_NAME))
    return name


def sanEntry(name):
    """'IP:x' for an address, 'DNS:x' for a host name."""
    try:
        return 'IP:%s' % ipaddress.ip_address(name)
    except ValueError:
        return 'DNS:%s' % checkName(name)


def checkDir(path, create=False):
    """
    The certificate directory: owned by the caller (or the caller is root)
    and closed to group and others.  Made 0700 when it does not exist.
    """
    if create and not os.path.lexists(path):
        os.makedirs(path, 0o700)
    try:
        st = os.stat(path)
    except OSError as err:
        raise CertError('%s: %s' % (path, err.strerror))
    if not os.path.isdir(path):
        raise CertError('%s is not a directory' % path)
    if st.st_mode & 0o077:
        raise CertError('%s is accessible to group or others (mode %o); '
                        'it must be 0700' % (path, st.st_mode & 0o7777))
    if os.geteuid() not in (0, st.st_uid):
        raise CertError('%s is owned by uid %d, not by the caller'
                        % (path, st.st_uid))
    return path


def _paths(d, name):
    return os.path.join(d, name + '.crt'), os.path.join(d, name + '.key')


def _ca(d):
    cert, key = os.path.join(d, CA_CERT), os.path.join(d, CA_KEY)
    for p in (cert, key):
        if not os.path.isfile(p):
            raise CertError('%s does not exist: make the CA first '
                            '(rmake-bus-certs ca %s)' % (p, d))
    return cert, key


def createCa(d, force=False, days=CA_DAYS):
    cert, key = os.path.join(d, CA_CERT), os.path.join(d, CA_KEY)
    if not force:
        for p in (cert, key):
            if os.path.lexists(p):
                raise CertError('%s exists; pass --force to replace the CA '
                                '(every certificate it signed stops working)'
                                % p)
    makeCa(cert, key, 'rmake message bus CA', days)
    return [cert, key]


def createServer(d, names, defaults=True, days=LEAF_DAYS):
    names = list(names)
    if defaults:
        names += [n for n in DEFAULT_NAMES if n not in names]
    if not names:
        raise CertError('the server certificate needs at least one name')
    san = ','.join(sanEntry(n) for n in names)
    caCert, caKey = _ca(d)
    cert, key = _paths(d, SERVER)
    makeLeaf(cert, key, caCert, caKey, 'rmake-bus-server', san, days)
    return [cert, key]


def createNode(d, name, days=LEAF_DAYS):
    """A certificate with CN and DNS SAN name (a node or a client)."""
    checkName(name)
    caCert, caKey = _ca(d)
    cert, key = _paths(d, name)
    makeLeaf(cert, key, caCert, caKey, name, 'DNS:%s' % name, days)
    return [cert, key]


def keyPattern(d, outPath):
    """
    Write the base64 body lines of every *.key in d, only the full-length
    ones (short last lines and the BEGIN/END lines would match too much), to
    outPath (0600), one per line, for grep -F -f.  Returns how many lines.
    """
    lines = []
    for name in sorted(os.listdir(d)):
        if not name.endswith('.key'):
            continue
        with open(os.path.join(d, name)) as f:
            for line in f:
                line = line.strip()
                if len(line) == 64 and not line.startswith('-'):
                    lines.append(line)
    if not lines:
        raise CertError('no private key material found in %s' % d)
    fd = os.open(outPath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        os.fchmod(f.fileno(), 0o600)
        f.write('\n'.join(lines) + '\n')
    return len(lines)


def _parser():
    p = argparse.ArgumentParser(
        prog='rmake-bus-certs',
        description='Make the certificates of the rMake message bus in a '
                    'private directory.  Prints the paths it wrote, never '
                    'key data.')
    sub = p.add_subparsers(dest='cmd', metavar='COMMAND')
    sub.required = True
    s = sub.add_parser('ca', help='make the bus CA (ca.crt, ca.key)')
    s.add_argument('dir')
    s.add_argument('--force', action='store_true',
                   help='replace an existing CA')
    s.add_argument('--days', type=int, default=CA_DAYS)
    s = sub.add_parser('server', help='make server.crt and server.key')
    s.add_argument('dir')
    s.add_argument('names', nargs='*', metavar='NAME',
                   help='host names and IP addresses the bus is reached by')
    s.add_argument('--no-default-names', action='store_true',
                   help='do not add localhost and 127.0.0.1')
    s.add_argument('--days', type=int, default=LEAF_DAYS)
    for cmd, what in (('node', 'a build node'), ('client', 'a client')):
        s = sub.add_parser(cmd, help='make NAME.crt and NAME.key for %s '
                           '(CN and DNS name NAME)' % what)
        s.add_argument('dir')
        s.add_argument('name', metavar='NAME')
        s.add_argument('--days', type=int, default=LEAF_DAYS)
    s = sub.add_parser('key-pattern', help='write the base64 lines of the '
                       'keys in DIR to OUTFILE (0600) for grep -F -f')
    s.add_argument('dir')
    s.add_argument('outfile')
    return p


def main(argv):
    os.umask(0o077)
    args = _parser().parse_args(argv)
    try:
        if args.cmd == 'key-pattern':
            checkDir(args.dir)
            keyPattern(args.dir, args.outfile)
            out = [args.outfile]
        else:
            checkDir(args.dir, create=True)
            if args.cmd == 'ca':
                out = createCa(args.dir, args.force, args.days)
            elif args.cmd == 'server':
                out = createServer(args.dir, args.names,
                                   not args.no_default_names, args.days)
            else:
                out = createNode(args.dir, args.name, args.days)
    except CertError as err:
        print('rmake-bus-certs: %s' % err, file=sys.stderr)
        return 1
    for path in out:
        print(path)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
