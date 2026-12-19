# Message bus TLS: settings, certificates and the rmake-bus-certs script

The message bus (`rmake-server`, port `messageBusPort`, default 50900) uses
mutual TLS (TLS 1.2 or newer). There is no plaintext mode and no setting that
turns verification off: the server refuses to start, and a node or command
line client fails with an error naming the setting, unless all three settings
below are set and readable. Every certificate must be signed by the bus CA.

## The three settings

| setting          | value                                                   |
|------------------|---------------------------------------------------------|
| `messageBusCert` | path of the certificate this host presents on the bus   |
| `messageBusKey`  | path of its private key (not passphrase protected)      |
| `messageBusCA`   | path of the CA certificate that signs every bus certificate |

Which certificate each component uses:

| file       | certificate | notes |
|------------|-------------|-------|
| `serverrc` | the server certificate (`server.crt`, `server.key`) | also used by everything on the server side that opens a bus session: the dispatcher, builder proxies, subscribers, `rmake-admin`, and any tap. The bus recognises its own certificate by its bytes; only a session with that certificate may use every session class. |
| `noderc`   | a node certificate whose common name or DNS name is the node's `name` | a node certificate may only register as a build node (WORKER) or client (CLI). The bus refuses the registration if `name` is neither the CN nor a DNS SAN. |
| `rmakerc`  | a client certificate (any non-server certificate from the CA) | used by `rmake monitor`, `rmake commit` and `rmake build` while they wait for a job. Least privilege: use its own certificate, not the server's. |

The server certificate must be valid for every host name or address the bus is
reached by: nodes check it against the host they connect to, so its subject
alternative names (SAN) must include the bus address the nodes use (and
`localhost`/`127.0.0.1` for the local components, which the script adds by
default).

## rmake-bus-certs

`commands/rmake-bus-certs` (installed with the other `sbin` commands; the work
is in `rmake/lib/buscerts.py`) makes the CA and the certificates with the
`openssl` command line:

    rmake-bus-certs ca DIR [--force]
    rmake-bus-certs server DIR [--no-default-names] [NAME...]
    rmake-bus-certs node DIR NAME
    rmake-bus-certs client DIR NAME
    rmake-bus-certs key-pattern DIR OUTFILE

* `ca` writes `DIR/ca.crt` and `DIR/ca.key`. It refuses to replace an existing
  CA unless `--force` is given (everything the old CA signed stops working).
* `server` writes `DIR/server.crt` and `DIR/server.key`. Each NAME is a DNS
  name or an IP address (IPv4 or IPv6); `localhost` and `127.0.0.1` are always
  added unless `--no-default-names` is given.
* `node` and `client` write `DIR/NAME.crt` and `DIR/NAME.key` with common name
  and DNS SAN `NAME`. NAME may contain letters, digits, `.`, `_` and `-`, must
  start with a letter or digit and is at most 64 characters.
* `key-pattern` writes the full-length base64 lines of every `*.key` in DIR to
  OUTFILE (mode 0600), one per line, for `grep -F -f`: a leak scan for the key
  material. It prints only the path, and fails if there is no key material.

All the commands print the paths they wrote and nothing else: no key data, on
stdout or stderr. Keys are written by openssl straight to their file and are
never passed on a command line. The default validity is 3650 days for the CA
and 825 days for the others (`--days N`). Certificates are EC (prime256v1) with
the usual RFC 5280 extensions (CA:FALSE, digitalSignature, serverAuth and
clientAuth, subject and authority key identifiers).

Example, one host with a separate node host `build1.example`:

    install -d -m 0700 /etc/rmake/bus
    rmake-bus-certs ca /etc/rmake/bus
    rmake-bus-certs server /etc/rmake/bus bus.example 192.0.2.10
    rmake-bus-certs node /etc/rmake/bus build1.example
    rmake-bus-certs client /etc/rmake/bus cli

    # serverrc
    messageBusCert  /etc/rmake/bus/server.crt
    messageBusKey   /etc/rmake/bus/server.key
    messageBusCA    /etc/rmake/bus/ca.crt
    # noderc on build1.example (name build1.example)
    messageBusCert  /etc/rmake/bus/build1.example.crt
    messageBusKey   /etc/rmake/bus/build1.example.key
    messageBusCA    /etc/rmake/bus/ca.crt
    # rmakerc
    messageBusCert  /etc/rmake/bus/cli.crt
    messageBusKey   /etc/rmake/bus/cli.key
    messageBusCA    /etc/rmake/bus/ca.crt

## File permissions and ownership

* The script creates DIR as 0700 when it does not exist, and refuses a
  directory that is accessible to group or others or owned by someone else
  (root may use any). It runs under umask 077: keys are 0600 from the moment
  they exist, certificates 0600 as well.
* `rmake-server` and `rmake-node` start as root and switch to the `rmake` user
  before they read their keys. The server and node keys, certificates and the
  directory holding them must therefore be owned by `rmake`
  (`chown rmake:rmake DIR DIR/ca.crt DIR/server.* DIR/NAME.*`; the CA certificate
  is public, the CA key is not), mode 0700 for the
  directory and 0600 for the files.
* Keep the CA key (`ca.key`) where only the person who issues certificates can
  read it, and off the nodes: copy a node only `ca.crt`, its own certificate
  and its own key. Never put certificates under a build directory or anywhere
  the build chroot can reach.
* Never commit generated keys or certificates.

## Server and nodes in separate containers

The bus can listen on a network address (`rmake-messagebus --bind ADDR`, with
`messageBusHost NAME` in serverrc: `rmake-server` then starts no bus of its
own and tells the nodes to use NAME; the default stays 127.0.0.1). The server
certificate must name NAME and ADDR (`rmake-bus-certs server DIR NAME ADDR`).
A node learns the bus address from `rmakeUrl` of its noderc, so the server
lists an `http://NAME:9999` URL as well as its Unix socket, on one line
(`rmakeUrl unix:///var/lib/rmake/socket http://NAME:9999`). That
node-to-server XML-RPC, the internal repository and the proxy are still plain
HTTP; only the bus is TLS. With an http `rmakeUrl` the server runs under
gunicorn, whose RPC workers read serverrc again and do not know the password
the server generates for the internal repository: put a `reposUser` line for
it in serverrc.

`rmake_test/e2e/multihost.sh` proves this on a temporary docker network, from
the macOS or Linux host (docker CLI, no container needed):

    cd rmake && bash rmake_test/e2e/multihost.sh
    CONARY_SRC=/path/to/conary bash rmake_test/e2e/multihost.sh   # default ../conary

It starts two devenv containers on the network (`DEVENV_NETWORK`,
`DEVENV_NAME`; see devenv/README.md) running `rmake_test/e2e/driver.sh` as
`E2E_ROLE=server` (repository, bus on the container's address, rmake-server)
and `E2E_ROLE=node` (rmake-node only). The node gets its certificate, its key,
`ca.crt` and its noderc (which holds repository passwords) through a handoff
directory below /build and reaches the server only over the network. The
one-C-file build must be Built, committed and listed by `conary rq`; from the
node container a plain TCP client and a client with a certificate of another
CA (`rmake_test/e2e/busprobe.py`) must be refused, and the server's
messagebus.log must show both refusals. The containers and the network are
removed on every exit and the script checks that none carrying its run suffix
is left. Do not run it at the same time as the local e2e.

## Rotation

There is no revocation list. To rotate, or after a key may have leaked: make a
new CA (`ca DIR --force`, or a new directory), reissue the server, node and
client certificates from it, copy them to the hosts, and restart `rmake-server`
and every `rmake-node`. Certificates of the old CA stop working at once.

See also `man rmake-multinode` (the `messageBus*` settings).
