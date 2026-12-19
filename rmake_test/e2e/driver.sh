#!/bin/bash
# End-to-end single-host build (US-005): a local Conary repository holding the
# build requirements as Warren's Fedora 45 capsules, rmake-server as root on a
# Unix socket, a one-C-file recipe built in a chroot, committed, listed by
# conary rq.  Prints "E2E <key>: <value>" lines that test_e2e.py checks.
#
#   cd <conary checkout> && devenv/run-rmake --root bash /rmake/rmake_test/e2e/driver.sh </dev/null
#   cd <conary checkout> && devenv/run-rmake --root env E2E_REPO=hosted \
#       bash /rmake/rmake_test/e2e/driver.sh </dev/null
#
# E2E_REPO=local (default) builds against a repository started here.
# E2E_REPO=hosted builds against Warren's hosted repository (the conary-repo VM,
# https://host.docker.internal:8443/conary/, CA and admin password in
# /distro/work/repo-vm/): the runtime build requirements come from the capsules
# on localhost@bootstrap:fc45, the toolchain (gcc, make, binutils, glibc-devel,
# ...) from localhost@bootstrap:fc45-devel, which prep-hosted-toolchain.sh
# fills, the result is committed to localhost@rmake:e2e, and the support troves
# (conary, conary-policy) to localhost@rmake:support.  The fc45 label and
# group-bootstrap are only read: the run checks that both are unchanged.
# Credentials stay in 0600 files in the
# container's /tmp and are removed at exit.  Exit status 77: the hosted
# repository, or its files, are not there.
#
# The message bus needs mutual TLS: every run makes a throwaway CA and the
# certificates (rmake-bus-certs, rmake/lib/buscerts.py) in $SCRATCH/buscerts:
# the server certificate for rmake-server and the bus tap, a node certificate
# named like the node, and a client certificate for rmakerc.  Hosted mode
# also scans for the bus private keys, like for the repository password.
#
# E2E_ROLE=local (default) is all of the above in one container.  E2E_ROLE=server
# and E2E_ROLE=node are the two halves of the two-container proof that
# multihost.sh starts on a shared container network: the server half runs the
# repository, the message bus on its network address and rmake-server, and
# hands the node its certificate, the CA certificate and its configuration
# through the directory $E2E_HANDOFF; the node half runs only rmake-node, first
# checking from its own container that the bus refuses a plain TCP client and
# a client with a certificate of another CA.  Both halves need E2E_SELF (the
# name of their own container on the network), E2E_PEER (the other container's
# name) and E2E_HANDOFF (the handoff directory below /build).
#
# Needs root and CAP_SYS_ADMIN (chroothelper unshares and mounts).  All state is
# under $E2E_STATE (default /build/rmake-e2e, the container's named volume) except
# the rMake server's own directories, which stay in the container.  Warren's
# scripts are used unmodified, with their own state directory and port, so
# Warren's /build/bootstrap repository (port 17710) is never touched.
set -euo pipefail

E2E=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RMAKE_SRC=$(cd "$E2E/../.." && pwd)
DISTRO=${DISTRO:-/distro}
E2E_STATE=${E2E_STATE:-/build/rmake-e2e}
E2E_REPO=${E2E_REPO:-local}
case $E2E_REPO in local|hosted) ;; *) echo "driver: E2E_REPO must be local or hosted" >&2; exit 2;; esac
E2E_ROLE=${E2E_ROLE:-local}
case $E2E_ROLE in local|server|node) ;; *) echo "driver: E2E_ROLE must be local, server or node" >&2; exit 2;; esac
if [ "$E2E_ROLE" != local ]; then
    [ "$E2E_REPO" = local ] || { echo "driver: E2E_ROLE=$E2E_ROLE needs E2E_REPO=local" >&2; exit 2; }
    for _v in E2E_SELF E2E_PEER E2E_HANDOFF; do
        case ${!_v:-} in
            ''|*[!A-Za-z0-9_./-]*|-*|.*) echo "driver: E2E_ROLE=$E2E_ROLE needs a safe $_v" >&2; exit 2;;
        esac
    done
    # the server half runs rm -rf on it as root: only a run directory under /build
    case $E2E_HANDOFF in
        /build/rmake-multihost-*/*|*..*) echo "driver: E2E_HANDOFF must be /build/rmake-multihost-<suffix>" >&2; exit 2;;
        /build/rmake-multihost-?*) ;;
        *) echo "driver: E2E_HANDOFF must be /build/rmake-multihost-<suffix>" >&2; exit 2;;
    esac
fi
export REPO_PORT=17720
WORK=$E2E_STATE/work
POLICY_SRC=${POLICY_SRC:-/policy}
export PYTHONPATH=/src:$RMAKE_SRC
export PYTHONDONTWRITEBYTECODE=1

BUS_PORT=50900
NODE_NAME=e2e-node
# multi-host: the node's certificate directory in its own container, the
# server's XML-RPC port for the nodes, and the address of the bus (the server
# half sets BUS_IP and makes its server certificate valid for it)
NODE_BUS_DIR=/tmp/rmake-e2e-nodebus
RMAKE_HTTP_PORT=9999
BUS_IP=127.0.0.1
BUS_NAMES=
# how the jobs (and so the node) address the local repository: the Conary
# client never sends a request for a loopback address through a proxy, so the
# server half names it by its name on the network, which the proxy reaches
REPO_ADDR=127.0.0.1
say() { echo "E2E $1: $2"; }
dump_logs() {
    local f
    for f in /var/log/rmake/*.log /var/log/rmake/*.out; do
        [ -s "$f" ] || continue
        case $f in */repos.log|*/messagebus.log|*/xmlrpc.log) continue;; esac
        # the proxy is the TLS endpoint of the hosted mode: its log tells why
        [ "$E2E_REPO" = hosted ] || case $f in */proxy.log) continue;; esac
        echo "---- $f (tail)" >&2
        tail -n 40 "$f" >&2
    done
}
die() {
    echo "driver: $*" >&2
    dump_logs
    # E2E_HOLD=1: keep the container for docker exec while debugging
    [ -z "${E2E_HOLD:-}" ] || sleep 3000
    exit 1
}
log() { echo "driver: $*" >&2; }

[ "$(id -u)" = 0 ] || die "run as root (devenv/run-rmake --root)"
grep -q '^CapEff:.*' /proc/self/status
capeff=$(awk '/^CapEff:/ {print $2}' /proc/self/status)
[ $(( (0x$capeff >> 21) & 1 )) = 1 ] || die "CAP_SYS_ADMIN missing (use devenv/run-rmake)"
[ "$E2E_ROLE" = node ] || [ -d "$DISTRO" ] || die "$DISTRO (warren checkout) is not mounted"
getent passwd rmake rmake-chroot >/dev/null || die "users rmake and rmake-chroot are missing from the image"

# ---- hosted mode: the repository VM's files and its port ---------------------
REPO_URL=${REPO_URL:-https://host.docker.internal:8443/conary/}
VM_DIR=$DISTRO/work/repo-vm
CA=$VM_DIR/ca.crt
PWFILE=$VM_DIR/admin-password
WRONG_CA=/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
BOOTSTRAP_LABEL=localhost@bootstrap:fc45
DEVEL_LABEL=localhost@bootstrap:fc45-devel
if [ "$E2E_REPO" = hosted ]; then
    for f in "$CA" "$PWFILE"; do
        [ -s "$f" ] || { echo "driver: $f is missing or empty; on the host run warren's repo-vm.sh up" >&2; exit 77; }
    done
    [ -s "$WRONG_CA" ] || die "$WRONG_CA (the system CA bundle) is missing"
    # only an unreachable repository skips: a TLS or login failure later is a failure
    python3 - "$REPO_URL" <<'PY' || { echo "driver: the hosted repository $REPO_URL does not accept connections" >&2; exit 77; }
import socket, sys, urllib.parse
u = urllib.parse.urlsplit(sys.argv[1])
socket.create_connection((u.hostname, u.port or 443), timeout=5).close()
PY
fi

# the node half never touches the state of the repository ($E2E_STATE)
[ "$E2E_ROLE" = node ] || mkdir -p "$E2E_STATE"
SCRATCH=$(mktemp -d /tmp/rmake-e2e.XXXXXX)
SERVER_PID=
NODE_PID=
BUS_PID=
SAMPLER_PID=
TAP_PID=
BOOT_TMP=
if [ "$E2E_REPO" = hosted ]; then
    # repo_render_config writes the admin password into $BOOT/conaryrc: the
    # container's /tmp, never the /build volume
    BOOT_TMP=$(mktemp -d /tmp/rmake-e2e-boot.XXXXXX)
    export BOOT=$BOOT_TMP REPO_MODE=hosted REPO_URL REPO_CA=$CA REPO_PWFILE=$PWFILE
else
    export BOOT=$E2E_STATE/bootstrap
fi
[ "$E2E_ROLE" = node ] || . "$DISTRO/lib/repo.sh"

stop_rmake() {
    local pid
    # the standalone bus of the server half daemonises: its pid is in the pid file
    [ -z "$BUS_PID" ] || kill -TERM "$BUS_PID" 2>/dev/null || true
    BUS_PID=
    [ -z "$TAP_PID" ] || kill -TERM -- "-$TAP_PID" 2>/dev/null || true
    TAP_PID=
    for pid in $NODE_PID $SERVER_PID; do
        kill -TERM -- "-$pid" 2>/dev/null || true
        for _ in $(seq 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
        kill -KILL -- "-$pid" 2>/dev/null || true
    done
    NODE_PID=
    SERVER_PID=
}

# kill_node_leftovers: after the node was killed, no process may keep a chroot
# as its root and no mount may stay below /var/rmake/chroots
kill_node_leftovers() {
    local p
    for p in /proc/[0-9]*; do
        case $(readlink "$p/root" 2>/dev/null) in
            /var/rmake/chroots/*) kill -KILL "${p#/proc/}" 2>/dev/null || true;;
        esac
    done
    sleep 1
    umount -R /var/rmake/chroots 2>/dev/null || true
}

cleanup() {
    local rc=$?
    set +e
    [ -z "$SAMPLER_PID" ] || kill -TERM -- "-$SAMPLER_PID" 2>/dev/null
    stop_rmake
    [ "$E2E_ROLE" = node ] || repo_stop
    [ "$E2E_ROLE" != server ] || rm -rf "$E2E_HANDOFF"
    # leftover chroot mounts would make the removal of /var/rmake follow them
    umount -R /var/rmake/chroots 2>/dev/null
    rm -rf "$SCRATCH"
    [ -z "$BOOT_TMP" ] || rm -rf "$BOOT_TMP"
    exit $rc
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- 1. the repository: capsules, conary, conary-policy ----------------------
# Conary refuses to cook as root: prepare it as the owner of the state directory.
# (the node half has no repository: this block is skipped, not re-indented)
if [ "$E2E_ROLE" != node ]; then
owner=$(stat -c %u:%g "$E2E_STATE")
[ "${owner%%:*}" != 0 ] || die "$E2E_STATE is owned by root; chown it to the invoking user"
as_owner() {
    setpriv --reuid "${owner%%:*}" --regid "${owner##*:}" --clear-groups \
        env E2E_STATE="$E2E_STATE" DISTRO="$DISTRO" POLICY_SRC="$POLICY_SRC" HOME=/tmp "$@"
}
# the bootstrap label as the hosted repository lists it, packages and groups
bootstrap_snapshot() {
    as_owner bash "$E2E/prep-hosted.sh" rq --full-versions --flavors \
        --install-label "$BOOTSTRAP_LABEL" > "$1"
}
# group-bootstrap and everything it contains, as the hosted repository lists it
group_snapshot() {
    as_owner bash "$E2E/prep-hosted.sh" rq --full-versions --flavors --troves \
        "group-bootstrap=$BOOTSTRAP_LABEL" > "$1"
}
if [ "$E2E_REPO" = hosted ]; then
    chown "$owner" "$BOOT"
    chmod 0700 "$BOOT"
    # the very first thing: what the bootstrap label holds before any write
    bootstrap_snapshot "$SCRATCH/bootstrap.before" 2> "$SCRATCH/bootstrap.err" || {
        cat "$SCRATCH/bootstrap.err" >&2; die "cannot list $BOOTSTRAP_LABEL on the hosted repository"; }
    [ -s "$SCRATCH/bootstrap.before" ] || die "$BOOTSTRAP_LABEL lists no troves: no capsules in the hosted repository"
    group_snapshot "$SCRATCH/group.before" 2> "$SCRATCH/bootstrap.err" || {
        cat "$SCRATCH/bootstrap.err" >&2; die "cannot list group-bootstrap on the hosted repository"; }
    [ -s "$SCRATCH/group.before" ] || die "group-bootstrap is not on $BOOTSTRAP_LABEL"
    # the toolchain goes on its own label, after both snapshots
    as_owner bash "$E2E/prep-hosted-toolchain.sh" >&2 || die "committing the toolchain to $DEVEL_LABEL failed"
    as_owner bash "$E2E/prep-hosted.sh" prep >&2 || die "preparing the hosted repository failed"
    say repository "hosted $REPO_URL"
else
    chown -R "$owner" "$E2E_STATE"
    as_owner bash "$E2E/prep-repo.sh" >&2 || die "preparing the repository failed"
    repo_init
    repo_start
    say repository "$(repo_conary rq --labels | grep -c "$REPO_LABEL") troves on $REPO_LABEL"
fi
fi

# ---- 2. the rMake server -----------------------------------------------------
# Start from empty server state. The local and hosted modes both call their
# repository "localhost", so an internal repository, job database or cache
# left by the other mode in the same container points at the wrong upstream
# (a shadow whose history names troves the new upstream lacks: File Stream
# Missing). These directories are container-local.
umount -R /var/rmake/chroots 2>/dev/null || true
rm -rf /var/rmake /var/log/rmake /var/lib/rmake /srv/rmake
for d in /var/rmake /var/log/rmake /var/lib/rmake /srv/rmake /usr/libexec/rmake; do
    mkdir -p "$d"
done
chown rmake:rmake /var/rmake /var/log/rmake /var/lib/rmake /srv/rmake
chmod 0700 /var/rmake
# the build node insists on these, owned by rmake and mode 0700
for d in /var/rmake/chroots /var/rmake/archive /var/rmake/tmp; do
    install -d -o rmake -g rmake -m 0700 "$d"
done
# chroothelper must be setuid root and runnable by the rmake user only; it
# drops to rmake-chroot itself.  Installed in the container's own filesystem,
# never on the bind mount.
install -o root -g rmake -m 4750 "$RMAKE_SRC/commands/chroothelper" /usr/libexec/rmake/chroothelper
install -o root -g root -m 0755 "$RMAKE_SRC/commands/gen-cert.sh" /usr/libexec/rmake/gen-cert.sh

# Conary's configuration files where Conary looks for them (the rMake client
# and server read archDirs, useDirs and the rest from the default /etc/conary)
mkdir -p /etc/conary
cp -R /src/config/arch /src/config/use /src/config/components /src/config/site /etc/conary/
cp /src/config/macros /etc/conary/macros
find /etc/conary -name Makefile -delete

# The bus certificates: a CA of this run, in a private directory of its own
# (not below an rMake directory the leak scan reads).  The server and the node
# drop to the rmake user before they read their keys, so those files and the
# directory belong to rmake; the CA key and the client key stay root's.
BUS=$SCRATCH/buscerts
bus_certs() { python3 "$RMAKE_SRC/commands/rmake-bus-certs" "$@" >/dev/null; }
# bus_settings FILE NAME [DIR]: the three bus settings of a configuration file,
# as paths of the certificate NAME (server, the node's name, cli) in DIR ($BUS)
bus_settings() {
    local dir=${3:-$BUS}
    printf 'messageBusCert      %s\nmessageBusKey       %s\nmessageBusCA        %s\n' \
        "$dir/$2.crt" "$dir/$2.key" "$dir/ca.crt" >> "$1"
}
# The server half serves the bus on its address of the container network: the
# server certificate must be valid for the name and the address the node uses.
if [ "$E2E_ROLE" = server ]; then
    BUS_IP=$(getent ahostsv4 "$E2E_SELF" | awk '$1 !~ /^127\./ {print $1; exit}')
    [ -n "$BUS_IP" ] || die "no network address for $E2E_SELF (is the container on a user-defined network?)"
    BUS_NAMES="$E2E_SELF $BUS_IP"
    REPO_ADDR=$E2E_SELF
fi
# the node half gets its certificate through the handoff directory instead
if [ "$E2E_ROLE" != node ]; then
bus_certs ca "$BUS" || die "cannot make the bus CA"
# BUS_NAMES is empty in local mode: the default names only
bus_certs server "$BUS" $BUS_NAMES || die "cannot make the bus server certificate"
bus_certs node "$BUS" "$NODE_NAME" || die "cannot make the bus node certificate"
bus_certs client "$BUS" cli || die "cannot make the bus client certificate"
chown rmake:rmake "$BUS" "$BUS/ca.crt" "$BUS/server.crt" "$BUS/server.key" "$BUS/$NODE_NAME.crt" "$BUS/$NODE_NAME.key"
fi

# The client and server configuration.  The repository password goes into
# 0600 files, written with builtins only: never into argv, never echoed.
umask 077
if [ "$E2E_ROLE" = node ]; then
    :   # the node's configuration is the handoff noderc
elif [ "$E2E_REPO" = hosted ]; then
    PW=$(<"$PWFILE")
    [ -n "$PW" ] || die "$PWFILE is empty"
    # one-line pattern file for grep -f, trailing newline stripped (an empty
    # line would match everything)
    printf '%s\n' "$PW" > "$SCRATCH/pattern"
    # and the base64 lines of every bus private key (a zero from an empty
    # pattern would prove nothing: rmake-bus-certs fails without key lines)
    python3 "$RMAKE_SRC/commands/rmake-bus-certs" key-pattern "$BUS" "$SCRATCH/keypattern" >/dev/null ||
        die "no bus key pattern"
    cat "$SCRATCH/keypattern" >> "$SCRATCH/pattern"
    # write_client_rc CA: the rMake client config
    write_client_rc() {
        cat > "$SCRATCH/rmakerc" <<RC
rmakeUrl            unix:///var/lib/rmake/socket
buildLabel          localhost@rmake:e2e
# the conary built from this checkout comes first: the hosted one predates it;
# the toolchain label is last, so a runtime name always resolves to fc45
installLabelPath    localhost@rmake:support $BOOTSTRAP_LABEL $DEVEL_LABEL
resolveTroves       []
repositoryMap       localhost $REPO_URL
trustedCerts        $1
# the client loads the recipe on this host, which has no installed policy
policyDirs          $POLICY_SRC/policy
enforceManagedPolicy False
buildFlavor         is: $REPO_ARCH
flavor              is: $REPO_ARCH
name                rMake End To End
contact             e2e@example.invalid
RC
        printf 'user                localhost admin %s\n' "$PW" >> "$SCRATCH/rmakerc"
        bus_settings "$SCRATCH/rmakerc" cli
    }
    # write_server_rc CA: the static settings plus the CA the proxy trusts and
    # the repository user
    write_server_rc() {
        printf 'includeConfigFile   %s\n' "$E2E/serverrc-hosted" > "$SCRATCH/serverrc"
        printf 'trustedCerts        %s\n' "$1" >> "$SCRATCH/serverrc"
        printf 'reposUser           localhost admin %s\n' "$PW" >> "$SCRATCH/serverrc"
        bus_settings "$SCRATCH/serverrc" server
    }
    write_client_rc "$CA"
    write_server_rc "$CA"
    SERVER_RC=$SCRATCH/serverrc
else
    cat > "$SCRATCH/rmakerc" <<RC
rmakeUrl            unix:///var/lib/rmake/socket
buildLabel          localhost@rmake:e2e
installLabelPath    $REPO_LABEL localhost@rmake:support
resolveTroves       []
repositoryMap       localhost http://$REPO_ADDR:$REPO_PORT/conary/
user                localhost $REPO_USER $(cat "$BOOT/etc/password")
# the client loads the recipe on this host, which has no installed policy
policyDirs          $POLICY_SRC/policy
enforceManagedPolicy False
buildFlavor         is: $REPO_ARCH
flavor              is: $REPO_ARCH
name                rMake End To End
contact             e2e@example.invalid
RC
    bus_settings "$SCRATCH/rmakerc" cli
    # the job database keeps no credentials: the server supplies the
    # repository user to the builds (reposUser), the client's own is for
    # its own use
    printf 'includeConfigFile   %s\n' "$E2E/serverrc" > "$SCRATCH/serverrc"
    printf 'reposUser           localhost %s %s\n' "$REPO_USER" "$(<"$BOOT/etc/password")" >> "$SCRATCH/serverrc"
    bus_settings "$SCRATCH/serverrc" server
    if [ "$E2E_ROLE" = server ]; then
        # The server serves the nodes over the network.  messageBusHost makes
        # rmake-server start no bus of its own (start_bus runs one bound to
        # BUS_IP) and tells the nodes where it is; hostName is what the
        # internal repository and proxy are called to the nodes; the http
        # rmakeUrl, besides the Unix socket (one line: a second rmakeUrl
        # line replaces the first), is where a node asks for the bus
        # address (plain: see docs/message-bus-tls.md).
        printf 'hostName            %s\nmessageBusHost      %s\nmessageBusPort      %s\nrmakeUrl            unix:///var/lib/rmake/socket http://%s:%s\n' \
            "$E2E_SELF" "$E2E_SELF" "$BUS_PORT" "$E2E_SELF" "$RMAKE_HTTP_PORT" >> "$SCRATCH/serverrc"
        printf 'proxyAllowedUpstreams %s:%s\n' "$E2E_SELF" "$REPO_PORT" >> "$SCRATCH/serverrc"
        # the http server (gunicorn) reads the configuration again, after it
        # dropped to the rmake user
        chown rmake:rmake "$SCRATCH/serverrc"
        # ... and so never sees the password the server would generate for
        # the internal repository: the clients would get no account for it.
        # Make it here, in the configuration, and in the file the server
        # keeps it in (the server then generates none).
        mkdir -p /srv/rmake/repos
        python3 -c 'import secrets; print(secrets.token_hex(8))' > /srv/rmake/repos/password
        chown -R rmake:rmake /srv/rmake/repos
        printf 'reposUser           rmake-e2e rmake %s\n' "$(</srv/rmake/repos/password)" >> "$SCRATCH/serverrc"
    fi
    SERVER_RC=$SCRATCH/serverrc
fi
umask 022
if [ "$E2E_ROLE" != node ]; then
mkdir -p "$SCRATCH/job"
cp "$E2E/hello.recipe" "$E2E/hello.c" "$SCRATCH/job/"
chmod 0755 "$SCRATCH" "$SCRATCH/job"
fi

# rmake COMMAND ARGS...: the client against the server above.  The config
# options belong after the command name.
rmake() {
    local cmd=$1
    shift
    (cd "$SCRATCH/job" && HOME=$SCRATCH timeout "${RMAKE_TIMEOUT:-300}" \
        python3 "$RMAKE_SRC/commands/rmake" "$cmd" --skip-default-config \
        --build-config-file "$SCRATCH/rmakerc" "$@" </dev/null)
}

# write_node_rc [OUT [BUSDIR [RMAKEURL]]]: the node's own configuration with its
# repository accounts, by default $SCRATCH/noderc with the certificates in $BUS
# and the Unix socket.  The server half writes the one it hands to the node:
# the certificates are where the node half puts them, and the node asks the
# server over the network.
write_node_rc() {
    local out=${1:-$SCRATCH/noderc}
    (
        umask 077
        printf 'includeConfigFile   %s\n' "$E2E/noderc" > "$out"
        [ -z "${3:-}" ] || printf 'rmakeUrl            %s\n' "$3" >> "$out"
        bus_settings "$out" "$NODE_NAME" "${2:-$BUS}"
        printf 'reposUser           rmake-e2e rmake %s\n' "$(</srv/rmake/repos/password)" >> "$out"
        if [ "$E2E_REPO" = hosted ]; then
            printf 'reposUser           localhost admin %s\n' "$PW" >> "$out"
        else
            printf 'reposUser           localhost %s %s\n' "$REPO_USER" "$(<"$BOOT/etc/password")" >> "$out"
        fi
    )
}

# start_bus: the server half runs the bus itself, bound to BUS_IP only
# (rmake-server starts none when messageBusHost is set).  The standalone bus
# daemonises, so its pid comes from the pid file.
start_bus() {
    log "starting rmake-messagebus on $BUS_IP:$BUS_PORT"
    rm -f "$SCRATCH/messagebus.pid"
    python3 "$RMAKE_SRC/commands/rmake-messagebus" --bind "$BUS_IP" --port "$BUS_PORT" \
        --cert "$BUS/server.crt" --key "$BUS/server.key" --ca "$BUS/ca.crt" \
        --log-file /var/log/rmake/messagebus.log --pid-file "$SCRATCH/messagebus.pid" \
        >> /var/log/rmake/messagebus.out 2>&1 </dev/null
    for _ in $(seq 40); do
        [ -s "$SCRATCH/messagebus.pid" ] && break
        sleep 0.25
    done
    [ -s "$SCRATCH/messagebus.pid" ] || die "rmake-messagebus did not start"
    BUS_PID=$(<"$SCRATCH/messagebus.pid")
    for _ in $(seq 40); do
        kill -0 "$BUS_PID" 2>/dev/null || die "rmake-messagebus exited"
        bus_listening && return 0
        sleep 0.25
    done
    die "rmake-messagebus does not listen on $BUS_IP:$BUS_PORT"
}
bus_listening() {
    python3 - "$BUS_IP" "$BUS_PORT" <<'PY'
import socket, sys
try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=2).close()
except OSError:
    sys.exit(1)
PY
}

# start_server: the server, and the node's repository accounts once it is up
start_server() {
    [ "$E2E_ROLE" != server ] || start_bus
    log "starting rmake-server"
    setsid python3 "$RMAKE_SRC/commands/rmake-server" start -n --skip-default-config \
        --config-file "$SERVER_RC" >> /var/log/rmake/server.out 2>&1 </dev/null &
    SERVER_PID=$!
    local pinged=
    for _ in $(seq 60); do
        if rmake ping > "$SCRATCH/ping.out" 2>&1; then pinged=1; break; fi
        kill -0 "$SERVER_PID" 2>/dev/null || break
        sleep 2
    done
    if [ -z "$pinged" ]; then
        cat "$SCRATCH/ping.out" /var/log/rmake/server.out >&2
        tail -n 40 /var/log/rmake/rmake-server.log >&2 || true
        die "rmake ping failed"
    fi
    say ping "$(cat "$SCRATCH/ping.out")"

    # Job configurations cross the message bus without credentials: the node
    # has its own, for the internal repository (the server made its password
    # when it started) and the repository the builds read from.  0600, never
    # in argv.
    [ -s /srv/rmake/repos/password ] || die "the internal repository has no password file"
    write_node_rc
}

# start_node: the build node (the server does not start one)
start_node() {
    if [ "$E2E_REPO" = hosted ]; then
        # A bus session that listens on the command channel (a TAP session,
        # which only the server certificate may open).  It records what the
        # dispatcher sends to the nodes, to scan for the password.
        rm -f "$SCRATCH/bus.ready"
        setsid python3 "$E2E/bustap.py" 127.0.0.1 "$BUS_PORT" "$SCRATCH/bus.raw" \
            "$SCRATCH/bus.ready" "$BUS/server.crt" "$BUS/server.key" "$BUS/ca.crt" \
            >> "$SCRATCH/bustap.out" 2>&1 </dev/null &
        TAP_PID=$!
        for _ in $(seq 60); do [ -e "$SCRATCH/bus.ready" ] && break; sleep 0.5; done
        [ -e "$SCRATCH/bus.ready" ] || { cat "$SCRATCH/bustap.out" >&2; die "the bus tap did not connect"; }
    fi

    log "starting rmake-node"
    setsid python3 "$RMAKE_SRC/commands/rmake-node" start -n --skip-default-config \
        --config-file "$SCRATCH/noderc" >> /var/log/rmake/node.out 2>&1 </dev/null &
    NODE_PID=$!
}

# await_node [TRIES]: the node registered at the server under its name (the
# server half waits for the node in the other container: it has no NODE_PID)
await_node() {
    for _ in $(seq "${1:-60}"); do
        rmake list nodes > "$SCRATCH/nodes.out" 2>&1 && grep -q slot "$SCRATCH/nodes.out" && break
        [ -z "$NODE_PID" ] || kill -0 "$NODE_PID" 2>/dev/null || break
        sleep 2
    done
    grep -q slot "$SCRATCH/nodes.out" || {
        cat "$SCRATCH/nodes.out" /var/log/rmake/node.out >&2
        die "the build node did not register"; }
    say node "$(head -n 1 "$SCRATCH/nodes.out")"
    # the node registered under its configured name
    grep -q "$NODE_NAME" "$SCRATCH/nodes.out" || {
        cat "$SCRATCH/nodes.out" >&2; die "node $NODE_NAME is not in rmake list nodes"; }
    say node-name "$NODE_NAME"
}

# start_rmake: the server, then the build node
start_rmake() {
    start_server
    start_node
    await_node
    check_bus_bind "$BUS_IP"
    check_bus_tls 127.0.0.1 127.0.0.1
}

# check_bus_tls HOST PEER: the bus at HOST speaks TLS and nothing else.  A
# plain connection (busprobe.py) gets no reply and is closed, and the bus logs
# the refused handshake from PEER, the address the probe connects from.  (The
# node and the client registering at all is the other half: there is no
# plaintext mode for them to use.)
check_bus_tls() {
    local out before
    # count earlier refusals so only one caused by this probe counts
    before=$(grep -c "TLS handshake refused from $2" /var/log/rmake/messagebus.log || true)
    out=$(python3 "$E2E/busprobe.py" plain "$1" "$BUS_PORT") || die "a plain connection to the message bus was not refused cleanly ($out)"
    local n=
    for _ in $(seq 20); do
        n=$(grep -c "TLS handshake refused from $2" /var/log/rmake/messagebus.log || true)
        [ "${n:-0}" -gt "${before:-0}" ] && break
        sleep 0.5
    done
    [ "${n:-0}" -gt "${before:-0}" ] || die "messagebus.log has no refused handshake for the plain connection"
    say bus-tls "refused-plain"
}

# check_bus_bind ADDR: the message bus listens on ADDR and nowhere else
check_bus_bind() {
    local out hex
    # /proc/net/tcp prints an IPv4 address as its bytes reversed, in hex
    hex=$(IFS=.; set -- $1; printf '%02X%02X%02X%02X' "$4" "$3" "$2" "$1")
    out=$(python3 - "$BUS_PORT" "$hex" "$1" <<'PY'
import socket, struct, sys
port = int(sys.argv[1])
found = []
for path in ('/proc/net/tcp', '/proc/net/tcp6'):
    try:
        lines = open(path).read().splitlines()[1:]
    except OSError:
        continue
    for line in lines:
        f = line.split()
        addr, p = f[1].rsplit(':', 1)
        if int(p, 16) == port and f[3] == '0A':
            found.append((path.rsplit('/', 1)[1], addr))
bad = [x for x in found if x[1] != sys.argv[2]]
if not found:
    print('none')
elif bad:
    print('open ' + ' '.join('%s:%s' % x for x in bad))
else:
    print(sys.argv[3])
PY
)
    [ "$out" = "$1" ] || die "the message bus on port $BUS_PORT is not bound to $1 only ($out)"
    say bus-bind "$out:$BUS_PORT, no other listener (tcp, tcp6)"
}

# ---- hosted: the secret scanners and the argv sampler ------------------------
# scan_files PATTERNFILE PATH...  names of the files holding a pattern
scan_files() {
    local pat=$1
    shift
    grep -rlaF -f "$pat" -- "$@" 2>/dev/null
}
# scan_db PATTERNFILE DBFILE  number of lines of the SQL dump with a pattern
scan_db() {
    python3 -c '
import sqlite3, sys
con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
for line in con.iterdump():
    print(line)
' "$2" 2>/dev/null | grep -cF -f "$1" || true
}
# scan_argv PATTERNFILE  "pid:comm" of every process whose argv has a pattern
scan_argv() {
    local f p
    for f in $(grep -alF -f "$1" /proc/[0-9]*/cmdline 2>/dev/null); do
        p=${f#/proc/}
        p=${p%/cmdline}
        echo "$p:$(cat "/proc/$p/comm" 2>/dev/null)"
    done
}
sqlite_files() {
    local f
    for f in $(find /srv/rmake /var/lib/rmake -type f 2>/dev/null); do
        [ "$(head -c 15 "$f" 2>/dev/null)" = "SQLite format 3" ] && echo "$f"
    done
    return 0
}

hosted_checks_begin() {
    # positive controls: each scanner must find a canary, or its zero means nothing
    local canary=canary-$RANDOM-$RANDOM
    printf '%s\n' "$canary" > "$SCRATCH/canary"
    mkdir -p "$SCRATCH/control"
    printf 'x %s y\n' "$canary" > "$SCRATCH/control/file"
    scan_files "$SCRATCH/canary" "$SCRATCH/control" | grep -q control/file ||
        die "scanner control: the log scanner missed a canary"
    python3 -c '
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("create table t (v text)")
con.execute("insert into t values (?)", (sys.argv[2],))
con.commit()
' "$SCRATCH/control/db" "$canary" || die "scanner control: no database"
    [ "$(scan_db "$SCRATCH/canary" "$SCRATCH/control/db")" -ge 1 ] ||
        die "scanner control: the database scanner missed a canary"
    bash -c 'sleep 3; :' "$canary" &
    local ctl=$!
    sleep 0.5
    [ -n "$(scan_argv "$SCRATCH/canary")" ] || die "scanner control: the argv scanner missed a canary"
    kill "$ctl" 2>/dev/null
    wait "$ctl" 2>/dev/null || true
    grep -qF -f "$SCRATCH/pattern" "$SCRATCH/rmakerc" ||
        die "scanner control: the password pattern does not match the client config"
    # the key pattern must find every bus private key where it lies (the
    # argv and database scanners keep their canaries: no key material is
    # ever planted in a process or a database)
    local k nk=0
    for k in "$BUS"/*.key; do
        scan_files "$SCRATCH/pattern" "$BUS" | grep -qxF "$k" ||
            die "scanner control: the pattern does not find the bus key $k"
        nk=$((nk + 1))
    done
    [ "$nk" -ge 3 ] || die "scanner control: only $nk bus keys"
    say buskey-control "$nk"
    # argv sampler: names and pids only, never the matching line
    : > "$SCRATCH/argv.hits"
    cat > "$SCRATCH/sampler.sh" <<'SH'
#!/bin/bash
# sampler.sh PATTERNFILE OUTFILE: every 0.2 s, who has a pattern in argv
pat=$1
out=$2
while :; do
    for f in $(grep -alF -f "$pat" /proc/[0-9]*/cmdline 2>/dev/null); do
        p=${f#/proc/}
        p=${p%/cmdline}
        [ "$p" = "$$" ] || echo "$p:$(cat "/proc/$p/comm" 2>/dev/null)" >> "$out"
    done
    sleep 0.2
done
SH
    setsid bash "$SCRATCH/sampler.sh" "$SCRATCH/pattern" "$SCRATCH/argv.hits" </dev/null >/dev/null 2>&1 &
    SAMPLER_PID=$!
}

hosted_checks_end() {
    kill -TERM -- "-$SAMPLER_PID" 2>/dev/null
    SAMPLER_PID=
    local n files
    n=$(sort -u "$SCRATCH/argv.hits" | wc -l | tr -d ' ')
    say leak-argv "$n"
    [ "$n" = 0 ] || sort -u "$SCRATCH/argv.hits" | sed 's/^/driver: argv leak: /' >&2
    # the bus: what the tap saw, raw (the transcript log is redacted, so it
    # proves nothing about the wire), and the getRepositoryInfo reply
    n=$(grep -ac "'messageType': 'BUILD'" "$SCRATCH/bus.raw" || true)
    [ "$n" -ge 1 ] || die "the bus tap saw no build command"
    grep -aq 'repositoryMap' "$SCRATCH/bus.raw" || die "the bus tap saw no job configuration"
    say bus-captured "$n build commands, $(stat -c %s "$SCRATCH/bus.raw") bytes"
    n=$(scan_files "$SCRATCH/pattern" "$SCRATCH/bus.raw" | grep -c . || true)
    say leak-bus "$n"
    n=$(scan_files "$SCRATCH/pattern" "$SCRATCH/rpc.reply" | grep -c . || true)
    say leak-rpc "$n"
    # the SQLite files of the server: the job database, the repository, the proxy
    local dbs db total=0 c
    dbs=$(sqlite_files)
    [ -n "$dbs" ] || die "no sqlite database below /srv/rmake or /var/lib/rmake"
    printf '%s\n' $dbs > "$SCRATCH/dblist"
    # logs and every other file of rMake's directories: the build logs below
    # /var/log/rmake, configuration, job contents
    files=$(scan_files "$SCRATCH/pattern" /var/log/rmake /srv/rmake /var/lib/rmake |
        grep -vxF -f "$SCRATCH/dblist" || true)
    n=$(printf '%s' "$files" | grep -c . || true)
    say leak-logs "$n"
    [ "$n" = 0 ] || echo "$files" | sed 's/^/driver: log leak: /' >&2
    # the job database: the SQL dump, and the raw bytes (journals included)
    for db in $dbs; do
        c=$(scan_db "$SCRATCH/pattern" "$db")
        total=$((total + c))
        [ "$c" = 0 ] || echo "driver: db leak: $db" >&2
    done
    files=$(scan_files "$SCRATCH/pattern" $dbs $(find /srv/rmake /var/lib/rmake -type f \
        \( -name '*-wal' -o -name '*-journal' \) 2>/dev/null) || true)
    total=$((total + $(printf '%s' "$files" | grep -c . || true)))
    [ -z "$files" ] || echo "$files" | sed 's/^/driver: db file leak: /' >&2
    say leak-db "$total"
    # residual, informational: the credentials rMake copies into a chroot's
    # conaryrc for the cook (FR-5), if a chroot is still there
    files=$(scan_files "$SCRATCH/pattern" /var/rmake/chroots/*/etc/conaryrc /var/rmake/chroots/*/tmp/conaryrc || true)
    say residual-chroot "$(printf '%s' "$files" | grep -c . || true)"
}

# ---- multi-host: the two halves -----------------------------------------------
# What the server half hands the node, and nothing else: the node's own
# certificate and key, the CA certificate (never ca.key, server.key or the
# client key) and the node's configuration, which holds the repository
# accounts of the node (reposUser), so the directory is 0700 and the files 0600.
HANDOFF_FILES="ca.crt $NODE_NAME.crt $NODE_NAME.key noderc"
# check_handoff: the handoff directory holds exactly HANDOFF_FILES
check_handoff() {
    local listing
    listing=$(ls -A "$E2E_HANDOFF" | sort | tr '\n' ' ')
    [ "$listing" = "$(printf '%s\n' $HANDOFF_FILES | sort | tr '\n' ' ')" ] ||
        die "the handoff directory holds unexpected files: $listing"
}
write_handoff() {
    rm -rf "$E2E_HANDOFF"
    install -d -m 0700 "$E2E_HANDOFF"
    cp "$BUS/ca.crt" "$BUS/$NODE_NAME.crt" "$BUS/$NODE_NAME.key" "$E2E_HANDOFF/"
    write_node_rc "$E2E_HANDOFF/noderc" "$NODE_BUS_DIR" "http://$E2E_SELF:$RMAKE_HTTP_PORT"
    chmod 0600 "$E2E_HANDOFF"/*
    check_handoff
    say handoff ready
}

# check_peer_refusals PEER: the bus log shows the two refusals the node half
# provoked from PEER's address: a plain TCP client (the TLS server cannot read
# its request) and a client certificate of another CA
check_peer_refusals() {
    local plain= cert=
    for _ in $(seq 20); do
        plain=$(grep "TLS handshake refused from $1" /var/log/rmake/messagebus.log |
            grep -ciE 'http request|wrong version number|unexpected eof|record layer' || true)
        cert=$(grep "TLS handshake refused from $1" /var/log/rmake/messagebus.log |
            grep -ciE 'certificate|unknown ca|alert' || true)
        [ "${plain:-0}" -ge 1 ] && [ "${cert:-0}" -ge 1 ] && break
        sleep 0.5
    done
    if [ "${plain:-0}" -lt 1 ] || [ "${cert:-0}" -lt 1 ]; then
        grep "TLS handshake refused" /var/log/rmake/messagebus.log >&2 || true
        die "messagebus.log lacks the refusals from $1 (plain: ${plain:-0}, certificate: ${cert:-0})"
    fi
    say bus-refused-peer "$1: $plain plain, $cert certificate"
}

# node half: probe the bus, start the node and watch its log until stopped
run_node() {
    local f listing
    for _ in $(seq 120); do
        [ -s "$E2E_HANDOFF/noderc" ] && break
        sleep 1
    done
    [ -s "$E2E_HANDOFF/noderc" ] || die "no handoff in $E2E_HANDOFF"
    check_handoff
    # copy into this container, owned by rmake, then delete the handoff copy
    install -d -o rmake -g rmake -m 0700 "$NODE_BUS_DIR"
    for f in ca.crt "$NODE_NAME.crt" "$NODE_NAME.key"; do
        install -o rmake -g rmake -m 0600 "$E2E_HANDOFF/$f" "$NODE_BUS_DIR/$f"
    done
    install -m 0600 "$E2E_HANDOFF/noderc" "$SCRATCH/noderc"
    rm -rf "$E2E_HANDOFF"
    say handoff received
    # The bus refuses a plain client and a client of another CA.  The probe
    # verifies the bus with the real ca.crt, so a failure of the second can
    # only be the bus judging the certificate.
    local other=$SCRATCH/otherca out
    bus_certs ca "$other" || die "cannot make another CA"
    bus_certs client "$other" cli || die "cannot make a certificate of another CA"
    out=$(python3 "$E2E/busprobe.py" plain "$E2E_PEER" "$BUS_PORT") || die "the bus did not refuse a plain client ($out)"
    say bus-plain "refused"
    out=$(python3 "$E2E/busprobe.py" wrongca "$E2E_PEER" "$BUS_PORT" "$other/cli.crt" "$other/cli.key" \
        "$NODE_BUS_DIR/ca.crt") || die "the bus did not refuse a certificate of another CA ($out)"
    say bus-wrongca "refused"
    start_node
    local chroot= build=
    while kill -0 "$NODE_PID" 2>/dev/null; do
        if [ -z "$chroot" ] && grep -q 'Creating chroot' /var/log/rmake/rmake-node.log 2>/dev/null; then
            say chroot yes
            chroot=1
        fi
        if [ -z "$build" ] && grep -q 'Received build command' /var/log/rmake/rmake-node.log 2>/dev/null; then
            say node-build "$NODE_NAME"
            build=1
        fi
        sleep 1
    done
    die "the node exited"
}
if [ "$E2E_ROLE" = node ]; then
    run_node
fi

# ---- 3. build, commit, query -------------------------------------------------
if [ "$E2E_REPO" = hosted ]; then
    # a cache from an earlier run must not stand in for the repository
    rm -rf /srv/rmake/proxy
    hosted_checks_begin
fi
if [ "$E2E_ROLE" = server ]; then
    start_server
    write_handoff
    # the node half starts once it sees the handoff and registers over the network
    await_node "${E2E_NODE_WAIT:-150}"
    check_bus_bind "$BUS_IP"
    check_peer_refusals "$(getent ahostsv4 "$E2E_PEER" | awk '{print $1; exit}')"
else
    start_rmake
fi

rmake build --no-watch hello.recipe > "$SCRATCH/build.out" 2>&1 || {
    cat "$SCRATCH/build.out" >&2; die "rmake build failed"; }
cat "$SCRATCH/build.out" >&2
JOB=$(grep -oE 'Job [0-9]+|job [0-9]+|^[0-9]+$' "$SCRATCH/build.out" | grep -oE '[0-9]+' | tail -n 1)
[ -n "$JOB" ] || die "no job id in the build output"
say job "$JOB"

RMAKE_TIMEOUT=${E2E_BUILD_TIMEOUT:-1500} rmake poll "$JOB" > "$SCRATCH/poll.out" 2>&1 || {
    cat "$SCRATCH/poll.out" >&2
    rmake query "$JOB" --troves --info --logs --tracebacks >&2 || true
    die "job $JOB did not build"; }
cat "$SCRATCH/poll.out" >&2
state=$(rmake query "$JOB" --info | tr -s ' ' | head -n 1)
echo "$state" | grep -qE 'State: +Built' || { echo "$state" >&2; die "job $JOB is not Built"; }
say state Built
if [ "$E2E_ROLE" = local ]; then
    # the node log shows the chroot being created and the build cooked inside it
    grep -q 'Creating chroot' /var/log/rmake/rmake-node.log ||
        die "the job was Built but no chroot was created"
    say chroot yes
    # and the node, not the server, ran it
    grep -q 'Received build command' /var/log/rmake/rmake-node.log ||
        die "the node log shows no build command: the job did not run on the node"
    say node-build "$NODE_NAME"
fi

rmake commit "$JOB" -m "e2e commit" > "$SCRATCH/commit.out" 2>&1 || { cat "$SCRATCH/commit.out" >&2; die "rmake commit failed"; }
cat "$SCRATCH/commit.out" >&2
say commit "$(tr '\n' ' ' < "$SCRATCH/commit.out")"

if [ "$E2E_REPO" = hosted ]; then
    # what any client of the Unix socket gets from getRepositoryInfo
    (umask 077; python3 - > "$SCRATCH/rpc.reply" <<'PY'
import json
from rmake.server import client
reply = client.rMakeClient('unix:///var/lib/rmake/socket').proxy.getRepositoryInfo()
print(json.dumps(reply, default=repr))
PY
    ) || die "getRepositoryInfo failed"
    say rpc-users "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))[2]))' "$SCRATCH/rpc.reply")"
    hosted_rq() { as_owner bash "$E2E/prep-hosted.sh" rq "$@"; }
    hosted_rq hello --labels --install-label localhost@rmake:e2e > "$SCRATCH/rq.out"
    cat "$SCRATCH/rq.out" >&2
    say rq "$(sed -n 's/^hello=//p' "$SCRATCH/rq.out" | head -n 1)"
    hosted_rq hello --full-versions --install-label localhost@rmake:e2e > "$SCRATCH/rqfull.out"
    cat "$SCRATCH/rqfull.out" >&2
    say rqfull "$(sed -n 's/^hello=//p' "$SCRATCH/rqfull.out" | head -n 1)"
    say committed "$(grep -oE '^ +hello=[^[ ]+' "$SCRATCH/commit.out" | head -n 1 | sed 's/^ *hello=//')"

    # where the build requirements came from: the troves the job log shows
    # installed into the chroot
    say buildreqs-bootstrap "$(grep -cE '^ +[A-Za-z0-9_.+-]+(:[a-z]+)?=localhost@bootstrap:fc45/' "$SCRATCH/poll.out" || true)"
    say buildreqs-bash "$(grep -m1 -E '^ +bash=localhost@bootstrap:fc45/' "$SCRATCH/poll.out" | tr -s ' ' || true)"
    say buildreqs-devel "$(grep -cE '^ +[A-Za-z0-9_.+-]+(:[a-z]+)?=localhost@bootstrap:fc45-devel/' "$SCRATCH/poll.out" || true)"
    say buildreqs-gcc "$(grep -m1 -E '^ +gcc=localhost@bootstrap:' "$SCRATCH/poll.out" | tr -s ' ' || true)"
    say buildreqs-glibc "$(grep -m1 -E '^ +glibc=localhost@bootstrap:' "$SCRATCH/poll.out" | tr -s ' ' || true)"
    say buildreqs-glibc-devel "$(grep -m1 -E '^ +glibc-devel=localhost@bootstrap:' "$SCRATCH/poll.out" | tr -s ' ' || true)"
    say buildreqs-conary "$(grep -m1 -E '^ +conary=localhost@rmake:support/' "$SCRATCH/poll.out" | tr -s ' ' || true)"

    # the proxy is the TLS endpoint to the hosted repository: it logged the
    # traffic and its changeset cache filled up
    plog=$(grep -c . /var/log/rmake/proxy.log || true)
    cache=$(find /srv/rmake/proxy/changesets /srv/rmake/proxy/contents -type f 2>/dev/null | wc -l | tr -d ' ')
    if [ "$plog" -gt 0 ] && [ "$cache" -gt 0 ]; then
        say proxy "used (proxy.log $plog lines, $cache cached files; proxyAllowedUpstreams host.docker.internal:8443)"
    else
        say proxy "bypassed (proxy.log $plog lines, $cache cached files)"
    fi

    # ---- wrong CA: the proxy must refuse the hosted repository's certificate.
    # Only the server (and so its proxy) gets the wrong CA: the client keeps
    # the right one, so a certificate error can only come from the proxy.
    stop_rmake
    : > /var/log/rmake/proxy.log
    # the first build's proxy cache and resolver cache would let this build
    # resolve and install without asking the repository: drop them so the
    # proxy has to reach it
    rm -rf /srv/rmake/proxy /srv/rmake/resolvercache
    write_server_rc "$WRONG_CA"
    start_rmake
    # a job id means the job runs on whatever the client's exit status:
    # wait for it, or the proxy's log is read before the proxy got that far
    rmake build --no-watch hello.recipe > "$SCRATCH/wrongca.out" 2>&1 || true
    WJOB=$(grep -oE 'Job [0-9]+|job [0-9]+|^[0-9]+$' "$SCRATCH/wrongca.out" | grep -oE '[0-9]+' | tail -n 1 || true)
    if [ -n "$WJOB" ]; then
        RMAKE_TIMEOUT=${E2E_BUILD_TIMEOUT:-1500} rmake poll "$WJOB" >> "$SCRATCH/wrongca.out" 2>&1 || true
        rmake query "$WJOB" --info --troves --tracebacks --logs >> "$SCRATCH/wrongca.out" 2>&1 || true
        state=$(rmake query "$WJOB" --info | tr -s ' ' | head -n 1)
        echo "$state" | grep -qE 'State: +(Built|Committed)' &&
            die "the build with the wrong CA succeeded: certificate verification is off"
    fi
    # the proxy is the side that refused: its log must carry the certificate
    # error (the client output may repeat it, but that alone does not count)
    phrase=
    for p in CERTIFICATE_VERIFY_FAILED 'certificate verify failed'; do
        if grep -qF "$p" /var/log/rmake/proxy.log 2>/dev/null; then phrase=$p; break; fi
    done
    if [ -z "$phrase" ]; then
        tail -n 30 "$SCRATCH/wrongca.out" >&2
        tail -n 30 /var/log/rmake/proxy.log >&2
        die "the wrong-CA build failed without a certificate error in proxy.log"
    fi
    say wrongca "proxy.log: $phrase"
    stop_rmake

    # ---- the checks: nothing leaked, the bootstrap label is untouched
    hosted_checks_end
    bootstrap_snapshot "$SCRATCH/bootstrap.after" 2> /dev/null || die "cannot list $BOOTSTRAP_LABEL again"
    cmp -s "$SCRATCH/bootstrap.before" "$SCRATCH/bootstrap.after" ||
        die "$BOOTSTRAP_LABEL changed during the run"
    say bootstrap unchanged
    group_snapshot "$SCRATCH/group.after" 2> /dev/null || die "cannot list group-bootstrap again"
    cmp -s "$SCRATCH/group.before" "$SCRATCH/group.after" ||
        die "group-bootstrap changed during the run"
    say group-bootstrap unchanged
else
    repo_conary rq hello --labels --install-label localhost@rmake:e2e > "$SCRATCH/rq.out"
    cat "$SCRATCH/rq.out" >&2
    say rq "$(sed -n 's/^hello=//p' "$SCRATCH/rq.out" | head -n 1)"
    say committed "$(grep -oE '^ +hello=[^[ ]+' "$SCRATCH/commit.out" | head -n 1 | sed 's/^ *hello=//')"
    # the node is in the other container: nothing to kill here; the node half
    # reports its own chroot and build markers
    [ "$E2E_ROLE" = local ] || exit 0

    # ---- node loss: the node dies under a running build.  The job must fail
    # with a message that names the node; the server and its dispatcher keep
    # running.  The sleeper is built only: it goes to the internal repository
    # of rMake and is never committed.
    cp "$E2E/sleeper.recipe" "$SCRATCH/job/"
    rmake build --no-watch sleeper.recipe > "$SCRATCH/sleeper.out" 2>&1 || {
        cat "$SCRATCH/sleeper.out" >&2; die "rmake build of the sleeper failed"; }
    SJOB=$(grep -oE 'Job [0-9]+|job [0-9]+|^[0-9]+$' "$SCRATCH/sleeper.out" | grep -oE '[0-9]+' | tail -n 1)
    [ -n "$SJOB" ] || die "no job id for the sleeper"
    building=
    for _ in $(seq 300); do
        rmake query "$SJOB" --troves > "$SCRATCH/sleeper.q" 2>&1 || true
        if grep -qE 'Building' "$SCRATCH/sleeper.q"; then building=1; break; fi
        grep -qE 'Failed|Built' "$SCRATCH/sleeper.q" && break
        sleep 2
    done
    [ -n "$building" ] || { cat "$SCRATCH/sleeper.q" >&2; die "the sleeper never reached Building"; }
    # let the cook start inside the chroot
    sleep 5
    kill -KILL -- "-$NODE_PID" 2>/dev/null || die "cannot kill the node"
    NODE_PID=
    kill_node_leftovers
    failed=
    for _ in $(seq 90); do
        rmake query "$SJOB" --info --troves --tracebacks > "$SCRATCH/sleeper.q" 2>&1 || true
        if grep -qE 'State: +Failed' "$SCRATCH/sleeper.q"; then failed=1; break; fi
        sleep 2
    done
    [ -n "$failed" ] || { cat "$SCRATCH/sleeper.q" >&2; die "the job did not fail after the node was killed"; }
    grep -q "$NODE_NAME" "$SCRATCH/sleeper.q" || {
        cat "$SCRATCH/sleeper.q" >&2; die "the failure does not name the node $NODE_NAME"; }
    say node-loss-failure "$(grep -m1 "$NODE_NAME" "$SCRATCH/sleeper.q" | tr -s ' ')"
    # the server and the dispatcher survived, and forgot the node
    kill -0 "$SERVER_PID" 2>/dev/null || die "the server died with the node"
    rmake ping > "$SCRATCH/ping.out" 2>&1 || die "rmake ping failed after the node was killed"
    rmake list nodes > "$SCRATCH/nodes.out" 2>&1 || true
    ! grep -q "$NODE_NAME" "$SCRATCH/nodes.out" || {
        cat "$SCRATCH/nodes.out" >&2; die "the killed node is still listed"; }
    say node-loss ok
fi
