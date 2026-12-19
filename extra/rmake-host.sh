# shellcheck shell=bash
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
# Start-up of a single-host rMake (rmake-server and one rmake-node as root,
# message bus with mutual TLS) and the checks that go with it, for scripts that
# run rMake in a container: the end-to-end driver (rmake_test/e2e/driver.sh)
# and Warren's build-source.sh.  Source this file; it only defines functions
# and variables, all named rmake_* or RMAKE_*.  It never exits, sets no shell
# option and defines no log, die or say: functions return non-zero and write
# a message to stderr.  Safe under set -euo pipefail.
#
# The caller sets:
#   SCRATCH          a 0700 directory of the container's /tmp (configuration
#                    files with the repository password live there)
#   RMAKE_SRC        the rMake checkout
#   RMAKE_NODE_NAME  the name of the build node (and of its certificate)
#   RMAKE_REPOS_NAME the name of rMake's internal repository (reposName)
# and may set RMAKE_BUS_DIR (default $SCRATCH/buscerts), RMAKE_BUS_PORT
# (50900), RMAKE_CWD (where the client runs, default $SCRATCH), SRC (the Conary
# checkout, default /src) and RMAKE_SCAN_DIRS.
#
# Passwords are read from files and written, with builtins, into 0600 files:
# never into argv, a log or an output.
#
#   rmake_prepare                       reset the server state, install chroothelper
#   rmake_bus_certs [EXTRA_NAMES...]    bus CA (kept if there), server, node, client
#   rmake_bus_settings FILE NAME [DIR]  messageBusCert/Key/CA lines
#   rmake_account FILE KEYWORD HOST USER PWFILE   one password line
#   rmake_node_accounts FILE HOST USER PWFILE     internal repository + HOST
#   rmake_write_rmakerc OUT LABEL ILP URL CA POLICYDIR NAME CONTACT
#   rmake_write_serverrc OUT REPOSNAME UPSTREAM...
#   rmake_write_noderc OUT NAME [RMAKEURL]
#   rmake CMD ARGS...                   the client
#   rmake_start_server CONFIG | rmake_start_node CONFIG | rmake_await_node [TRIES]
#   rmake_stop_daemons | rmake_dump_logs
#   rmake_check_bus_bind ADDR [PORT]    the bus listens on ADDR and nowhere else
#   rmake_secret_pattern OUT PWFILE BUSDIR      password + bus key lines for grep -f
#   rmake_scan_files PATTERN PATH... | rmake_scan_db PATTERN DB | rmake_sqlite_files
#   rmake_scan_argv PATTERN | rmake_argv_control CANARYFILE
#   rmake_sampler_start PATTERN OUT | rmake_sampler_stop
#   rmake_scan_secret                   count files and database rows with a secret

RMAKE_SERVER_PID=
RMAKE_NODE_PID=
RMAKE_SAMPLER_PID=
RMAKE_SCAN_DIRS=${RMAKE_SCAN_DIRS:-/var/log/rmake /srv/rmake /var/lib/rmake}

rmake_log() { echo "rmake: $*" >&2; }

# rmake_prepare: start from empty server state (container-local directories;
# an internal repository left behind by another run points at another
# upstream), chroothelper setuid root in the container's own filesystem
rmake_prepare() {
    umount -R /var/rmake/chroots 2>/dev/null || true
    rm -rf /var/rmake /var/log/rmake /var/lib/rmake /srv/rmake
    local d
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
    # drops to rmake-chroot itself
    install -o root -g rmake -m 4750 "$RMAKE_SRC/commands/chroothelper" /usr/libexec/rmake/chroothelper
    install -o root -g root -m 0755 "$RMAKE_SRC/commands/gen-cert.sh" /usr/libexec/rmake/gen-cert.sh
    # the client and server read archDirs, useDirs and the rest from here
    mkdir -p /etc/conary
    cp -R "${SRC:-/src}/config/arch" "${SRC:-/src}/config/use" "${SRC:-/src}/config/components" \
        "${SRC:-/src}/config/site" /etc/conary/
    cp "${SRC:-/src}/config/macros" /etc/conary/macros
    find /etc/conary -name Makefile -delete
}

# ---- message bus certificates ------------------------------------------------

# rmake_bus_cmd ARGS...: rMake's certificate script; it prints only paths
rmake_bus_cmd() {
    python3 "$RMAKE_SRC/commands/rmake-bus-certs" "$@" >/dev/null
}

# rmake_bus_certs [EXTRA_NAMES...]: the bus CA (an existing one in
# $RMAKE_BUS_DIR is reused, never replaced), and the server (valid for the
# extra names too), node and client certificates from it.  The directory,
# server and node files go to rmake: both daemons read their keys after they
# dropped from root to that user.  The CA key and the client key stay root's.
rmake_bus_certs() {
    RMAKE_BUS_DIR=${RMAKE_BUS_DIR:-$SCRATCH/buscerts}
    local d=$RMAKE_BUS_DIR
    if [ ! -f "$d/ca.crt" ] || [ ! -f "$d/ca.key" ]; then
        rmake_bus_cmd ca "$d" || { rmake_log "cannot make the bus CA in $d"; return 1; }
    fi
    rmake_bus_cmd server "$d" "$@" && rmake_bus_cmd node "$d" "$RMAKE_NODE_NAME" &&
        rmake_bus_cmd client "$d" cli || { rmake_log "cannot make the bus certificates in $d"; return 1; }
    chown rmake:rmake "$d" "$d/ca.crt" "$d/server.crt" "$d/server.key" \
        "$d/$RMAKE_NODE_NAME.crt" "$d/$RMAKE_NODE_NAME.key"
}

# rmake_bus_settings FILE NAME [DIR]: the bus settings of a configuration file,
# certificate NAME (server, the node's name or cli) in DIR; paths only
rmake_bus_settings() {
    local dir=${3:-${RMAKE_BUS_DIR:-$SCRATCH/buscerts}}
    printf 'messageBusCert      %s\nmessageBusKey       %s\nmessageBusCA        %s\n' \
        "$dir/$2.crt" "$dir/$2.key" "$dir/ca.crt" >> "$1"
}

# ---- configuration -----------------------------------------------------------

# rmake_account FILE KEYWORD HOST USER PWFILE: append "KEYWORD HOST USER
# PASSWORD" to FILE (user or reposUser), the password from PWFILE.  FILE is
# 0600; the password is in no argv and no output.
rmake_account() {
    [ -s "$5" ] || { rmake_log "$5 is empty or missing"; return 1; }
    ( umask 077; printf '%-19s %s %s %s\n' "$2" "$3" "$4" "$(<"$5")" >> "$1" )
}

# rmake_node_accounts FILE HOST USER PWFILE: the node's own credentials (job
# configurations cross the message bus without them): its internal repository
# (the server made the password when it started) and the repository HOST
rmake_node_accounts() {
    rmake_account "$1" reposUser "$RMAKE_REPOS_NAME" rmake /srv/rmake/repos/password &&
        rmake_account "$1" reposUser "$2" "$3" "$4"
}

# rmake_write_rmakerc OUT LABEL ILP URL CA POLICYDIR NAME CONTACT: the client
# configuration without account and bus settings.  CA may be empty (plain http).
# repositoryMap is localhost = URL; REPO_ARCH is the build flavor.
rmake_write_rmakerc() {
    (
        umask 077
        cat > "$1" <<RC
rmakeUrl            unix:///var/lib/rmake/socket
buildLabel          $2
installLabelPath    $3
resolveTroves       []
repositoryMap       localhost $4
# the client loads the recipe on this host, which has no installed policy
policyDirs          $6
enforceManagedPolicy False
buildFlavor         is: $REPO_ARCH
flavor              is: $REPO_ARCH
name                $7
contact             $8
RC
        [ -z "$5" ] || printf 'trustedCerts        %s\n' "$5" >> "$1"
    )
}

# rmake_write_serverrc OUT REPOSNAME UPSTREAM...: the server configuration with
# an internal repository and proxy of its own (LOCAL), client access over a
# Unix socket, the proxy allowed to contact the UPSTREAMs (host:port).  The
# caller appends trustedCerts, accounts and bus settings; for a single-valued
# key a later line replaces an earlier one.
rmake_write_serverrc() {
    local out=$1 reposname=$2 up
    shift 2
    (
        umask 077
        cat > "$out" <<RC
rmakeUrl            unix:///var/lib/rmake/socket
# 127.0.0.1: the chroot reaches the repository and the proxy through loopback
hostName            127.0.0.1
reposUrl            http://LOCAL:7777
proxyUrl            http://LOCAL:7778
# the default is a new random id per container; it must differ from the
# name of any repository the builds read
reposName           $reposname
buildDir            /var/rmake
logDir              /var/log/rmake
lockDir             /var/lib/rmake
serverDir           /srv/rmake
slots               1
RC
        for up in "$@"; do
            printf 'proxyAllowedUpstreams %s\n' "$up" >> "$out"
        done
    )
}

# rmake_write_noderc OUT NAME [RMAKEURL]: the node configuration, talking to
# the server over the Unix socket or RMAKEURL.  The caller appends the bus
# settings and accounts.
rmake_write_noderc() {
    (
        umask 077
        cat > "$1" <<RC
rmakeUrl            ${3:-unix:///var/lib/rmake/socket}
buildDir            /var/rmake
logDir              /var/log/rmake
lockDir             /var/lib/rmake
slots               1
# the name the dispatcher and the failure messages know the node by
name                $2
RC
    )
}

# rmake CMD ARGS...: the client, in $RMAKE_CWD (default $SCRATCH; a recipe file
# argument is looked for there); options belong after the command name
rmake() {
    local cmd=$1
    shift
    (cd "${RMAKE_CWD:-$SCRATCH}" && HOME=$SCRATCH timeout "${RMAKE_TIMEOUT:-300}" \
        python3 "$RMAKE_SRC/commands/rmake" "$cmd" --skip-default-config \
        --build-config-file "$SCRATCH/rmakerc" "$@" </dev/null)
}

# ---- the daemons -------------------------------------------------------------

# rmake_start_server CONFIG: start rmake-server (RMAKE_SERVER_PID) and wait
# until it answers rmake ping (output in $SCRATCH/ping.out)
rmake_start_server() {
    rmake_log "starting rmake-server"
    setsid python3 "$RMAKE_SRC/commands/rmake-server" start -n --skip-default-config \
        --config-file "$1" >> /var/log/rmake/server.out 2>&1 </dev/null &
    RMAKE_SERVER_PID=$!
    local pinged=
    for _ in $(seq 60); do
        if rmake ping > "$SCRATCH/ping.out" 2>&1; then pinged=1; break; fi
        kill -0 "$RMAKE_SERVER_PID" 2>/dev/null || break
        sleep 2
    done
    [ -n "$pinged" ] || { cat "$SCRATCH/ping.out" /var/log/rmake/server.out >&2; return 1; }
}

# rmake_start_node CONFIG: start rmake-node (RMAKE_NODE_PID)
rmake_start_node() {
    rmake_log "starting rmake-node"
    setsid python3 "$RMAKE_SRC/commands/rmake-node" start -n --skip-default-config \
        --config-file "$1" >> /var/log/rmake/node.out 2>&1 </dev/null &
    RMAKE_NODE_PID=$!
}

# rmake_await_node [TRIES]: the node registered at the server under its name
# (2 s a try; an empty RMAKE_NODE_PID is a node in another container).  The
# listing is left in $SCRATCH/nodes.out.
rmake_await_node() {
    for _ in $(seq "${1:-60}"); do
        rmake list nodes > "$SCRATCH/nodes.out" 2>&1 && grep -q slot "$SCRATCH/nodes.out" && break
        [ -z "$RMAKE_NODE_PID" ] || kill -0 "$RMAKE_NODE_PID" 2>/dev/null || break
        sleep 2
    done
    grep -q slot "$SCRATCH/nodes.out" || {
        cat "$SCRATCH/nodes.out" /var/log/rmake/node.out >&2
        rmake_log "the build node did not register"
        return 1
    }
    grep -q "$RMAKE_NODE_NAME" "$SCRATCH/nodes.out" || {
        cat "$SCRATCH/nodes.out" >&2
        rmake_log "node $RMAKE_NODE_NAME is not in rmake list nodes"
        return 1
    }
}

# rmake_stop_daemons: TERM, then KILL, the process groups of node and server.
# Chroot mounts are the caller's to unmount.
rmake_stop_daemons() {
    local pid
    for pid in $RMAKE_NODE_PID $RMAKE_SERVER_PID; do
        kill -TERM -- "-$pid" 2>/dev/null || true
        for _ in $(seq 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
        kill -KILL -- "-$pid" 2>/dev/null || true
    done
    RMAKE_NODE_PID=
    RMAKE_SERVER_PID=
}

# rmake_dump_logs: the tails of rMake's logs, never the repository logs that
# carry request lines; RMAKE_DUMP_SKIP is one more glob to leave out
rmake_dump_logs() {
    local f
    for f in /var/log/rmake/*.log /var/log/rmake/*.out; do
        [ -s "$f" ] || continue
        case $f in */repos.log | */messagebus.log | */xmlrpc.log | ${RMAKE_DUMP_SKIP:-//none//}) continue ;; esac
        echo "---- $f (tail)" >&2
        tail -n 40 "$f" >&2
    done
}

# ---- checks ------------------------------------------------------------------

# rmake_check_bus_bind ADDR [PORT]: the message bus (default $RMAKE_BUS_PORT or
# 50900) listens on ADDR and nowhere else.  Prints what was found (ADDR, none,
# or "open" and the other listeners); returns 1 unless it is ADDR.
rmake_check_bus_bind() {
    local out hex
    # /proc/net/tcp prints an IPv4 address as its bytes reversed, in hex
    hex=$(IFS=.; set -- $1; printf '%02X%02X%02X%02X' "$4" "$3" "$2" "$1")
    out=$(python3 - "${2:-${RMAKE_BUS_PORT:-50900}}" "$hex" "$1" <<'PY'
import sys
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
    printf '%s\n' "$out"
    [ "$out" = "$1" ]
}

# ---- secret scans ------------------------------------------------------------

# rmake_secret_pattern OUT PWFILE BUSDIR: a grep -f pattern file (0600) of the
# repository password and the base64 lines of every bus private key in BUSDIR
# (rmake-bus-certs key-pattern).  Fails, with no OUT, when either is missing:
# a zero from an empty pattern would prove nothing.
rmake_secret_pattern() {
    local kp
    if [ ! -s "$2" ]; then
        rmake_log "$2 is empty or missing"
        return 1
    fi
    kp=$(mktemp "$1.XXXXXX") || return 1
    if ! python3 "$RMAKE_SRC/commands/rmake-bus-certs" key-pattern "$3" "$kp" >/dev/null; then
        rm -f "$kp"
        rmake_log "no bus key material to scan for"
        return 1
    fi
    # one line, trailing newline stripped (an empty line would match everything)
    ( umask 077; printf '%s\n' "$(<"$2")" > "$1"; cat "$kp" >> "$1" )
    rm -f "$kp"
}

# rmake_scan_files PATTERNFILE PATH...: names of the files holding a pattern
rmake_scan_files() {
    local pat=$1
    shift
    grep -rlaF -f "$pat" -- "$@" 2>/dev/null
}

# rmake_scan_db PATTERNFILE DBFILE: number of lines of the SQL dump with a pattern
rmake_scan_db() {
    python3 -c '
import sqlite3, sys
con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
for line in con.iterdump():
    print(line)
' "$2" 2>/dev/null | grep -cF -f "$1" || true
}

# rmake_sqlite_files: the SQLite databases below RMAKE_SCAN_DIRS
rmake_sqlite_files() {
    local f
    # shellcheck disable=SC2086
    for f in $(find $RMAKE_SCAN_DIRS -type f 2>/dev/null); do
        [ "$(head -c 15 "$f" 2>/dev/null | tr -d '\000')" = "SQLite format 3" ] && echo "$f"
    done
    return 0
}

# rmake_scan_argv PATTERNFILE: "pid:comm" of every process whose argv has a pattern
rmake_scan_argv() {
    local f p
    for f in $(grep -alF -f "$1" /proc/[0-9]*/cmdline 2>/dev/null); do
        p=${f#/proc/}
        p=${p%/cmdline}
        echo "$p:$(cat "/proc/$p/comm" 2>/dev/null)"
    done
}

# rmake_argv_control CANARYFILE: the argv scan must find a process that has the
# canary (the first line of CANARYFILE) in its argv, or a zero means nothing
rmake_argv_control() {
    local canary ctl found
    canary=$(<"$1")
    bash -c 'sleep 3; :' "$canary" &
    ctl=$!
    sleep 0.5
    found=$(rmake_scan_argv "$1")
    kill "$ctl" 2>/dev/null || true
    wait "$ctl" 2>/dev/null || true
    [ -n "$found" ] || { rmake_log "scanner control: the argv scanner missed a canary"; return 1; }
}

# rmake_sampler_start PATTERNFILE OUTFILE: every 0.2 s, "pid:comm" of the
# processes with a pattern in argv is appended to OUTFILE (never the line
# itself).  The sampler is in its own process group (RMAKE_SAMPLER_PID).
rmake_sampler_start() {
    : > "$2"
    setsid bash -c '
pat=$1
out=$2
while :; do
    for f in $(grep -alF -f "$pat" /proc/[0-9]*/cmdline 2>/dev/null); do
        p=${f#/proc/}
        p=${p%/cmdline}
        [ "$p" = "$$" ] || echo "$p:$(cat "/proc/$p/comm" 2>/dev/null)" >> "$out"
    done
    sleep 0.2
done' rmake-sampler "$1" "$2" </dev/null >/dev/null 2>&1 &
    RMAKE_SAMPLER_PID=$!
}

# rmake_sampler_stop: idempotent
rmake_sampler_stop() {
    [ -z "$RMAKE_SAMPLER_PID" ] || kill -TERM -- "-$RMAKE_SAMPLER_PID" 2>/dev/null || true
    RMAKE_SAMPLER_PID=
}

# rmake_scan_secret: how many files of RMAKE_SCAN_DIRS and rows of the SQLite
# databases below them hold the repository password ($REPO_PWFILE) or the base64
# lines of a bus private key.  Prints the count.  Fails, with nothing on
# stdout, when there is no key material to look for.
rmake_scan_secret() {
    local pat n=0 c f
    pat=$(mktemp "$SCRATCH/pattern.XXXXXX")
    rmake_secret_pattern "$pat" "$REPO_PWFILE" "${RMAKE_BUS_DIR:-$SCRATCH/buscerts}" || {
        rm -f "$pat"
        return 1
    }
    # shellcheck disable=SC2086
    c=$(rmake_scan_files "$pat" $RMAKE_SCAN_DIRS | grep -c . || true)
    n=$((n + c))
    for f in $(rmake_sqlite_files); do
        c=$(rmake_scan_db "$pat" "$f")
        n=$((n + c))
    done
    rm -f "$pat"
    echo "$n"
}
