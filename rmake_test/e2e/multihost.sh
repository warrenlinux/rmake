#!/bin/bash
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
# Two-container proof of the message bus on a network (docs/message-bus-tls.md).
# Run it on the host (macOS or Linux, bash 3.2 or newer, docker CLI), not in a
# container:
#
#   cd rmake && bash rmake_test/e2e/multihost.sh
#   CONARY_SRC=/path/to/conary bash rmake_test/e2e/multihost.sh   (default ../conary)
#
# It makes a temporary docker network and two devenv containers on it (the
# names carry a per-run suffix): the server one (driver.sh E2E_ROLE=server)
# runs the local repository, rmake-messagebus bound to its network address and
# rmake-server; the node one (E2E_ROLE=node) runs only rmake-node.  The node
# reaches the server over the network, never through the shared /build volume
# (only the certificate handoff directory goes through it).  The one-C-file
# build must be Built, committed to localhost@rmake:e2e and listed by conary rq,
# and the node container must see the bus refuse a plain TCP client and a TLS
# client with a certificate of another CA, with the server's messagebus.log
# showing both.  On every exit (success, failure, interrupt) the trap removes
# the two containers and the network by their exact names and checks that
# nothing carrying the suffix is left.  Nothing else is stopped or removed.
# Never run it at the same time as the local e2e: both use /build/rmake-e2e.
# Logs of the two containers go to a temporary directory, kept on failure.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
RMAKE=$(cd "$HERE/../.." && pwd)
CONARY_SRC=${CONARY_SRC:-$RMAKE/../conary}
RUN=$CONARY_SRC/devenv/run-rmake
PLAIN_RUN=$CONARY_SRC/devenv/run
[ -x "$RUN" ] || { echo "multihost: $RUN is not executable (set CONARY_SRC)" >&2; exit 2; }
command -v docker >/dev/null || { echo "multihost: docker is not on PATH" >&2; exit 2; }

SUF=$(date +%Y%m%d%H%M%S)-$$-$RANDOM
NET=rmake-mh-$SUF
A=rmake-mh-srv-$SUF
B=rmake-mh-node-$SUF
HANDOFF=/build/rmake-multihost-$SUF
LOGS=$(mktemp -d "${TMPDIR:-/tmp}/rmake-multihost.XXXXXX") || exit 2
LOGA=$LOGS/server.log
LOGB=$LOGS/node.log
APID=
BPID=
START=$(date +%s)
# the checkout under test is the one mounted into the containers
export CONARY_RMAKE_SRC=$RMAKE

say() { echo "multihost: $*"; }
fail() { echo "multihost: FAIL: $*" >&2; exit 1; }

cleanup() {
    local rc=$? left
    trap - EXIT INT TERM
    set +e
    [ -z "$APID" ] || kill "$APID" 2>/dev/null
    [ -z "$BPID" ] || kill "$BPID" 2>/dev/null
    # exactly these two containers and this network; containers first, the
    # network cannot be removed while one is attached
    docker rm -f "$A" "$B" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
    # fallback when the server container was killed before it cleaned up
    "$PLAIN_RUN" --root rm -rf "$HANDOFF" </dev/null >/dev/null 2>&1
    left=$(docker ps -a --filter "name=$SUF" -q 2>&1; docker network ls --filter "name=$SUF" -q 2>&1)
    if [ -n "$left" ]; then
        echo "multihost: FAIL: containers or networks with $SUF are left: $left" >&2
        rc=1
    else
        say "cleanup: no container or network with the suffix $SUF remains"
    fi
    if [ "$rc" = 0 ]; then
        rm -rf "$LOGS"
    else
        echo "multihost: logs are in $LOGS (server.log, node.log)" >&2
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# a leftover of an earlier run must not be mistaken for this one
case $SUF in *[!0-9A-Za-z-]*) fail "unsafe suffix $SUF";; esac
[ -z "$(docker ps -a --filter "name=$SUF" -q)" ] || fail "containers with $SUF exist"

# waitfor FILE PATTERN SECONDS [PID]: poll FILE for PATTERN; fail when PID is gone
waitfor() {
    local i=0
    while [ "$i" -lt "$3" ]; do
        grep -q "$2" "$1" 2>/dev/null && return 0
        if [ -n "${4:-}" ] && ! kill -0 "$4" 2>/dev/null; then
            grep -q "$2" "$1" 2>/dev/null && return 0
            return 1
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}
# launch NAME ROLE SELF PEER LOGFILE: a devenv container on the network, in the background
launch() {
    DEVENV_NETWORK=$NET DEVENV_NAME=$1 "$RUN" --root env E2E_ROLE=$2 E2E_SELF=$1 \
        E2E_PEER=$3 E2E_HANDOFF=$HANDOFF bash /rmake/rmake_test/e2e/driver.sh \
        </dev/null >"$4" 2>&1 &
}

# 1. a bridge network (not --internal: the build log streamer needs a default route)
docker network create "$NET" >/dev/null || fail "cannot create the network $NET"
say "network $NET, server $A, node $B"

# 2. the server container; it builds the repository first, so this is the long step
launch "$A" server "$B" "$LOGA"
APID=$!
waitfor "$LOGA" 'E2E handoff: ready' "${MULTIHOST_SETUP_WAIT:-1800}" "$APID" ||
    { tail -n 40 "$LOGA" >&2; fail "the server container did not reach the handoff"; }
say "server ready, handoff in $HANDOFF"

# 3. the node container
launch "$B" node "$A" "$LOGB"
BPID=$!

# 4. wait for the server run: build, commit, rq, refusals
i=0
while kill -0 "$APID" 2>/dev/null; do
    kill -0 "$BPID" 2>/dev/null || { tail -n 40 "$LOGB" >&2; fail "the node container exited"; }
    i=$((i + 1))
    [ "$i" -le "${MULTIHOST_RUN_WAIT:-3000}" ] || fail "the server run took too long"
    sleep 1
done
wait "$APID"
RC=$?
APID=
[ "$RC" = 0 ] || { tail -n 60 "$LOGA" >&2; fail "the server container failed (exit $RC)"; }

# 5. markers of both containers
need() {
    grep -qE "$2" "$1" || { tail -n 40 "$1" >&2; fail "$3"; }
}
need "$LOGA" '^E2E handoff: ready' "no handoff"
need "$LOGA" '^E2E state: Built' "the job is not Built"
need "$LOGA" '^E2E commit: ' "no commit"
need "$LOGA" '^E2E rq: localhost@rmake:e2e/1\.0-[0-9]+-1$' "conary rq does not list hello on localhost@rmake:e2e"
need "$LOGA" '^E2E node-name: e2e-node$' "the node did not register"
need "$LOGA" '^E2E bus-bind: [0-9.]+:50900, no other listener' "the bus is not bound to one address"
need "$LOGA" '^E2E bus-refused-peer: .* [1-9][0-9]* plain, [1-9][0-9]* certificate' "messagebus.log shows no refusals from the node container"
# the node's markers are printed while it polls its log: allow it a moment
waitfor "$LOGB" '^E2E node-build: e2e-node' 60 "$BPID" || { tail -n 40 "$LOGB" >&2; fail "the node log shows no build"; }
need "$LOGB" '^E2E handoff: received' "the node did not receive the handoff"
need "$LOGB" '^E2E bus-plain: refused' "the bus did not refuse the plain client"
need "$LOGB" '^E2E bus-wrongca: refused' "the bus did not refuse the certificate of another CA"
need "$LOGB" '^E2E chroot: yes' "the node made no chroot"
grep -E '^E2E (state|commit|rq|bus-bind|bus-refused-peer):' "$LOGA" | sed 's/^/multihost: server: /'
grep -E '^E2E (bus-plain|bus-wrongca|chroot|node-build):' "$LOGB" | sed 's/^/multihost: node: /'

# 6. stop the node (the trap removes everything)
docker stop -t 10 "$B" >/dev/null 2>&1
say "PASSED in $(( $(date +%s) - START )) s"
