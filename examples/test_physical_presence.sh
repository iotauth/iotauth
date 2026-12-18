#!/bin/bash

# ==============================================================================
# Physical presence demo on localhost: Auth (feasible challenge matcher) issues
# keys with a verification plan; the Robot runs its local and cooperative checks
# against the Locker. Expects the auth-server jar and the entity/c physical
# presence examples (build/robot, build/locker) to be built already.
#
# This regenerates the example credentials and Auth databases (cleanAll.sh,
# then generateAll.sh), replacing any that exist.
#
# Exits 0 when Auth issues the Robot's keys for both of its actions, GRIP_ITEM
# and RETRIEVE_ITEM, each with a verification plan naming the action. The Robot
# asks for RETRIEVE_ITEM only after its GRIP_ITEM HUMAN_PRESENCE check passes,
# so that check runs a stub detector that reports nobody in view; set
# HUMAN_PRESENCE_CMD="python3 -m human_presence" to use the camera instead.
# The Robot's other checks need the testbed hardware (radios, sensors), so its
# result is printed but does not decide the exit status.
# ==============================================================================

set -e

PROJ_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
echo "======================================================================"
echo " Project Root: $PROJ_ROOT"
echo "======================================================================"

AUTH_JAR="$PROJ_ROOT/auth/auth-server/target/auth-server-jar-with-dependencies.jar"
EXAMPLE_BUILD_DIR="$PROJ_ROOT/entity/c/examples/physical_presence/build"
AUTH_LOG="$PROJ_ROOT/auth/auth-server/auth_server.log"
# Auth 101's entity port (tcpPort in configs/physical_presence.graph).
AUTH_PORT=21900

# Check what this needs before cleanAll.sh deletes the current credentials.
MISSING=false
for f in "$AUTH_JAR" "$EXAMPLE_BUILD_DIR/robot" "$EXAMPLE_BUILD_DIR/locker"; do
    if [ ! -f "$f" ]; then
        echo "[Error] Not built: $f"
        MISSING=true
    fi
done
if [ "$MISSING" = true ]; then
    exit 1
fi
if (exec 3<>"/dev/tcp/127.0.0.1/$AUTH_PORT") 2>/dev/null; then
    echo "[Error] Port $AUTH_PORT is already in use. Stop the Auth listening on it first."
    exit 1
fi

# Stop only the processes this script started.
cleanup() {
    echo ""
    echo "[Clean] Stopping Auth Server and Locker..."
    for pid in $LOCKER_PID $AUTH_PID; do
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    if [ -n "$STUB_DIR" ]; then
        rm -rf "$STUB_DIR"
    fi
}
trap cleanup EXIT

# The Robot's HUMAN_PRESENCE check runs $HUMAN_PRESENCE_CMD, by default
# python3 -m human_presence. Unless it is set, use a stub that reports nobody.
export PYTHONPATH="$PROJ_ROOT/entity/c/examples/physical_presence${PYTHONPATH:+:$PYTHONPATH}"
if [ -z "$HUMAN_PRESENCE_CMD" ]; then
    STUB_DIR="$(mktemp -d)"
    printf '#!/bin/sh\necho "PERSON present=0 count=0 confidence=0.000"\n' \
        > "$STUB_DIR/no_person"
    chmod +x "$STUB_DIR/no_person"
    export HUMAN_PRESENCE_CMD="$STUB_DIR/no_person"
    echo "[Note] HUMAN_PRESENCE uses a stub detector that reports nobody in view."
fi

PASSWORD="testpassword"
GRAPH_FILE="configs/physical_presence.graph"
POLICY_FILE="policies/physical_presence.json"
CHALLENGES_FILE="physical_context_challenges/challenges.json"

# 1. Clean & Generate Auth Database with Physical Challenges
echo ""
echo "[1/4] Generating Auth DB with physical challenges..."
cd "$PROJ_ROOT/examples"
./cleanAll.sh
./generateAll.sh \
  -g "$GRAPH_FILE" \
  -po "$POLICY_FILE" \
  -ch "$CHALLENGES_FILE" \
  -p "$PASSWORD" \
  -lc

# 2. Launch Auth Server 101 in Background
echo ""
echo "[2/4] Starting Auth Server 101..."
cd "$PROJ_ROOT/auth/auth-server"
java -jar "$AUTH_JAR" \
  --properties ../properties/exampleAuth101.properties \
  -s "$PASSWORD" > auth_server.log 2>&1 &
AUTH_PID=$!
echo "Auth Server PID: $AUTH_PID. Waiting for port $AUTH_PORT..."
TRIES=0
until (exec 3<>"/dev/tcp/127.0.0.1/$AUTH_PORT") 2>/dev/null; do
    TRIES=$((TRIES + 1))
    if ! kill -0 "$AUTH_PID" 2>/dev/null || [ "$TRIES" -ge 60 ]; then
        echo "[Error] Auth Server is not accepting connections on port $AUTH_PORT! Log output:"
        cat auth_server.log
        exit 1
    fi
    sleep 0.5
done

# 3. Launch Locker Server in Background
echo ""
echo "[3/4] Starting Locker Server..."
cd "$EXAMPLE_BUILD_DIR"
./locker ../locker.config --comm_type tcp > locker.log 2>&1 &
LOCKER_PID=$!
echo "Locker Server PID: $LOCKER_PID. Waiting 1 second..."
sleep 1

if ! kill -0 "$LOCKER_PID" 2>/dev/null; then
    echo "[Error] Locker Server failed to start! Log output:"
    cat locker.log
    exit 1
fi

# 4. Run Robot Client to Send Session Key Requests and Talk to Locker
echo ""
echo "[4/4] Running Robot Client..."
ROBOT_STATUS=0
./robot ../robot.config > robot.log 2>&1 || ROBOT_STATUS=$?
sleep 1

echo ""
echo "======================================================================"
echo " Auth Server Log Output (Verification Plans):"
echo "======================================================================"
grep "Verification plan for" "$AUTH_LOG" || cat "$AUTH_LOG"
echo "======================================================================"

echo ""
echo "======================================================================"
echo " Robot Client Log Output:"
echo "======================================================================"
cat "$PROJ_ROOT/entity/c/examples/physical_presence/build/robot.log"
echo "======================================================================"

echo ""
echo "======================================================================"
echo " Locker Server Log Output:"
echo "======================================================================"
cat "$PROJ_ROOT/entity/c/examples/physical_presence/build/locker.log"
echo "======================================================================"

echo ""
echo "Robot exited with status $ROBOT_STATUS (its checks need the testbed hardware)."
# Auth logs a plan before it checks that every required check has a method,
# so a key counts only if the Robot also received it.
RESULT=0
for action in GRIP_ITEM RETRIEVE_ITEM; do
    if grep "Verification plan for" "$AUTH_LOG" | grep -q "\"action\":\"$action\"" &&
        grep -q "Received .* for $action successfully" "$EXAMPLE_BUILD_DIR/robot.log"; then
        echo "[PASS] Auth issued a key with a verification plan for $action."
    else
        echo "[FAIL] Auth issued no key with a verification plan for $action."
        RESULT=1
    fi
done
exit $RESULT
