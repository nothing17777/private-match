#!/bin/sh
# Runs the two parties as separate processes over TCP and checks the answers.
set -eu
BIN=$1
DIR=$(mktemp -d)
PID=""
trap '[ -z "$PID" ] || kill "$PID" 2>/dev/null || true; rm -rf "$DIR"' EXIT

fail() { echo "FAIL: $*"; cat "$DIR"/*.log; exit 1; }

start_platform() {  # options; sets PID and PORT
    : > "$DIR/p.log"
    "$BIN" platform --input "$DIR/platform.csv" --port 0 --timeout 20 "$@" > "$DIR/p.log" 2>&1 &
    PID=$!
    PORT=""
    for _ in $(seq 100); do
        PORT=$(sed -n 's/^listening on 127.0.0.1://p' "$DIR/p.log")
        [ -n "$PORT" ] && return
        sleep 0.1
    done
    fail "platform did not start"
}

"$BIN" gen --dir "$DIR" --platform 500 --store 400 --overlap 150 --seed 7 > /dev/null
EXPECT=$(awk -F, 'NR==FNR { seen[$1] = 1; next } FNR > 1 && ($1 in seen) { n++; s += $2 } END { print n, s }' \
    "$DIR/platform.csv" "$DIR/store.csv")

for MODE in sum count; do
    start_platform --mode $MODE
    "$BIN" store --input "$DIR/store.csv" --port "$PORT" --mode $MODE > "$DIR/s.log" 2>&1 || fail "store"
    wait "$PID" || fail "platform"
    PID=""
    for LOG in p s; do
        grep -qx "shared customers: ${EXPECT% *}" "$DIR/$LOG.log" || fail "count, $MODE, $LOG"
        [ $MODE = count ] || grep -qx "their total spend in cents: ${EXPECT#* }" "$DIR/$LOG.log" || fail "sum, $LOG"
    done
done

# Mismatched settings: both sides stop with an error.
start_platform --epsilon 1
if "$BIN" store --input "$DIR/store.csv" --port "$PORT" > "$DIR/s.log" 2>&1; then fail "mismatch accepted"; fi
if wait "$PID"; then fail "platform accepted mismatch"; fi
PID=""
grep -q "^error: " "$DIR/p.log" || fail "no platform error message"
grep -q "^error: " "$DIR/s.log" || fail "no store error message"

# Bad arguments and bad input are errors, not crashes.
printf 'email,amount_cents\nnot-an-email,5\n' > "$DIR/bad.csv"
for ARGS in "store --input $DIR/bad.csv" "store --input $DIR/store.csv --cap 0x" "platform --epsilon 1" "nonsense" \
    "store --input $DIR/store.csv --colour red"; do
    STATUS=0
    "$BIN" $ARGS > "$DIR/s.log" 2>&1 || STATUS=$?
    [ "$STATUS" = 1 ] || fail "expected exit 1 from: $ARGS (got $STATUS)"
done
echo "two-process tests passed"
