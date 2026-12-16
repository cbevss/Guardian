#!/usr/bin/env bash
# Runs the real relay, the agent's real connection loop and the parent app's real
# JavaScript against each other on this machine (localhost only), and checks that
# pairing works and that nothing readable crosses the relay.
#
# Safe to run on any PC: the agent side has its rules switched off and never starts
# the parts that close apps or lock the screen (see `mod live` in agent/src/main.rs).
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${GUARDIAN_TEST_PORT:-18080}"
export GUARDIAN_TEST_RELAY="ws://127.0.0.1:$PORT"

cargo build -p guardian-relay
cargo test -p guardian-agent --no-run

BIN="${CARGO_TARGET_DIR:-target}/debug/guardian-relay"
[ -f "$BIN.exe" ] && BIN="$BIN.exe"
GUARDIAN_ADDR="127.0.0.1:$PORT" GUARDIAN_MODE=relay "$BIN" &
RELAY=$!
GUARDIAN_TEST_SECS=120 cargo test -q -p guardian-agent live_agent -- --ignored &
AGENT=$!
trap 'kill $RELAY $AGENT 2>/dev/null || true' EXIT

node relay/test/e2e.test.mjs
