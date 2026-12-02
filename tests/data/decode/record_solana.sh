#!/bin/bash
# Records the apdus.txt files of the solana_* folders of tests/data/decode/ by running app-solana ragger tests on
# Speculos. The recordings use the Speculos seed and the Ledger TEST keys, so they contain no user data.
#
# Usage: tests/data/decode/record_solana.sh <app-solana checkout> [--check]
#   --check: only check that each expression selects exactly one test, without running anything
#
# Run it from a Python environment that has the app-solana test requirements (tests/python/requirements.txt).
# The tests run the Solana app found in build/flex/ of the checkout: build it from the same commit as the tests.
#
# Recordings are not reproducible: signatures change on each run. Record again only on purpose, then regenerate the
# expected outputs with: DALE_UPDATE_EXPECTED=1 pytest tests/test_decode.py
# Last recorded with the app-solana tests at 2ee225c4 and the app built in build/flex/ of this checkout.

set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ] || { [ $# -eq 2 ] && [ "$2" != "--check" ]; }; then
    echo "Usage: $0 <app-solana checkout> [--check]" >&2
    exit 1
fi
APP_SOLANA=$(cd "$1" && pwd)
CHECK_ONLY=${2:-}
DECODE_DIR=$(cd "$(dirname "$0")" && pwd)
DEVICE=flex

# <case folder>|<pytest -k expression that selects exactly one test>
CASES=(
    "solana_transfer|test_solana_simple_transfer_ok_1"
    "solana_v1_priority_fee|test_solana_v1_transfer_with_priority_fee"
    "solana_offchain_message|test_sign_offchain_message_v0_ascii_ok"
    "solana_delayed_signing|test_delayed_signing_valid_flow"
    "solana_trusted_name_create|test_solana_trusted_name_create"
    "solana_generic_clear_signing|test_bridge_token_amount_native"
)

cd "$APP_SOLANA"
for entry in "${CASES[@]}"; do
    name=${entry%%|*}
    expression=${entry#*|}
    # With more than one test, ragger writes one file per test in the current folder instead of the given path
    count=$(pytest tests/python/ --device "$DEVICE" -k "$expression" --collect-only -q 2>/dev/null | grep -c '::' || true)
    if [ "$count" -ne 1 ]; then
        echo "$name: '$expression' selects $count tests instead of 1" >&2
        exit 1
    fi
    if [ "$CHECK_ONLY" = "--check" ]; then
        echo "$name: OK"
        continue
    fi
    # ragger does not create the folder, and only logs an error if it is missing
    mkdir -p "$DECODE_DIR/$name"
    pytest tests/python/ --device "$DEVICE" -k "$expression" --log_apdu_file "$DECODE_DIR/$name/apdus.txt"
done
