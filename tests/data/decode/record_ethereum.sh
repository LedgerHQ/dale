#!/bin/bash
# Records the apdus.txt files of the ethereum_* folders of tests/data/decode/ by running app-ethereum ragger tests on
# Speculos. The recordings use the Speculos seed and the Ledger TEST keys, so they contain no user data.
#
# Usage: tests/data/decode/record_ethereum.sh <app-ethereum checkout> [--check]
#   --check: only check that each expression selects exactly one test, without running anything
#
# Run it from a Python environment that has the app-ethereum test requirements (tests/functional/requirements.txt).
# The tests run the Ethereum app found in build/flex/ of the checkout: build it from the same commit as the tests, with
# the use_test_keys flags of its ledger_app.toml (EIP7702_SUPPORT=1 EIP7702_TEST_WHITELIST=1).
#
# Recordings are not reproducible: signatures change on each run. Record again only on purpose, then regenerate the
# expected outputs with: DALE_UPDATE_EXPECTED=1 pytest tests/test_decode.py
# Last recorded with the app-ethereum tests at 2c0e2f39 and the app built in build/flex/ of this checkout.

set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ] || { [ $# -eq 2 ] && [ "$2" != "--check" ]; }; then
    echo "Usage: $0 <app-ethereum checkout> [--check]" >&2
    exit 1
fi
APP_ETHEREUM=$(cd "$1" && pwd)
CHECK_ONLY=${2:-}
DECODE_DIR=$(cd "$(dirname "$0")" && pwd)
DEVICE=flex

# <case folder>|<pytest -k expression that selects exactly one test>
CASES=(
    "ethereum_eth2_public_key|test_get_eth2_pk"
    "ethereum_eip7702_authorization|test_eip7702_in_whitelist and not all_chain and not max and not wrong_chain"
    "ethereum_eip7702_transaction|test_sign_eip_7702"
    "ethereum_legacy_chain_id|test_sign_legacy_chainid"
    "ethereum_eip1559|test_1559"
    "ethereum_eip2930|test_sign_eip_2930"
    "ethereum_personal_message_long|test_personal_sign_long_message"
    "ethereum_eip712_v0|test_eip712_v0 and not reject"
    "ethereum_eip712_v1_filtering|test_eip712_advanced_filtering[False-data_set0-flex]"
    "ethereum_eip712_v2|test_eip712_v2_sign and complex_structs"
    "ethereum_eip712_v2_descriptors|test_eip712_v2_fields_review[flex]"
    "ethereum_generic_clear_signing|test_gcs_poap"
    "ethereum_token_info_tlv|test_token_info_v2[flex]"
    "ethereum_network_info|test_sign_legacy_send_bsc[flex]"
    "ethereum_sign_overflow_error|test_legacy_send_error"
    "ethereum_sign_reject|test_sign_reject"
)

cd "$APP_ETHEREUM"
for entry in "${CASES[@]}"; do
    name=${entry%%|*}
    expression=${entry#*|}
    # With more than one test, ragger writes one file per test in the current folder instead of the given path
    count=$(pytest tests/functional/ --device "$DEVICE" -k "$expression" --collect-only -q 2>/dev/null | grep -c '::' || true)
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
    pytest tests/functional/ --device "$DEVICE" -k "$expression" --log_apdu_file "$DECODE_DIR/$name/apdus.txt"
done
