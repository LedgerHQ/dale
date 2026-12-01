#!/bin/bash
# Records the apdus.txt files of tests/data/decode/ by running app-exchange ragger tests on Speculos.
# The recordings use the Speculos seed and the Ledger TEST keys, so they contain no user data.
#
# Usage: tests/data/decode/record.sh <app-exchange checkout> [--check]
#   --check: only check that each expression selects exactly one test, without running anything
#
# Run it from a Python 3.11+ environment that has the app-exchange test requirements
# (test/python/requirements.txt). The expressions use the test IDs of Python 3.11+, where SubCommand values
# show as numbers: SWAP=0, SELL=1, FUND=2, SWAP_NG=3, SELL_NG=4, FUND_NG=5.
# The tests run the Exchange app found in build/flex/ of the checkout: build it from the same commit as the tests.
#
# Recordings are not reproducible: signatures and transaction IDs change on each run. Record again only on
# purpose, then regenerate the expected outputs with: DALE_UPDATE_EXPECTED=1 pytest tests/test_decode.py
# Last recorded with the app-exchange tests at 442977e8 and an Exchange 4.4.5 app built on 2026-11-03.

set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ] || { [ $# -eq 2 ] && [ "$2" != "--check" ]; }; then
    echo "Usage: $0 <app-exchange checkout> [--check]" >&2
    exit 1
fi
APP_EXCHANGE=$(cd "$1" && pwd)
CHECK_ONLY=${2:-}
DECODE_DIR=$(cd "$(dirname "$0")" && pwd)
DEVICE=flex

# <case folder>|<pytest -k expression that selects exactly one test>
CASES=(
    "swap_ng|TestsEthereum and swap_valid_1 and not thorswap"
    "sell_ng|TestsEthereum and sell_valid_1"
    "fund_ng|TestsEthereum and fund_valid_1"
    "thorswap|TestsEthereum and thorswap_valid_1"
    "swap_memo_native_extra_data|TestsEthereum and swap_memo_with_native_extra_data"
    "swap_wrong_amount|TestsEthereum and swap_wrong_amount"
    "swap_bitcoin|TestsBitcoin and swap_valid_1 and not thorswap"
    "swap_legacy_floating_rate|test_rate[${DEVICE}-0]"
    "sell_legacy_check_asset_in|test_check_asset_in_legacy_ok[${DEVICE}-1]"
    "swap_ng_many_chunks|test_extension_many_chunks[${DEVICE}-3]"
    "swap_ng_payload_deserialization_failed|test_dot_prefixed_base64_payload and swap_ng"
    "swap_ng_der_bytes_array|test_ng_tx_configuration and not_prefixed and DER and b_array and swap_ng"
    "swap_ng_trusted_name_payout|test_trusted_name_valid[${DEVICE}-0xcafedeca-payout_address-3]"
    "swap_ng_bad_partner_tx_signature|test_fake_transaction_infos[${DEVICE}-3]"
    "swap_ng_unsigned_partner_credentials|test_fake_partner_credentials_signed[${DEVICE}-3]"
)

cd "$APP_EXCHANGE"
for entry in "${CASES[@]}"; do
    name=${entry%%|*}
    expression=${entry#*|}
    # With more than one test, ragger writes one file per test in the current folder instead of the given path
    count=$(pytest --device "$DEVICE" -k "$expression" --collect-only -q 2>/dev/null | grep -c '::' || true)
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
    pytest --device "$DEVICE" -k "$expression" --log_apdu_file "$DECODE_DIR/$name/apdus.txt"
done
