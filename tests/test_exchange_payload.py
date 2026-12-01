"""Decoding of the PROCESS_TRANSACTION_RESPONSE payload.

The Exchange app is the reference: parse_transaction() and deserialize_protobuf_payload() in app-exchange
src/process_transaction.c, and base64_decode() in src/base64.c.
"""

from base64 import urlsafe_b64encode

import pytest

from dale.exchange.exchange import device_base_64_url_decode
from dale.exchange.pb import NewTransactionResponse, NewSellResponse
from dale.logger import process_text

SELL, SWAP_NG, SELL_NG = 0x01, 0x03, 0x04
BYTES_ARRAY, BASE_64_URL = 0x00, 0x01

SWAP = NewTransactionResponse(payin_address="0xpayinx", payin_extra_data=bytes.fromhex("fbefbeffffff"))
SWAP_BASE_64_URL = b"CggweHBheWlueGoG----____"  # it contains both '-' and '_'


# A flow up to a PROCESS_TRANSACTION_RESPONSE with the given data, rejected by the device
def process_transaction(flow: int, data: bytes) -> str:
    return process_text("\n".join([
        f"=> e00300{flow:02x}00",
        "<= " + "00" * 32 + "9000",
        "=> " + (bytes([0xe0, 0x06, 0x00, flow, len(data)]) + data).hex(),
        "<= 6a81",
    ]))


def ng_data(encoding: int, payload: bytes) -> bytes:
    return bytes([encoding]) + len(payload).to_bytes(2, "big") + payload + bytes([0x01, 0x00])  # fees: 1 byte, 00


def swap_ng_with_payload(payload: bytes) -> str:
    return process_transaction(SWAP_NG, ng_data(BASE_64_URL, payload))


def test_test_payload():
    assert urlsafe_b64encode(SWAP.SerializeToString()) == SWAP_BASE_64_URL


# Expected values from base64_decode() of the Exchange app
@pytest.mark.parametrize("payload, decoded", [
    (b"QUJD", "414243"),
    (b"QUJDRA==", "41424344"),
    (b"ab-_", "69bfbf"),
    (b"ab/_", "69bfff"),  # '/' gives the same value as '_'
    (b"ab+-", "69b03e"),  # '+' gives the invalid value 64, it is not read as '-'
    (b"AAA=QUJD", "000040414243"),  # '=' in the middle is decoded in place: it does not end the decoding
    (b"QUJDQ===", "41424344"),  # only two '=' are removed from the end, the third gives 64 and a 4th byte
])
def test_device_decoding(payload, decoded):
    assert device_base_64_url_decode(payload).hex() == decoded


@pytest.mark.parametrize("payload, error", [
    (b"abcde", "5 characters cannot be base64url (1 more than a multiple of 4)"),
    (b"", "nothing to decode"),
    (b"A=", "nothing to decode"),
    (b"A" * 684, "513 decoded bytes, over the 512 bytes of the Exchange app buffer"),
])
def test_device_decoding_errors(payload, error):
    with pytest.raises(ValueError, match=error.replace("(", r"\(").replace(")", r"\)")):
        device_base_64_url_decode(payload)


def test_slash_is_accepted():
    output = swap_ng_with_payload(SWAP_BASE_64_URL.replace(b"_", b"/"))
    assert "'/' at offset" not in output
    assert f"Urlsafe b64 decoded: {SWAP.SerializeToString().hex()}" in output
    assert "payin_extra_data: fbefbeffffff" in output


def test_plus_is_not_read_as_minus():
    output = swap_ng_with_payload(SWAP_BASE_64_URL.replace(b"-", b"+"))
    assert "/!\\ Not base64url, the Exchange app does not skip them: '+' at offset 16, '+' at offset 17, " \
           "'+' at offset 18 and 1 more" in output
    assert f"Urlsafe b64 decoded: {SWAP.SerializeToString().hex()}" not in output  # the device decodes other bytes
    assert f"Lenient b64 decoded ('+' read as '-', other invalid characters removed): " \
           f"{SWAP.SerializeToString().hex()}" in output
    assert "payin_extra_data: fbefbeffffff" in output  # in the lenient details


def test_dot_prefix_is_rejected_on_ng_flows():
    output = swap_ng_with_payload(b"." + SWAP_BASE_64_URL)
    assert "/!\\ Not base64url, the Exchange app does not skip them: '.' at offset 0" in output
    assert "FAILED to decode payload: the Exchange app rejects an NG payload that starts with '.'" in output
    assert "Urlsafe b64 decoded" not in output
    assert "payin_address: 0xpayinx" in output  # in the lenient details


def test_dot_prefix_is_decoded_on_legacy_flows():
    payload = b"." + urlsafe_b64encode(NewSellResponse(trader_email="a@b.c").SerializeToString()).rstrip(b"=")
    output = process_transaction(SELL, bytes([len(payload)]) + payload + bytes([0x01, 0x00]))  # 1 byte length
    assert "rejects an NG payload" not in output
    assert f"Urlsafe b64 decoded: {device_base_64_url_decode(payload).hex()}" in output
    assert "trader_email: a@b.c" in output  # in the lenient details


def test_base64url_decoding_error():
    output = swap_ng_with_payload(b"abcde")
    assert "FAILED to decode payload: 5 characters cannot be base64url (1 more than a multiple of 4)" in output
    assert "Urlsafe b64 decoded" not in output


def test_invalid_protobuf_message():
    output = process_transaction(SWAP_NG, ng_data(BYTES_ARRAY, bytes.fromhex("ffff")))
    assert "FAILED to decode payload: not a valid NewTransactionResponse protobuf message" in output


def test_bytes_array_payload_of_a_sell_flow():
    sell = NewSellResponse(trader_email="a@b.c").SerializeToString()
    assert "trader_email: a@b.c" in process_transaction(SELL_NG, ng_data(BYTES_ARRAY, sell))


def test_unrecognized_encoding():
    output = process_transaction(SWAP_NG, ng_data(0x02, b"ab"))
    assert "Transaction encoding: 0x02 (UNRECOGNIZED)" in output
    assert "FAILED to decode payload: the Exchange app rejects the transaction encoding 0x02" in output


@pytest.mark.parametrize("data, error", [
    (bytes.fromhex("0101ff4142"), "transaction length is 511, but only 2 bytes follow"),
    (bytes.fromhex("010002" "4142"), "no fees length"),
    (bytes.fromhex("010002" "4142" "02" "00"), "fees length is 2, but only 1 bytes follow"),
    (bytes.fromhex("0100"), "no transaction length"),
])
def test_truncated_data(data, error):
    output = process_transaction(SWAP_NG, data)
    assert f"FAILED to parse: {error}" in output
    assert "Finished." in output  # the next APDUs are still decoded
