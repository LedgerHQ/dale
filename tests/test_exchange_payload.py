"""Decoding of the PROCESS_TRANSACTION_RESPONSE payload when it is not valid base64url."""

from base64 import urlsafe_b64encode

from dale.exchange.pb import NewTransactionResponse
from dale.logger import process_text


# A SWAP_NG flow up to a PROCESS_TRANSACTION_RESPONSE with a BASE_64_URL payload, rejected by the device
def swap_ng_with_payload(payload: bytes) -> str:
    data = bytes([0x01]) + len(payload).to_bytes(2, "big") + payload + bytes([0x01, 0x00])  # encoding, payload, fees
    process_transaction = bytes([0xe0, 0x06, 0x00, 0x03, len(data)]) + data
    return process_text("\n".join([
        "=> e003000300",
        "<= " + "00" * 32 + "9000",
        "=> " + process_transaction.hex(),
        "<= 6a81",
    ]))


def test_characters_outside_the_base64url_alphabet():
    transaction = NewTransactionResponse(payin_address="0xpayin").SerializeToString()
    output = swap_ng_with_payload(b"." + urlsafe_b64encode(transaction).rstrip(b"="))
    assert "/!\\ Not valid base64url, ignored for this decoding: '.' at offset 0" in output
    assert "payin_address: 0xpayin" in output  # the details are still decoded


def test_base64url_decoding_error():
    output = swap_ng_with_payload(b"abcde")  # 5 characters cannot be base64
    assert "FAILED to decode payload: Error: Invalid base64-encoded string" in output
    assert "Urlsafe b64 decoded" not in output
