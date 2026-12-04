import pytest

from dale.ethereum.encoding import PathError, format_derivation_path, format_units, parse_derivation_path
from dale.ethereum.transaction import (EIP1559, EIP2930, EIP7702, LEGACY, TransactionError, item_size,
                                       parse_transaction, transaction_size)

TO = bytes([0xAA] * 20)
OTHER = bytes([0xBB] * 20)
KEY = bytes([0xCC] * 32)


def rlp(item) -> bytes:
    """The RLP encoding of bytes, an int, or a list of those"""
    if isinstance(item, int):
        item = item.to_bytes((item.bit_length() + 7) // 8, "big")
    if isinstance(item, bytes):
        if len(item) == 1 and item[0] < 0x80:
            return item
        return _prefix(0x80, len(item)) + item
    body = b"".join(rlp(element) for element in item)
    return _prefix(0xC0, len(body)) + body


def _prefix(base: int, size: int) -> bytes:
    if size <= 55:
        return bytes([base + size])
    size_bytes = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(size_bytes)]) + size_bytes


def legacy_payload(chain_id=None) -> bytes:
    fields = [9, 20_000_000_000, 21000, TO, 10 ** 18, b""]
    if chain_id is not None:
        fields += [chain_id, b"", b""]
    return rlp(fields)


def eip1559_payload(access_list=(), to=TO, data=b"") -> bytes:
    return b"\x02" + rlp([1, 7, 1_500_000_000, 30_000_000_000, 100000, to, 5, data, list(access_list)])


def test_legacy_without_chain_id():
    tx = parse_transaction(legacy_payload())
    assert tx.tx_type == LEGACY
    assert (tx.nonce, tx.gas_price, tx.gas_limit, tx.to, tx.value, tx.data) == (
        9, 20_000_000_000, 21000, TO, 10 ** 18, b"")
    assert tx.chain_id is None
    assert not tx.eip155
    assert tx.unprotected
    # The application waits for the EIP-155 fields, and does not sign without them
    assert len(tx.warnings) == 1 and "No EIP-155 fields" in tx.warnings[0]


def test_legacy_cut_before_its_eip155_fields_is_not_unprotected():
    # The chain ID and the two empty placeholders are one byte each
    with pytest.raises(TransactionError) as error:
        parse_transaction(legacy_payload(chain_id=1)[:-3])
    assert error.value.partial.data == b""
    assert not error.value.partial.unprotected


def test_legacy_eip155_with_an_empty_chain_id_is_flagged():
    tx = parse_transaction(legacy_payload(chain_id=b""))
    assert tx.eip155 and tx.chain_id == 0
    assert len(tx.warnings) == 1 and "chain ID is empty" in tx.warnings[0]


def test_legacy_eip155():
    tx = parse_transaction(legacy_payload(chain_id=137))
    assert tx.eip155
    assert tx.chain_id == 137
    assert tx.warnings == []


def test_legacy_eip155_with_a_non_empty_placeholder_is_flagged():
    payload = rlp([9, 1, 21000, TO, 1, b"", 1, b"\x01", b""])
    assert parse_transaction(payload).warnings == ["The EIP-155 placeholders for r and s are not empty"]


def test_eip2930():
    payload = b"\x01" + rlp([5, 0, 3, 21000, TO, 0, b"\x12\x34", [[OTHER, [KEY]]]])
    tx = parse_transaction(payload)
    assert tx.tx_type == EIP2930
    assert (tx.chain_id, tx.nonce, tx.gas_price, tx.value, tx.data) == (5, 0, 3, 0, b"\x12\x34")
    assert [(entry.address, entry.storage_keys) for entry in tx.access_list] == [(OTHER, [KEY])]


def test_eip1559_contract_creation():
    tx = parse_transaction(eip1559_payload(to=b"", data=b"\x60\x80"))
    assert tx.tx_type == EIP1559
    assert tx.to == b""
    assert (tx.max_priority_fee_per_gas, tx.max_fee_per_gas, tx.gas_limit) == (1_500_000_000, 30_000_000_000, 100000)
    assert tx.access_list == []


def test_eip7702():
    authorization = [1, OTHER, 4, 1, KEY, KEY]
    payload = b"\x04" + rlp([1, 7, 1, 2, 100000, TO, 0, b"", [], [authorization]])
    tx = parse_transaction(payload)
    assert tx.tx_type == EIP7702
    assert [(a.chain_id, a.address, a.nonce, a.y_parity, a.r) for a in tx.authorization_list] == [
        (1, OTHER, 4, 1, KEY)]


def test_unknown_type_is_refused():
    with pytest.raises(TransactionError, match="unsupported transaction type 0x03"):
        parse_transaction(b"\x03" + rlp([1]))


def test_wrong_field_count_keeps_the_fields_decoded():
    with pytest.raises(TransactionError, match="has 3 fields instead of 8") as error:
        parse_transaction(b"\x01" + rlp([5, 0, 3]))
    assert error.value.partial is not None
    assert error.value.partial.tx_type == EIP2930


def test_bad_to_length_is_refused_with_the_partial_transaction():
    with pytest.raises(TransactionError, match="to is 3 bytes") as error:
        parse_transaction(eip1559_payload(to=b"\x01\x02\x03"))
    assert error.value.partial.nonce == 7


def test_truncated_payload_keeps_the_fields_received():
    with pytest.raises(TransactionError, match="announces") as error:
        parse_transaction(legacy_payload()[:-3])
    partial = error.value.partial
    assert (partial.nonce, partial.gas_price, partial.gas_limit, partial.to) == (9, 20_000_000_000, 21000, TO)
    assert partial.value is None


def test_list_that_announces_more_than_its_items_keeps_them():
    body = rlp(9) + rlp(1)
    with pytest.raises(TransactionError, match="announces 10 bytes, 2 received") as error:
        parse_transaction(bytes([0xC0 + 10]) + body)
    assert (error.value.partial.nonce, error.value.partial.gas_price) == (9, 1)


@pytest.mark.parametrize("encoded_nonce, nonce, warning", [
    (b"\x81\x09", 9, "a byte below 0x80 encoded as a string"),
    (b"\xb8\x01\x89", 0x89, "the long form for a size of 1 bytes"),
    (b"\x82\x00\x09", 9, "nonce has a leading zero byte"),
])
def test_non_canonical_rlp_is_a_warning(encoded_nonce, nonce, warning):
    body = encoded_nonce + b"".join(rlp(item) for item in [1, 21000, TO, 1, b"", 1, b"", b""])
    tx = parse_transaction(_prefix(0xC0, len(body)) + body)
    assert tx.nonce == nonce
    assert len(tx.warnings) == 1 and warning in tx.warnings[0]


def test_long_length_with_a_leading_zero_is_a_warning():
    body = legacy_payload(chain_id=1)[1:]
    tx = parse_transaction(bytes([0xF7 + 2, 0x00, len(body)]) + body)
    assert len(tx.warnings) == 1 and "a length with a leading zero byte" in tx.warnings[0]


def test_eip7702_without_destination_or_authorization_is_flagged():
    tx = parse_transaction(b"\x04" + rlp([1, 7, 1, 2, 100000, b"", 0, b"", [], []]))
    assert tx.warnings == ["An EIP-7702 transaction must have a destination",
                           "An EIP-7702 transaction must have at least one authorization"]


def test_trailing_bytes_are_a_warning():
    tx = parse_transaction(legacy_payload(chain_id=1) + b"\x00\x00")
    assert tx.warnings == ["2 unexpected bytes after the transaction"]


def test_empty_payload_is_refused():
    with pytest.raises(TransactionError, match="empty"):
        parse_transaction(b"")


def test_list_where_a_string_is_expected():
    with pytest.raises(TransactionError, match="nonce is a list"):
        parse_transaction(rlp([[1], 1, 21000, TO, 1, b""]))


def test_nesting_is_bounded():
    nested = rlp([[[[[[[1]]]]]]])
    with pytest.raises(TransactionError, match="nested more than"):
        parse_transaction(nested)


@pytest.mark.parametrize("payload", [legacy_payload(), legacy_payload(1), eip1559_payload(),
                                     eip1559_payload(data=bytes(300))])
def test_transaction_size_is_known_from_the_first_bytes(payload):
    assert transaction_size(payload) == len(payload)
    assert transaction_size(payload + b"\x00") == len(payload)


def test_transaction_size_is_unknown_while_the_header_is_incomplete():
    payload = eip1559_payload(data=bytes(300))
    assert transaction_size(payload[:2]) is None
    assert transaction_size(b"") is None
    assert item_size(b"\xf9\x01") is None


def test_derivation_path():
    data = bytes([3]) + (0x8000002C).to_bytes(4, "big") + (0x8000003C).to_bytes(4, "big") + bytes(4) + b"rest"
    indexes, used = parse_derivation_path(data)
    assert format_derivation_path(indexes) == "44'/60'/0"
    assert used == 13


def test_truncated_derivation_path():
    with pytest.raises(PathError):
        parse_derivation_path(bytes([2]) + bytes(4))
    with pytest.raises(PathError):
        parse_derivation_path(b"")


@pytest.mark.parametrize("value,decimals,text", [
    (10 ** 18, 18, "1"),
    (1_500_000_000_000_000_000, 18, "1.5"),
    (1, 18, "0.000000000000000001"),
    (0, 18, "0"),
    (123, 0, "123"),
])
def test_format_units(value, decimals, text):
    assert format_units(value, decimals) == text


def test_an_empty_value_is_not_an_enum_variant():
    from dale.ethereum import tlv
    assert tlv.format_value(tlv.RISK, b"") == "(empty)"
    assert tlv.format_value(tlv.PARAM_TYPE, b"") == "(empty)"
    assert tlv.format_value(tlv.RISK, b"\x00").startswith("0x00 (")


def test_an_empty_derivation_path_value_is_shown_as_empty():
    from dale.ethereum import tlv
    assert tlv.format_value(tlv.DERIVATION_PATH, b"") == "(empty)"
