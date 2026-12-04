"""Solana message parsing, TLV reading and instruction decoding, tested without any APDU."""

import struct

import pytest

from dale.solana.message import (MessageError, format_derivation_path, parse_derivation_path, parse_message,
                                 parse_offchain_message)
from dale.solana.programs import (ASSOCIATED_TOKEN_PROGRAM, COMPUTE_BUDGET_PROGRAM, MEMO_PROGRAM, SPL_TOKEN_PROGRAM,
                                  SYSTEM_PROGRAM, TOKEN_2022_PROGRAM, decode_instruction)
from dale.solana.tlv import (DYNAMIC_TOKEN_TAGS, ENUM_VARIANT_TAGS, TOKEN_ACCOUNT_STATE_TAGS, TRANSACTION_CHECK_TAGS,
                             TRUSTED_NAME_TAGS, TRUSTED_NAME_TOKEN_ACCOUNT_TAGS, format_tlv)
from dale.tlv import read_tlv
from dale.utils import base58_encode

SENDER = bytes([1] * 32)
RECEIVER = bytes([2] * 32)
SYSTEM_KEY = bytes(32)
BLOCKHASH = bytes([9] * 32)
TABLE = bytes([7] * 32)


def compact(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def transfer_data(lamports: int) -> bytes:
    return struct.pack("<IQ", 2, lamports)


def legacy_transfer() -> bytes:
    instruction = bytes([2]) + compact(2) + bytes([0, 1]) + compact(12) + transfer_data(1_500_000_000)
    return bytes([1, 0, 1]) + compact(3) + SENDER + RECEIVER + SYSTEM_KEY + BLOCKHASH + compact(1) + instruction


def test_base58_known_values():
    assert base58_encode(bytes(32)) == "1" * 32
    assert base58_encode(b"\x00\x01") == "12"
    assert base58_encode(b"hello world") == "StV1DL6CwTryKyV"


def test_legacy_message_roles_and_instruction():
    message = parse_message(legacy_transfer())
    assert message.version == "legacy"
    assert [(a.signer, a.writable) for a in message.accounts] == [(True, True), (False, True), (False, False)]
    assert message.blockhash == BLOCKHASH
    assert message.instructions[0].account_indexes == [0, 1]
    assert message.instructions[0].data == transfer_data(1_500_000_000)


def test_v0_message_loaded_accounts_are_ordered_writable_first():
    header = bytes([1, 0, 1]) + compact(2) + SENDER + SYSTEM_KEY + BLOCKHASH + compact(0)
    tables = compact(1) + TABLE + compact(1) + bytes([5]) + compact(2) + bytes([6, 7])
    body = header + tables
    message = parse_message(bytes([0x80]) + body)
    assert message.version == "v0"
    loaded = message.accounts[2:]
    assert [(a.lookup_entry, a.writable) for a in loaded] == [(5, True), (6, False), (7, False)]
    assert all(a.key is None and a.lookup_table == TABLE for a in loaded)


def test_v1_message_with_config_values():
    config_mask = 0x03 | 0x04
    instruction_header = bytes([1, 2]) + struct.pack("<H", 12)
    header = bytes([1, 0, 1]) + struct.pack("<I", config_mask) + BLOCKHASH + bytes([1, 2]) + SENDER + SYSTEM_KEY
    config = struct.pack("<QI", 5000, 200_000)
    body = header + config + instruction_header + bytes([0, 1]) + transfer_data(1)
    message = parse_message(bytes([0x81]) + body)
    assert message.version == "v1"
    assert message.config is not None
    assert message.config.priority_fee_lamports == 5000
    assert message.config.compute_unit_limit == 200_000
    assert message.instructions[0].program_index == 1
    assert message.instructions[0].account_indexes == [0, 1]


@pytest.mark.parametrize("mask, reason", [(0x01, "priority"), (0x20, "unknown")])
def test_v1_invalid_config_mask(mask, reason):
    body = bytes([1, 0, 0]) + struct.pack("<I", mask) + BLOCKHASH + bytes([0, 1]) + SENDER
    with pytest.raises(MessageError) as error:
        parse_message(bytes([0x81]) + body)
    assert reason in error.value.reason


def test_malformed_messages_raise_message_error_with_partial_result():
    with pytest.raises(MessageError) as error:
        parse_message(legacy_transfer()[:-3])
    assert error.value.partial is not None
    assert len(error.value.partial.accounts) == 3
    with pytest.raises(MessageError, match="trailing"):
        parse_message(legacy_transfer() + b"\x00")
    with pytest.raises(MessageError, match="unsupported version"):
        parse_message(bytes([0x82]) + legacy_transfer())


def test_offchain_message_versions():
    domain = b"\xffsolana offchain"
    signer = bytes([3] * 32)
    version_0 = domain + bytes([0]) + bytes(32) + bytes([0, 1]) + signer + struct.pack("<H", 5) + b"hello"
    message = parse_offchain_message(version_0)
    assert (message.version, message.format, message.text) == (0, 0, b"hello")
    version_1 = domain + bytes([1, 2]) + bytes([3] * 32) + bytes([4] * 32) + b"hi"
    assert parse_offchain_message(version_1).text == b"hi"
    unsorted = domain + bytes([1, 2]) + bytes([4] * 32) + bytes([3] * 32) + b"hi"
    with pytest.raises(MessageError, match="ascending"):
        parse_offchain_message(unsorted)


def test_derivation_path():
    path = bytes([4]) + b"".join(struct.pack(">I", index) for index in (0x8000002C, 0x800001F5, 0x80000000, 0))
    indexes, used = parse_derivation_path(path + b"rest")
    assert used == len(path)
    assert format_derivation_path(indexes) == "44'/501'/0'/0"


def test_tlv_reader_uses_der_long_form_for_tags_and_lengths():
    payload = bytes([0x01, 0x01, 0x03]) + bytes([0x81, 0x82, 0x02]) + b"hi" + bytes([0x20, 0x81, 0x80]) + bytes(128)
    fields, error = read_tlv(payload)
    assert error is None
    assert [(tag, len(value)) for tag, value in fields] == [(1, 1), (0x82, 2), (0x20, 128)]
    fields, error = read_tlv(bytes([0x01, 0x05, 0x00]))
    assert fields == [] and error is not None


def test_tlv_tag_tables_depend_on_the_command():
    address = bytes([2] * 32)
    payload = bytes([0x22, 32]) + address
    assert format_tlv(payload, TRUSTED_NAME_TAGS, 0) == [f"ADDRESS: {base58_encode(address)}"]
    text = b"Ab" * 16
    assert format_tlv(bytes([0x22, 32]) + text, TRUSTED_NAME_TOKEN_ACCOUNT_TAGS, 0) == [f"ADDRESS: '{text.decode()}'"]


def test_dynamic_token_nested_tuid():
    tuid = bytes([0x10, 1, 1]) + bytes([0x11, 3]) + b"abc"
    payload = bytes([0x05, 3]) + b"USD" + bytes([0x07, len(tuid)]) + tuid
    assert format_tlv(payload, DYNAMIC_TOKEN_TAGS, 0) == [
        "TICKER: 'USD'", "TUID:", "    TOKEN_TYPE: 1", "    MINT: 'abc'"]


def test_system_transfer_decoding():
    decoded = decode_instruction(SYSTEM_PROGRAM, transfer_data(1_500_000_000))
    assert decoded.instruction_name == "Transfer"
    assert decoded.fields == [("Amount", "1500000000 lamports (1.500000000 SOL)")]
    assert decoded.account_labels == ["From", "To"]


def test_token_transfer_checked_decoding():
    decoded = decode_instruction(SPL_TOKEN_PROGRAM, bytes([12]) + struct.pack("<QB", 2_000_000, 6))
    assert decoded.instruction_name == "TransferChecked"
    assert decoded.fields == [("Amount", "2000000 (raw token units)"), ("Decimals", "6")]


def test_compute_budget_and_associated_token_decoding():
    decoded = decode_instruction(COMPUTE_BUDGET_PROGRAM, bytes([2]) + struct.pack("<I", 300_000))
    assert (decoded.instruction_name, decoded.fields) == ("SetComputeUnitLimit", [("Compute units", "300000")])
    assert decode_instruction(ASSOCIATED_TOKEN_PROGRAM, b"").instruction_name == "Create"
    assert decode_instruction(ASSOCIATED_TOKEN_PROGRAM, b"\x01").instruction_name == "CreateIdempotent"


def test_unknown_program_and_truncated_data_do_not_raise():
    unknown = decode_instruction("SomeUnknownProgram", b"\x01\x02")
    assert unknown.program_name == "Unknown program" and unknown.fields == [("Data", "0102")]
    truncated = decode_instruction(SYSTEM_PROGRAM, struct.pack("<I", 2) + b"\x01")
    assert truncated.error is not None and truncated.fields == [("Data", "0200000001")]


def test_v0_roles_with_two_tables_a_readonly_signer_and_a_long_account_list():
    static_keys = [bytes([index % 250 + 1]) * 32 for index in range(130)]
    header = bytes([2, 1, 1]) + compact(130) + b"".join(static_keys) + BLOCKHASH + compact(0)
    table_a = TABLE + compact(1) + bytes([1]) + compact(1) + bytes([2])
    table_b = bytes([8] * 32) + compact(2) + bytes([3, 4]) + compact(1) + bytes([5])
    message = parse_message(bytes([0x80]) + header + compact(2) + table_a + table_b)
    assert [(a.signer, a.writable) for a in message.accounts[:3]] == [(True, True), (True, False), (False, True)]
    assert (message.accounts[129].signer, message.accounts[129].writable) == (False, False)
    loaded = message.accounts[130:]
    assert [(a.lookup_entry, a.writable) for a in loaded] == [(1, True), (3, True), (4, True), (2, False), (5, False)]


def test_v1_all_config_values():
    mask = 0x03 | 0x04 | 0x08 | 0x10
    header = bytes([1, 0, 0]) + struct.pack("<I", mask) + BLOCKHASH + bytes([0, 1]) + SENDER
    values = struct.pack("<QIII", 7, 8, 9, 10)
    message = parse_message(bytes([0x81]) + header + values)
    assert message.config is not None
    assert (message.config.priority_fee_lamports, message.config.compute_unit_limit) == (7, 8)
    assert (message.config.loaded_accounts_data_size_limit, message.config.heap_size) == (9, 10)


def test_off_chain_message_needs_a_signer():
    message = b"\xffsolana offchain" + bytes([1, 0]) + b"text"
    with pytest.raises(MessageError, match="no signer"):
        parse_offchain_message(message)


@pytest.mark.parametrize("program, data, name, fields", [
    (COMPUTE_BUDGET_PROGRAM, bytes([3]) + struct.pack("<Q", 50), "SetComputeUnitPrice",
     [("Micro-lamports per compute unit", "50")]),
    (SYSTEM_PROGRAM, struct.pack("<IQ", 5, 1_000_000_000), "WithdrawNonceAccount",
     [("Amount", "1000000000 lamports (1.000000000 SOL)")]),
    (SPL_TOKEN_PROGRAM, bytes([6, 2, 1]) + bytes([4] * 32), "SetAuthority",
     [("Authority type", "2 (AccountOwner)"), ("New authority", base58_encode(bytes([4] * 32)))]),
    (SPL_TOKEN_PROGRAM, bytes([0, 9]) + bytes([4] * 32) + bytes([0]), "InitializeMint",
     [("Decimals", "9"), ("Mint authority", base58_encode(bytes([4] * 32))), ("Freeze authority", "(none)")]),
    (TOKEN_2022_PROGRAM, bytes([26, 1]) + struct.pack("<QBQ", 100, 6, 3), "TransferCheckedWithFee",
     [("Amount", "100 (raw token units)"), ("Decimals", "6"), ("Fee", "3 (raw token units)")]),
    (MEMO_PROGRAM, b"hello\n\x1b[31m", "Memo", [("Text", repr("hello\n\x1b[31m"))]),
])
def test_instruction_decoding(program, data, name, fields):
    decoded = decode_instruction(program, data)
    assert (decoded.instruction_name, decoded.fields, decoded.error) == (name, fields, None)


def test_transfer_fee_extension_other_instructions_and_legacy_token_program():
    other = decode_instruction(TOKEN_2022_PROGRAM, bytes([26, 5, 1, 2]))
    assert other.instruction_name == "TransferFeeExtension 5 (not decoded)" and other.account_labels == []
    legacy = decode_instruction(SPL_TOKEN_PROGRAM, bytes([26, 1]) + struct.pack("<QBQ", 100, 6, 3))
    assert legacy.instruction_name == "Instruction 26 (not decoded)"


def test_seed_is_escaped():
    seed = "a\n\x1b[31mred".encode()
    data = struct.pack("<I", 9) + bytes([4] * 32) + struct.pack("<Q", len(seed)) + seed + struct.pack("<Q", 5)
    data += bytes([4] * 32)
    decoded = decode_instruction(SYSTEM_PROGRAM, data)
    assert decoded.fields[1] == ("Seed", repr("a\n\x1b[31mred"))


def test_tlv_value_kinds_follow_the_spec():
    enum_id = bytes([0x21, 3]) + b"abc"
    assert format_tlv(enum_id, ENUM_VARIANT_TAGS, 0) == ["ENUM_ID: 'abc'"]
    state = bytes([0x01, 1, 0x15, 0x12, 4]) + struct.pack(">I", 42)
    assert format_tlv(state, TOKEN_ACCOUNT_STATE_TAGS, 0) == [
        "STRUCT_TYPE: 0x15 (TOKEN_ACCOUNT_STATE)", "CHALLENGE: 0x0000002a"]
    additional_data = bytes([0x81, 0x85, 1, 0])
    assert format_tlv(additional_data, TRANSACTION_CHECK_TAGS, 0) == ["ADDITIONAL_DATA: 00"]


def test_an_empty_enum_value_is_not_the_first_variant():
    from dale.tlv import format_value
    enums = {"kind": {0: "FIRST"}}
    assert format_value("kind", b"", enums) == "(empty)"
    assert format_value("kind", b"\x00", enums) == "0x00 (FIRST)"
