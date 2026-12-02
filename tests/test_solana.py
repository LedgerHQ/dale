"""Decoding of Solana APDUs built in the test, and the choice of the APDUs that are decoded as Solana ones."""

import struct

from dale.logger import process_text
from dale.utils import base58_encode

HARDENED = 0x80000000
PATH = bytes([4]) + b"".join(struct.pack(">I", index) for index in (44 | HARDENED, 501 | HARDENED, HARDENED, HARDENED))
SIGNERS_AND_PATH = bytes([1]) + PATH
SENDER = bytes([1] * 32)
RECEIVER = bytes([2] * 32)
BLOCKHASH = bytes([9] * 32)
SIGNATURE = bytes(range(64))


def apdu(ins: int, p1: int = 0, p2: int = 0, data: bytes = b"") -> str:
    return (bytes([0xE0, ins, p1, p2, len(data)]) + data).hex()


def run_log(*pairs) -> str:
    lines = []
    for command, response in pairs:
        lines.append(f"=> {command}")
        lines.append(f"<= {response}")
    return process_text("\n".join(lines) + "\n")


def legacy_transfer(lamports: int = 1_500_000_000) -> bytes:
    data = struct.pack("<IQ", 2, lamports)
    instruction = bytes([2, 2, 0, 1, len(data)]) + data
    return bytes([1, 0, 1, 3]) + SENDER + RECEIVER + bytes(32) + BLOCKHASH + bytes([1]) + instruction


def test_sign_transfer_in_one_apdu():
    output = run_log((apdu(0x06, 1, 0, SIGNERS_AND_PATH + legacy_transfer()), SIGNATURE.hex() + "9000"))
    assert "Instruction: 0x06 (SIGN_TRANSACTION)" in output
    assert "Derivation path: 44'/501'/0'/0'" in output
    assert "Message version: legacy" in output
    assert "Instruction 0: System - Transfer" in output
    assert "Amount: 1500000000 lamports (1.500000000 SOL)" in output
    assert f"From: {base58_encode(SENDER)} (account 0)" in output
    assert f"To: {base58_encode(RECEIVER)} (account 1)" in output
    assert f"0: {base58_encode(SENDER)} [signer, writable]" in output
    assert f"Signature: {base58_encode(SIGNATURE)}" in output


def test_sign_chunked_payload_is_decoded_on_the_last_chunk():
    message = legacy_transfer()
    chunks = [(0x06, 1, 0x02, SIGNERS_AND_PATH), (0x06, 1, 0x03, message[:40]), (0x06, 1, 0x01, message[40:])]
    answers = ["9000", "9000", SIGNATURE.hex() + "9000"]
    output = run_log(*[(apdu(*chunk), answer) for chunk, answer in zip(chunks, answers)])
    assert output.count("more APDUs follow") == 2
    assert output.count("Signature:") == 1
    assert "Chunk: 3, last one, payload assembled" in output
    assert output.count("Instruction 0: System - Transfer") == 1


def test_orphan_continuation_is_not_taken_without_a_payload_in_progress():
    output = run_log((apdu(0x06, 1, 0x01, b"\x00" * 10), "9000"))
    assert "SOLANA APDU" not in output


def test_get_pubkey_and_app_configuration():
    key = bytes([5] * 32)
    output = run_log((apdu(0x05, 0, 0, PATH), key.hex() + "9000"),
                     (apdu(0x04), "0001010a02" + "0101" + "9000"))
    assert f"Public key: {base58_encode(key)}" in output
    assert "Derivation path: 44'/501'/0'/0'" in output
    assert "Major version: 1" in output and "Minor version: 10" in output
    assert "Transaction check opt-in: 1" in output and "Transaction check enabled: 1" in output


def test_status_words_and_swap_error_with_text():
    output = run_log((apdu(0x06, 1, 0, SIGNERS_AND_PATH + legacy_transfer()), "6985"),
                     (apdu(0x08, 1, 0, SIGNERS_AND_PATH + legacy_transfer()), "6a85"))
    assert "ERROR (0x6985 (USER_REFUSAL))" in output
    assert "ERROR (0x6a85 (UNSUPPORTED_MESSAGE_VERSION))" in output


def test_swap_error_with_text():
    output = run_log((apdu(0x06, 1, 0, SIGNERS_AND_PATH + legacy_transfer()), "0013" + b"why".hex() + "6f00"))
    assert "ERROR (0x6f00 (SUMMARY_FINALIZE_FAILED))" in output
    assert "Swap application error code: 0x13 (BLIND_SIGNING_REFUSED)" in output
    assert "Swap error text: 'why'" in output


def test_offchain_message():
    domain = b"\xffsolana offchain"
    message = domain + bytes([1, 1]) + SENDER + b"hello"
    output = run_log((apdu(0x07, 1, 0, SIGNERS_AND_PATH + message), SIGNATURE.hex() + "9000"))
    assert "Off-chain message version: 1" in output
    assert "Text: 'hello'" in output


def test_trusted_name_descriptor_and_challenge():
    descriptor = bytes([0x01, 1, 0x03, 0x20, 4]) + b"Name" + bytes([0x22, 3]) + b"abc"
    output = run_log((apdu(0x20), "0000002a" + "9000"), (apdu(0x21, 0, 0, descriptor), "9000"))
    assert "Challenge: 0x0000002a" in output
    assert "STRUCTURE_TYPE: 0x03 (TRUSTED_NAME)" in output
    assert "TRUSTED_NAME: 'Name'" in output


def test_malformed_message_prints_what_was_decoded_and_the_raw_hex():
    output = run_log((apdu(0x06, 1, 0, SIGNERS_AND_PATH + legacy_transfer()[:-5]), "6a80"))
    assert "Message error:" in output
    assert "Raw message:" in output
    assert "Accounts (3):" in output


def test_unknown_program_is_printed_with_its_raw_data():
    instruction = bytes([2, 1, 0, 2, 0xAB, 0xCD])
    message = bytes([1, 0, 1, 2]) + SENDER + RECEIVER + BLOCKHASH + bytes([1]) + instruction
    output = run_log((apdu(0x08, 1, 0, SIGNERS_AND_PATH + message), "9000"))
    assert "Unknown program - not decoded" in output
    assert "Data: abcd" in output


def test_apdus_of_other_applications_stay_raw():
    coin_application = apdu(0x04, 0, 0, b"\x05" + PATH + b"\xe0")
    descriptors = [apdu(0x22, 1, 0, b"\xaa" * 5), apdu(0x26, 1, 0, b"\x11\x22\x33"), apdu(0x24, 0, 0, b"\x01\x02")]
    output = run_log(*[(command, "9000") for command in [coin_application] + descriptors])
    assert "SOLANA APDU" not in output


def test_chunked_descriptor_is_decoded_on_the_last_chunk():
    descriptor = bytes([0x01, 1, 0x03, 0x20, 4]) + b"Name" + bytes([0x22, 3]) + b"abc"
    output = run_log((apdu(0x21, 0, 0x02, descriptor[:6]), "9000"), (apdu(0x21, 0, 0x01, descriptor[6:]), "9000"))
    assert "Chunk: 1, more APDUs follow" in output
    assert "Chunk: 2, last one, payload assembled" in output
    assert "TRUSTED_NAME: 'Name'" in output


def test_a_rejected_chunk_ends_the_payload_in_progress():
    output = run_log((apdu(0x06, 1, 0x02, SIGNERS_AND_PATH), "6a80"), (apdu(0x06, 1, 0x01, legacy_transfer()), "9000"))
    assert "SOLANA APDU" in output
    assert output.count("SOLANA APDU") == 1
    assert "payload assembled" not in output


def test_descriptor_is_recognized_whatever_the_order_of_its_tags():
    version_first = bytes([0x02, 1, 2, 0x01, 1, 0x03, 0x20, 4]) + b"Name" + bytes([0x22, 3]) + b"abc"
    output = run_log((apdu(0x29, 0, 0, version_first), "9000"))
    assert "Instruction: 0x29 (PROVIDE_TRUSTED_NAME)" in output
    assert "TRUSTED_NAME: 'Name'" in output


def test_substructure_is_recognized_by_its_type_repeated_in_the_tlv():
    substructure = bytes([0x00, 0x00, 1, 1, 0x01, 1, 0x00])
    output = run_log((apdu(0x25, 0, 0, substructure), "9000"), (apdu(0x25, 0, 0, bytes([0x00, 0x00, 1, 1])), "9000"))
    assert output.count("SOLANA APDU") == 1
    assert "Substructure type: 0x00 (DISPLAY_FIELD)" in output


def test_ata_flag_and_transaction_check_opt_in():
    last_chunk = apdu(0x06, 1, 0x01 | 0x08, legacy_transfer())
    output = run_log((apdu(0x06, 1, 0x02, SIGNERS_AND_PATH), "9000"), (last_chunk, SIGNATURE.hex() + "9000"),
                     (apdu(0x23, 1, 0, b"\x00"), "01" + "9000"))
    assert "P2_EXTEND & P2_IS_ATA_OR_TOKEN_ACCOUNT" in output
    assert "P1: 0x01 (OPT_IN_REQUEST)" in output
    assert "Transaction check enabled: 1" in output


def test_response_with_a_wrong_data_length_prints_the_raw_data():
    output = run_log((apdu(0x05, 0, 0, PATH), "9000"), (apdu(0x20), "0102" + "9000"))
    assert output.count("Unexpected data length") == 2
    assert "0 instead of 32" in output and "2 instead of 4" in output


def test_a_solana_apdu_taken_in_an_exchange_chain_does_not_end_the_chain():
    output = run_log(("e003000300", "00" * 32 + "9000"), (apdu(0x20), "0000002a" + "9000"), ("e00f000300", "9000"))
    assert "Challenge: 0x0000002a" in output
    assert "Instruction: 0x0f (PROMPT_UI_DISPLAY) - Rate" in output


def test_offchain_message_error_keeps_the_decoded_start():
    domain = b"\xffsolana offchain"
    message = domain + bytes([0]) + bytes(32) + bytes([0, 1]) + SENDER + struct.pack("<H", 9) + b"abc"
    output = run_log((apdu(0x07, 1, 0, SIGNERS_AND_PATH + message), "6a81"))
    assert "Signer: " + base58_encode(SENDER) in output
    assert "Message error: declared message length 9, actual 3" in output
    output = run_log((apdu(0x07, 1, 0, SIGNERS_AND_PATH + b"not an offchain message"), "6a81"))
    assert "Off-chain message version" not in output
    assert "Message error: wrong signing domain" in output


def test_message_with_an_unsupported_version_does_not_print_a_fake_message():
    output = run_log((apdu(0x06, 1, 0, SIGNERS_AND_PATH + bytes([0x82]) + legacy_transfer()), "6a85"))
    assert "Message error: unsupported version byte 0x82" in output
    assert "Required signatures" not in output


def test_state_does_not_leak_between_runs():
    first = apdu(0x06, 1, 0x02, SIGNERS_AND_PATH)
    process_text(f"=> {first}\n<= 9000\n")
    output = process_text(f"=> {apdu(0x06, 1, 0x01, b'xx')}\n<= 9000\n")
    assert "SOLANA APDU" not in output
