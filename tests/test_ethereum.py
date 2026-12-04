"""Decoding of Ethereum APDUs built in the test, and the choice of the APDUs that are decoded as Ethereum ones."""

import struct

from dale.logger import process_text
from test_ethereum_parsers import KEY, OTHER, eip1559_payload, legacy_payload, rlp

HARDENED = 0x80000000
ETH_INDEXES = (44 | HARDENED, 60 | HARDENED, HARDENED, 0, 0)
PATH = bytes([5]) + b"".join(struct.pack(">I", index) for index in ETH_INDEXES)
SOLANA_PATH = bytes([4]) + b"".join(struct.pack(">I", index) for index in (44 | HARDENED, 501 | HARDENED, HARDENED, 0))
SIGNATURE = bytes([0x1C]) + bytes([0x11] * 32) + bytes([0x22] * 32)
DER_SIGNATURE = bytes([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02])
OPEN_ETHEREUM = "=> e0d8000008457468657265756d"


def apdu(ins: int, p1: int = 0, p2: int = 0, data: bytes = b"") -> str:
    return (bytes([0xE0, ins, p1, p2, len(data)]) + data).hex()


def run_log(*pairs, apps=("ethereum",)) -> str:
    lines = []
    for command, response in pairs:
        lines.append(f"=> {command}")
        lines.append(f"<= {response}")
    return process_text("\n".join(lines) + "\n", apps=apps)


def field(tag: int, value: bytes) -> bytes:
    """A TLV field, with the DER style tag and length"""
    def number(n: int) -> bytes:
        return bytes([n]) if n < 0x80 else bytes([0x81, n])
    return number(tag) + number(len(value)) + value


def fields(*items: bytes) -> bytes:
    return b"".join(items)


def tlv_payload(*fields: bytes) -> bytes:
    body = b"".join(fields)
    return struct.pack(">H", len(body)) + body


def test_get_public_key_and_its_response():
    chain_id = struct.pack(">Q", 137)
    response = bytes([65]) + bytes([4] * 65) + bytes([40]) + b"ab" * 20 + bytes([7] * 32) + bytes.fromhex("9000")
    output = run_log((apdu(0x02, 1, 1, PATH + chain_id), response.hex()))
    assert "Instruction: 0x02 (GET_PUBLIC_KEY)" in output
    assert "P1: 0x01 (DISPLAY_AND_CONFIRM) - P2: 0x01 (RETURN_CHAIN_CODE)" in output
    assert "Derivation path: 44'/60'/0'/0/0" in output
    assert "Chain ID: 137" in output
    assert "Address: 0x" + "ab" * 20 in output
    assert "Chain code: " + "07" * 32 in output


def test_get_public_key_of_another_coin_is_not_decoded():
    output = run_log((apdu(0x02, 0, 0, SOLANA_PATH), "9000"))
    assert "ETHEREUM APDU" not in output


def test_get_app_configuration():
    output = run_log((apdu(0x06), "13010203" + "9000"))
    assert "Instruction: 0x06 (GET_APP_CONFIGURATION)" in output
    assert "Flags: 0x13 (DATA_ALLOWED & EXTERNAL_TOKEN_NEEDED & TX_CHECKS_ENABLE)" in output
    assert "Version: 1.2.3" in output


def test_get_app_configuration_with_an_unexpected_length():
    output = run_log((apdu(0x06), "1301" + "9000"))
    assert "Unexpected data length: 2 instead of 4" in output


def test_get_challenge():
    output = run_log((apdu(0x20), "0000002a" + "9000"))
    assert "Instruction: 0x20 (GET_CHALLENGE)" in output
    assert "Challenge: 0x0000002a" in output


def test_sign_in_one_apdu():
    output = run_log((apdu(0x04, 0, 0, PATH + legacy_payload(chain_id=1)), SIGNATURE.hex() + "9000"))
    assert "Instruction: 0x04 (SIGN) - P1: 0x00 (FIRST_CHUNK) - P2: 0x00 (BASIC)" in output
    assert "Derivation path: 44'/60'/0'/0/0" in output
    assert "Transaction type: Legacy (0x00)" in output
    assert "Chain ID: 1" in output
    assert "Gas price: 20000000000 wei (20 gwei)" in output
    assert "To: 0x" + "aa" * 20 in output
    assert "Value: 1000000000000000000 wei (1 of the native currency)" in output
    assert "Data: (none)" in output
    assert "V: 0x1c" in output
    assert "R: " + "11" * 32 in output
    assert "S: " + "22" * 32 in output
    assert "Chunk" not in output


def test_sign_chunked_payload_is_decoded_on_the_last_chunk():
    calldata = bytes.fromhex("a9059cbb") + bytes(64)
    payload = PATH + eip1559_payload(access_list=[[OTHER, [KEY]]], data=calldata)
    chunks = [payload[:60], payload[60:120], payload[120:]]
    pairs = [(apdu(0x04, 0, 0, chunks[0]), "9000"), (apdu(0x04, 0x80, 0, chunks[1]), "9000"),
             (apdu(0x04, 0x80, 0, chunks[2]), SIGNATURE.hex() + "9000")]
    output = run_log(*pairs)
    assert output.count("more APDUs follow") == 2
    assert "Chunk: 3, last one, payload assembled" in output
    assert output.count("Transaction type: EIP-1559 (dynamic fee) (0x02)") == 1
    assert "Selector: 0xa9059cbb" in output
    assert "Storage key: 0x" + "cc" * 32 in output
    assert output.count("V: 0x1c") == 1
    assert "P1: 0x80 (NEXT_CHUNK)" in output


def test_sign_store_mode_and_start_flow():
    output = run_log((apdu(0x04, 0, 1, PATH + legacy_payload()), "9000"), (apdu(0x04, 0, 2), SIGNATURE.hex() + "9000"))
    assert "P2: 0x01 (STORE_ONLY)" in output
    assert "P2: 0x02 (START_FLOW)" in output
    assert output.count("Transaction type: Legacy") == 1


def test_sign_malformed_transaction_keeps_the_decoded_start():
    broken = PATH + eip1559_payload(to=b"\x01\x02\x03")
    output = run_log((apdu(0x04, 0, 0, broken), "6a80"))
    assert "Transaction error: to is 3 bytes, expected 0 or 20" in output
    assert "Nonce: 7" in output
    assert "Raw transaction: 02" in output
    assert "ERROR (0x6a80 (INCORRECT_DATA))" in output


def test_sign_unsupported_transaction_type():
    output = run_log((apdu(0x04, 0, 0, PATH + b"\x03" + rlp([1])), "6501"))
    assert "Transaction error: unsupported transaction type 0x03" in output
    assert "ERROR (0x6501 (MEMORY_WRITE_ERROR))" in output


def test_orphan_continuation_is_not_taken_without_a_payload_in_progress():
    output = run_log((apdu(0x04, 0x80, 0, b"\x00" * 10), "9000"))
    assert "ETHEREUM APDU" not in output


def test_a_rejected_chunk_ends_the_payload_in_progress():
    payload = PATH + legacy_payload()
    output = run_log((apdu(0x04, 0, 0, payload[:30]), "6985"), (apdu(0x04, 0x80, 0, payload[30:]), "9000"))
    assert output.count("ETHEREUM APDU") == 1
    assert "payload assembled" not in output


def test_the_payload_in_progress_does_not_leak_between_runs():
    payload = PATH + legacy_payload()
    run_log((apdu(0x04, 0, 0, payload[:30]), "9000"))
    output = run_log((apdu(0x04, 0x80, 0, payload[30:]), "9000"))
    assert "ETHEREUM APDU" not in output


def test_personal_message_in_two_chunks():
    message = b"Hello Ledger"
    first = PATH + struct.pack(">I", len(message)) + message[:5]
    output = run_log((apdu(0x08, 0, 0, first), "9000"), (apdu(0x08, 0x80, 0, message[5:]), SIGNATURE.hex() + "9000"))
    assert "Instruction: 0x08 (SIGN_PERSONAL_MESSAGE)" in output
    assert "Chunk: 2, last one, payload assembled" in output
    assert "Message length: 12" in output
    assert "Message: 'Hello Ledger'" in output
    assert "V: 0x1c" in output


def test_personal_message_with_binary_content_is_shown_as_hex():
    message = bytes([0, 1, 2, 255])
    output = run_log((apdu(0x08, 0, 0, PATH + struct.pack(">I", 4) + message), "9000"))
    assert "Message: 000102ff" in output


def test_erc20_information_legacy():
    data = bytes([4]) + b"USDT" + bytes([0xAA] * 20) + struct.pack(">II", 6, 1) + DER_SIGNATURE
    output = run_log((apdu(0x0A, 0, 0, data), "00" + "9000"))
    assert "Instruction: 0x0a (PROVIDE_ERC20_TOKEN_INFORMATION) - P1: 0x00 (LEGACY_STRUCTURE)" in output
    assert "Ticker: 'USDT'" in output
    assert "Decimals: 6" in output
    assert "Chain ID: 1" in output
    assert "Asset index: 0" in output


def test_erc20_information_as_a_tlv_descriptor_in_two_chunks():
    tuid = field(0x22, bytes([0xAA] * 20)) + field(0x23, b"\x01")
    body = tlv_payload(field(0x01, b"\x90"), field(0x02, b"\x01"), field(0x03, struct.pack(">I", 60)),
                       field(0x04, b"Ethereum"), field(0x05, b"USDT"), field(0x06, b"\x06"), field(0x07, tuid),
                       field(0x08, DER_SIGNATURE))
    output = run_log((apdu(0x0A, 1, 1, body[:40]), "9000"), (apdu(0x0A, 1, 0, body[40:]), "00" + "9000"))
    assert "Chunk: 2, last one, payload assembled" in output
    assert "STRUCTURE_TYPE: 0x90 (DYNAMIC_TOKEN)" in output
    assert "TICKER: 'USDT'" in output
    assert "TUID:" in output
    assert "ADDRESS: 0x" + "aa" * 20 in output


def test_nft_information():
    name = b"Collection"
    data = bytes([1, 1, len(name)]) + name + bytes([0xBB] * 20) + struct.pack(">Q", 1)
    data += bytes([1, 1, len(DER_SIGNATURE)]) + DER_SIGNATURE
    output = run_log((apdu(0x14, 0, 0, data), "00" + "9000"))
    assert "Collection name: 'Collection'" in output
    assert "Address: 0x" + "bb" * 20 in output
    assert "Asset index: 0" in output


def test_set_plugin_and_external_plugin():
    name = b"Uniswap"
    plugin = bytes([1, 1, len(name)]) + name + bytes([0xBB] * 20) + bytes.fromhex("38ed1739") + struct.pack(">Q", 1)
    plugin += bytes([2, 1, len(DER_SIGNATURE)]) + DER_SIGNATURE
    external = bytes([len(name)]) + name + bytes([0xBB] * 20) + bytes.fromhex("38ed1739") + DER_SIGNATURE
    output = run_log((apdu(0x16, 0, 0, plugin), "9000"), (apdu(0x12, 0, 0, external), "9000"))
    assert "Plugin name: 'Uniswap'" in output
    assert output.count("Selector: 0x38ed1739") == 2
    assert "Key ID: 2" in output
    assert "Contract address: 0x" + "bb" * 20 in output


ETH2_PATH = bytes([4]) + b"".join(struct.pack(">I", index) for index in (12381, 3600, 0, 0))


def test_eth2_commands():
    output = run_log((apdu(0x0E, 0, 0, ETH2_PATH), "11" * 48 + "9000"),
                     (apdu(0x10, 0, 0, struct.pack(">I", 3)), "9000"))
    assert "Derivation path: 12381/3600/0/0" in output
    assert "Public key: " + "11" * 48 in output
    assert "Withdrawal index: 3" in output


def test_eth2_public_key_is_not_taken_with_a_hardened_path_or_another_p2():
    hardened = bytes([4]) + b"".join(struct.pack(">I", index | HARDENED) for index in (12381, 3600, 0, 0))
    assert "ETHEREUM APDU" not in run_log((apdu(0x0E, 0, 0, hardened), "9000"))
    assert "ETHEREUM APDU" not in run_log((apdu(0x0E, 0, 1, ETH2_PATH), "9000"))


def test_privacy_operation():
    output = run_log((apdu(0x18, 1, 1, PATH + bytes([7] * 32)), "22" * 32 + "9000"))
    assert "P2: 0x01 (SHARED_SECRET)" in output
    assert "Peer public key: " + "07" * 32 in output
    assert "Key: " + "22" * 32 in output


def test_eip712_v0_and_v1_sign():
    v0 = apdu(0x0C, 0, 0, PATH + bytes([1] * 32) + bytes([2] * 32))
    v1 = apdu(0x0C, 0, 1, PATH)
    output = run_log((v0, SIGNATURE.hex() + "9000"), (v1, SIGNATURE.hex() + "9000"))
    assert "P2: 0x00 (V0)" in output
    assert "Domain hash: " + "01" * 32 in output
    assert "Message hash: " + "02" * 32 in output
    assert "P2: 0x01 (V1)" in output
    assert output.count("V: 0x1c") == 2


def test_eip712_v2_sign_has_no_data():
    output = run_log((apdu(0x0C, 0, 2), SIGNATURE.hex() + "9000"))
    assert "P2: 0x02 (V2)" in output
    assert "V: 0x1c" in output


def test_eip712_v1_definition_and_implementation():
    uint256 = bytes([0x40 | 0x02, 32, 5]) + b"value"
    custom_array = bytes([0x80, 6]) + b"Person" + bytes([1, 0, 4]) + b"list"
    fixed_bytes = bytes([0x40 | 0x06, 4, 4]) + b"data"
    pairs = [(apdu(0x1A, 0, 0x00, b"Mail"), "9000"), (apdu(0x1A, 0, 0xFF, uint256), "9000"),
             (apdu(0x1A, 0, 0xFF, custom_array), "9000"), (apdu(0x1A, 0, 0xFF, fixed_bytes), "9000"),
             (apdu(0x1C, 0, 0x00, b"Mail"), "9000"), (apdu(0x1C, 0, 0x0F, bytes([2])), "9000"),
             (apdu(0x1C, 0, 0xFF, struct.pack(">H", 5) + b"hello"), "9000")]
    output = run_log(*pairs)
    assert "Struct name: 'Mail'" in output
    assert "Field: uint256 value" in output
    assert "Field: Person[] list" in output
    assert "Field: bytes4 data" in output
    assert "Array size: 2" in output
    assert "Value: 68656c6c6f" in output
    assert "Value as text: 'hello'" in output


def test_eip712_v1_value_in_two_pieces():
    value = bytes(range(1, 11))
    whole = struct.pack(">H", len(value)) + value
    pairs = [(apdu(0x1A, 0, 0x00, b"Mail"), "9000"), (apdu(0x1C, 1, 0xFF, whole[:4]), "9000"),
             (apdu(0x1C, 0, 0xFF, whole[4:]), "9000")]
    output = run_log(*pairs)
    assert "Chunk: 1, more APDUs follow" in output
    assert "Chunk: 2, last one, payload assembled" in output
    assert "Value: " + value.hex() in output
    assert "P1: 0x01 (PARTIAL) - P2: 0xff (FIELD)" in output
    assert "P1: 0x00 (COMPLETE) - P2: 0xff (FIELD)" in output


def test_eip712_v1_implementation_without_a_definition_is_not_decoded():
    output = run_log((apdu(0x1C, 0, 0x00, b"Mail"), "9000"))
    assert "ETHEREUM APDU" not in output


def test_eip712_v1_filtering():
    message_info = bytes([4]) + b"Mail" + bytes([2, len(DER_SIGNATURE)]) + DER_SIGNATURE
    pairs = [(apdu(0x1A, 0, 0x00, b"Mail"), "9000"), (apdu(0x1E, 0, 0x00), "9000"),
             (apdu(0x1E, 0, 0x0F, message_info), "9000"), (apdu(0x1E, 0, 0xFF, b"\x05Value\x00"), "9000")]
    output = run_log(*pairs)
    assert "P2: 0x00 (ACTIVATE)" in output
    assert "P2: 0x0f (MESSAGE_INFO)" in output
    assert "Display name: 'Mail'" in output
    assert "Filters count: 2" in output
    assert "P2: 0xff (RAW_FIELD)" in output


def test_trusted_name_in_two_chunks():
    body = tlv_payload(field(0x01, b"\x03"), field(0x02, b"\x02"), field(0x12, struct.pack(">I", 42)),
                       field(0x20, b"ledger.eth"), field(0x21, b"\x3c"), field(0x22, bytes([0xAA] * 20)),
                       field(0x23, b"\x01"), field(0x70, b"\x01"), field(0x71, b"\x07"), field(0x15, DER_SIGNATURE))
    output = run_log((apdu(0x22, 1, 0, body[:50]), "9000"), (apdu(0x22, 0, 0, body[50:]), "9000"))
    assert "Instruction: 0x22 (PROVIDE_TRUSTED_NAME) - P1: 0x01 (FIRST_CHUNK)" in output
    assert "Chunk: 2, last one, payload assembled" in output
    assert "STRUCTURE_TYPE: 0x03 (TRUSTED_NAME)" in output
    assert "CHALLENGE: 0x0000002a" in output
    assert "TRUSTED_NAME: 'ledger.eth'" in output
    assert "ADDRESS: 0x" + "aa" * 20 in output
    assert "TRUSTED_NAME_TYPE: 0x01 (ACCOUNT)" in output
    assert "TRUSTED_NAME_SOURCE: 0x07 (MULTISIG_ADDRESS_BOOK)" in output


def test_trusted_name_with_an_unknown_tag_shows_it_as_hex():
    body = tlv_payload(field(0x01, b"\x03"), field(0x5A, b"\x12\x34"))
    output = run_log((apdu(0x22, 1, 0, body), "9000"))
    assert "tag 0x5a: 1234" in output


def test_truncated_tlv_reports_the_error_and_the_raw_payload():
    fields = field(0x01, b"\x03") + bytes([0x20, 9]) + b"abc"
    output = run_log((apdu(0x22, 1, 0, struct.pack(">H", len(fields)) + fields), "6a80"))
    assert "TLV error: tag 0x20 announces 9 bytes, 3 left" in output
    assert "Raw payload: " + fields.hex() in output


def test_descriptors_of_other_applications_are_not_decoded():
    # The structure types of the other descriptors with the same INS are not the ones of the Ethereum application
    descriptors = [apdu(0x22, 1, 0, b"\x00\x05" + b"\xaa" * 5), apdu(0x22, 1, 0, tlv_payload(field(0x01, b"\x09"))),
                   apdu(0x2A, 1, 0, tlv_payload(field(0x01, b"\x03"))), apdu(0x26, 1, 0, b"\x11\x22\x33")]
    output = run_log(*[(command, "9000") for command in descriptors])
    assert "ETHEREUM APDU" not in output


def test_proxy_info_safe_and_gating_descriptors():
    proxy = tlv_payload(field(0x01, b"\x26"), field(0x22, bytes([0xAA] * 20)), field(0x41, bytes.fromhex("12345678")),
                        field(0x42, bytes([0xBB] * 20)), field(0x43, b"\x01"))
    safe = tlv_payload(field(0x01, b"\x27"), field(0x22, bytes([0xAA] * 20)), field(0xA0, b"\x02"),
                       field(0xA2, b"\x01"))
    signer = tlv_payload(field(0x01, b"\x0a"), field(0x22, bytes([0xCC] * 20)))
    gating = tlv_payload(field(0x01, b"\x0d"), field(0x82, b"Careful"), field(0x84, b"\x00"))
    pairs = [(apdu(0x2A, 1, 0, proxy), "9000"), (apdu(0x36, 1, 0, safe), "9000"), (apdu(0x36, 1, 1, signer), "9000"),
             (apdu(0x38, 1, 0, gating), "9000")]
    output = run_log(*pairs)
    assert "SELECTOR: 0x12345678" in output
    assert "DELEGATION_TYPE: 0x01 (ISSUED_FROM_FACTORY)" in output
    assert "P2: 0x00 (SAFE_DESCRIPTOR)" in output
    assert "THRESHOLD: 2" in output
    assert "ROLE: 0x01 (PROPOSER)" in output
    assert "P2: 0x01 (SIGNER_DESCRIPTOR)" in output
    assert "INTRO_MESSAGE: 'Careful'" in output
    assert "TRANSACTION_TYPE: 0x00 (TRANSACTION)" in output


def gcs_field(name: bytes, param_type: int, param: bytes) -> bytes:
    return fields(field(0x00, b"\x01"), field(0x01, name), field(0x02, bytes([param_type])), field(0x03, param),
                  field(0x04, b"\x00"))


# A uint256 at the second static word of the calldata
CALLDATA_AMOUNT = fields(field(0x00, b"\x01"), field(0x01, b"\x01"), field(0x02, b"\x20"),
                         field(0x03, fields(field(0x00, b"\x01"), field(0x01, b"\x00\x01"), field(0x04, b"\x03"))))
TOKEN_AMOUNT_PARAM = fields(field(0x00, b"\x01"), field(0x01, CALLDATA_AMOUNT),
                            field(0x02, fields(field(0x00, b"\x01"), field(0x04, b"\x01"))),
                            field(0x04, bytes([0xFF] * 32)), field(0x05, b"Unlimited"))


def test_generic_clear_signing_operation_and_field():
    info = tlv_payload(field(0x00, b"\x01"), field(0x01, b"\x01"), field(0x02, bytes([0xAA] * 20)),
                       field(0x03, bytes.fromhex("a9059cbb")), field(0x05, b"Send"), field(0xFF, DER_SIGNATURE))
    description = tlv_payload(gcs_field(b"Amount", 0x02, TOKEN_AMOUNT_PARAM))
    output = run_log((apdu(0x26, 1, 0, info), "9000"), (apdu(0x28, 1, 0, description), "9000"))
    assert "OPERATION_TYPE: 'Send'" in output
    assert "CONTRACT_ADDRESS: 0x" + "aa" * 20 in output
    assert "    NAME: 'Amount'" in output
    assert "    PARAM_TYPE: 0x02 (TOKEN_AMOUNT)" in output
    expected = """    PARAM:
        VERSION: 1
        VALUE:
            VERSION: 1
            TYPE_FAMILY: 0x01 (UINT)
            TYPE_SIZE: 32
            PATH:
                VERSION: 1
                TUPLE: 1
                LEAF: 0x03 (STATIC)
        TOKEN:
            VERSION: 1
            CONTAINER_PATH: 0x01 (TO)
        THRESHOLD: """ + str(2 ** 256 - 1) + """
        ABOVE_THRESHOLD_MSG: 'Unlimited'
    VISIBLE: 0x00 (ALWAYS)"""
    assert expected in output


def test_generic_clear_signing_group_holds_fields():
    amount = field(0x00, b"\x01") + field(0x01, CALLDATA_AMOUNT)
    group = field(0x00, b"\x01") + field(0x01, b"\x00") + field(0x02, gcs_field(b"Amount", 0x01, amount))
    output = run_log((apdu(0x28, 1, 0, tlv_payload(gcs_field(b"Transfers", 0x0C, group))), "9000"))
    assert "        ITERATION_TYPE: 0x00 (BUNDLED)" in output
    assert "        FIELD:\n            VERSION: 1\n            NAME: 'Amount'" in output
    assert "                    TYPE_FAMILY: 0x01 (UINT)" in output


def test_generic_clear_signing_path_of_an_eip712_message():
    array_slice = fields(field(0x01, b"\x00"), field(0x02, b"\xff\xff"))
    path = fields(field(0x00, b"\x01"), field(0x01, b"\x02"), field(0x02, array_slice))
    value = fields(field(0x00, b"\x01"), field(0x01, b"\x05"), field(0x03, path))
    param = field(0x00, b"\x01") + field(0x01, value)
    output = run_log((apdu(0x28, 1, 2, tlv_payload(gcs_field(b"To", 0x00, param))), "9000"))
    assert "P2: 0x02 (EIP712_MESSAGE)" in output
    assert "                STRUCT_FIELD: 2" in output
    assert "                ARRAY_SLICE:\n                    START: 0\n                    END: -1" in output


def test_generic_clear_signing_empty_nested_value_is_shown_empty():
    # An array slice without bounds selects the whole array
    path = fields(field(0x00, b"\x01"), field(0x01, b"\x02"), field(0x02, b""))
    value = fields(field(0x00, b"\x01"), field(0x01, b"\x01"), field(0x03, path))
    param = field(0x00, b"\x01") + field(0x01, value)
    output = run_log((apdu(0x28, 1, 2, tlv_payload(gcs_field(b"Ids", 0x00, param))), "9000"))
    assert "                ARRAY_SLICE: (empty)\n" in output


def test_generic_clear_signing_unknown_param_type_is_hex():
    output = run_log((apdu(0x28, 1, 0, tlv_payload(gcs_field(b"Odd", 0x42, b"\x01\x02\x03"))), "9000"))
    assert "    PARAM_TYPE: 0x42 (UNRECOGNIZED)" in output
    assert "    PARAM: 010203" in output


def test_transaction_check_opt_in_and_network_list():
    networks = "02" + struct.pack(">QQ", 1, 137).hex()
    output = run_log((apdu(0x32, 1, 0), "01" + "9000"), (apdu(0x30, 0, 2), networks + "9000"))
    assert "Transaction check enabled: 1" in output
    assert "Networks: 2" in output
    assert "0: 1" in output
    assert "1: 137" in output


AUTHORIZATION_BODY = tlv_payload(field(0x00, b"\x01"), field(0x01, bytes([0xAA] * 20)), field(0x02, b"\x00"),
                                 field(0x03, b"\x05"))


def test_eip7702_authorization():
    output = run_log((apdu(0x34, 1, 0, PATH + AUTHORIZATION_BODY), "00" + "11" * 32 + "22" * 32 + "9000"))
    assert "SIGN_EIP7702_AUTHORIZATION) - P1: 0x01 (FIRST_CHUNK)" in output
    assert "Derivation path: 44'/60'/0'/0/0" in output
    assert "DELEGATE_ADDRESS: 0x" + "aa" * 20 in output
    assert "NONCE: 5" in output
    assert "V: 0x00" in output


def test_eip7702_authorization_in_two_chunks():
    payload = PATH + AUTHORIZATION_BODY
    output = run_log((apdu(0x34, 1, 0, payload[:len(PATH) + 5]), "9000"),
                     (apdu(0x34, 0, 0, payload[len(PATH) + 5:]), "00" + "11" * 32 + "22" * 32 + "9000"))
    assert "Chunk: 1, more APDUs follow" in output
    assert "Chunk: 2, last one, payload assembled" in output
    assert "NONCE: 5" in output


def test_eip7702_authorization_needs_the_derivation_path():
    assert "ETHEREUM APDU" not in run_log((apdu(0x34, 1, 0, AUTHORIZATION_BODY), "9000"))
    assert "ETHEREUM APDU" not in run_log((apdu(0x34, 1, 0, SOLANA_PATH + AUTHORIZATION_BODY), "9000"))


def test_response_data_is_not_decoded_when_the_status_is_an_error():
    output = run_log((apdu(0x20), "6985"))
    assert "ERROR (0x6985 (CONDITIONS_NOT_SATISFIED))" in output
    assert "Challenge" not in output


def test_an_ethereum_apdu_taken_in_an_exchange_chain_does_not_end_the_chain():
    output = run_log(("e003000300", "00" * 32 + "9000"), (apdu(0x20), "0000002a" + "9000"), ("e00f000300", "9000"),
                     apps=("exchange", "ethereum"))
    assert "Challenge: 0x0000002a" in output
    assert "Instruction: 0x0f (PROMPT_UI_DISPLAY) - Rate" in output


def test_solana_apdus_are_not_decoded_as_ethereum():
    solana_sign = apdu(0x06, 1, 0, bytes([1]) + SOLANA_PATH + b"\x00" * 20)
    output = run_log((solana_sign, "9000"), (apdu(0x05, 0, 0, SOLANA_PATH), "9000"), apps=("exchange", "ethereum"))
    assert "ETHEREUM APDU" not in output


def test_open_app_ethereum_gives_the_payload_less_apdus_to_ethereum_in_all_mode():
    # Solana is loaded first in the all mode, and takes a GET_CHALLENGE, unless the device runs Ethereum
    plain = process_text("=> e020000000\n<= 0000002a9000\n")
    assert "SOLANA APDU" in plain
    opened = process_text(OPEN_ETHEREUM + "\n<= 9000\n=> e020000000\n<= 0000002a9000\n")
    assert "ETHEREUM APDU | Instruction: 0x20 (GET_CHALLENGE)" in opened
    assert "SOLANA APDU" not in opened


def eip712_v2_field(name: bytes, field_type: int, *extra: bytes) -> bytes:
    return field(0x02, field(0x00, b"\x01") + field(0x01, name) + field(0x02, bytes([field_type])) + b"".join(extra))


EIP712_V2_SCHEMA = tlv_payload(
    field(0x00, b"\x01"),
    field(0x01, field(0x00, b"\x01") + field(0x01, b"EIP712Domain") + eip712_v2_field(b"name", 0x05)),
    field(0x01, fields(field(0x00, b"\x01"), field(0x01, b"Mail"),
                       eip712_v2_field(b"to", 0x03, field(0x04, b""), field(0x04, struct.pack(">I", 2))),
                       eip712_v2_field(b"amount", 0x02, field(0x03, b"\x20")))))
EIP712_V2_RECIPIENTS = fields(field(0x00, bytes([0xAA] * 20)), field(0x00, bytes([0xBB] * 20)))
EIP712_V2_VALUES = tlv_payload(
    field(0x00, b"\x01"), field(0x01, b"Mail"),
    field(0x02, b"".join(struct.pack(">I", index) for index in ETH_INDEXES)),
    field(0x03, field(0x00, b"Ether Mail")),
    field(0x04, fields(field(0x01, field(0x01, EIP712_V2_RECIPIENTS)), field(0x00, b"\x05"))))


def test_eip712_v2_schema_and_values():
    output = run_log((apdu(0x1A, 1, 2, EIP712_V2_SCHEMA), "9000"), (apdu(0x1C, 1, 2, EIP712_V2_VALUES), "9000"),
                     (apdu(0x0C, 0, 2), SIGNATURE.hex() + "9000"))
    assert "EIP712_STRUCT_DEF) - P1: 0x01 (FIRST_CHUNK) - P2: 0x02 (V2_SCHEMA)" in output
    assert "        NAME: 'EIP712Domain'" in output
    assert "            TYPE: 0x05 (STRING)" in output
    assert "            ARRAY_DIM: dynamic" in output
    assert "            ARRAY_DIM: fixed, 2 elements" in output
    assert "            TYPE_SIZE: 32" in output
    assert "EIP712_STRUCT_IMPL) - P1: 0x01 (FIRST_CHUNK) - P2: 0x02 (V2_VALUES)" in output
    assert "    DERIVATION_PATH: 44'/60'/0'/0/0" in output
    assert "        LEAF: 4574686572204d61696c ('Ether Mail')" in output
    assert "                LEAF: " + "aa" * 20 in output
    assert "        LEAF: 05" in output
    assert "V: 0x1c" in output


def test_eip712_v2_values_in_two_chunks():
    output = run_log((apdu(0x1C, 1, 2, EIP712_V2_VALUES[:10]), "9000"),
                     (apdu(0x1C, 0, 2, EIP712_V2_VALUES[10:]), "9000"))
    assert "Chunk: 2, last one, payload assembled" in output
    assert "    PRIMARY_TYPE: 'Mail'" in output


def test_eip712_v2_needs_its_version_first():
    no_version = tlv_payload(field(0x01, b"Mail"))
    assert "ETHEREUM APDU" not in run_log((apdu(0x1C, 1, 2, no_version), "9000"))


def test_eip712_v2_sequences_nested_too_deep_are_shown_as_hex():
    sequence = field(0x00, b"\x07")
    for _ in range(40):
        sequence = field(0x01, sequence)
    output = run_log((apdu(0x1C, 1, 2, tlv_payload(field(0x00, b"\x01"), field(0x04, sequence))), "9000"))
    assert "Decoding error" not in output
    assert "LEAF: 07" not in output
    assert "        SEQ: " in output


def test_personal_message_with_another_p1_is_not_taken():
    message = b"Hello"
    payload = PATH + struct.pack(">I", len(message)) + message
    assert "ETHEREUM APDU" not in run_log((apdu(0x08, 0x01, 0, payload), "9000"))


def test_chunk_names_of_the_commands_with_a_tlv_mode():
    token = tlv_payload(field(0x01, b"\x90"), field(0x02, b"\x01"))
    output = run_log((apdu(0x0A, 0x01, 0x01, token), "9000"))
    assert "P1: 0x01 (TLV_DESCRIPTOR) - P2: 0x01 (FIRST_CHUNK)" in output
    check = tlv_payload(field(0x01, b"\x09"), field(0x02, b"\x01"))
    output = run_log((apdu(0x32, 0x00, 0x01, check), "9000"))
    assert "P1: 0x00 (DESCRIPTOR) - P2: 0x01 (FIRST_CHUNK)" in output
    network = tlv_payload(field(0x01, b"\x08"), field(0x02, b"\x01"))
    output = run_log((apdu(0x30, 0x01, 0x00, network), "9000"))
    assert "P1: 0x01 (FIRST_CHUNK) - P2: 0x00 (NETWORK_INFO)" in output


def test_safe_account_descriptor_type_must_match_its_p2():
    safe = tlv_payload(field(0x01, b"\x27"), field(0x02, b"\x01"))
    signer = tlv_payload(field(0x01, b"\x0a"), field(0x02, b"\x01"))
    assert "SAFE_DESCRIPTOR" in run_log((apdu(0x36, 1, 0, safe), "9000"))
    assert "SIGNER_DESCRIPTOR" in run_log((apdu(0x36, 1, 1, signer), "9000"))
    assert "ETHEREUM APDU" not in run_log((apdu(0x36, 1, 1, safe), "9000"))
    assert "ETHEREUM APDU" not in run_log((apdu(0x36, 1, 0, signer), "9000"))


def test_status_words_of_the_sdk_are_named():
    assert "ERROR (0x6a00 (PARAMETER_ERROR_NO_INFO))" in run_log((apdu(0x20), "6a00"))


def test_status_word_of_an_internal_overflow_is_named():
    assert "ERROR (0x6807 (EXCEPTION_OVERFLOW))" in run_log((apdu(0x20), "6807"))


def test_trusted_name_signer_fields_and_validity_are_named():
    body = tlv_payload(field(0x01, b"\x03"), field(0x02, b"\x02"), field(0x10, b"\x01\x02\x03"),
                       field(0x13, b"\x00\x09"), field(0x14, b"\x01"), field(0x74, bytes([0xCC] * 19)))
    output = run_log((apdu(0x22, 1, 0, body), "9000"))
    assert "NOT_VALID_AFTER: 1.2.3" in output
    assert "SIGNER_KEY_ID: 0x09 (CAL)" in output
    assert "SIGNER_ALGO: 0x01 (ECDSA_SHA256)" in output
    assert "OWNER: 0x00" + "cc" * 19 in output


def test_transaction_check_risk_is_named():
    body = tlv_payload(field(0x01, b"\x09"), field(0x02, b"\x01"), field(0x80, b"\x02"), field(0x81, b"\x04"))
    output = run_log((apdu(0x32, 0, 1, body), "9000"))
    assert "NORMALIZED_RISK: 0x02 (MALICIOUS)" in output
    assert "NORMALIZED_CATEGORY: 0x04 (LOSING_OPERATION)" in output


def run_filters(*filters) -> str:
    """The filters after a struct definition, which makes the EIP-712 V1 commands Ethereum ones"""
    return run_log((apdu(0x1A, 0, 0x00, b"Mail"), "9000"), *((apdu(0x1E, 0, p2, data), "9000") for p2, data in filters))


FILTER_SIGNATURE = bytes([len(DER_SIGNATURE)]) + DER_SIGNATURE


def test_eip712_v1_filters_with_their_fields():
    output = run_filters((0xFA, bytes([0, 1, 2, 0, 1, 1, 1]) + FILTER_SIGNATURE),
                         (0xF4, bytes([0]) + FILTER_SIGNATURE),
                         (0xFB, b"\x02To" + bytes([2, 0x01, 0x02]) + bytes([1, 0x02]) + FILTER_SIGNATURE),
                         (0xFC, b"\x04Date" + FILTER_SIGNATURE),
                         (0xFD, bytes([3]) + FILTER_SIGNATURE),
                         (0xFE, b"\x06Amount" + bytes([3]) + FILTER_SIGNATURE),
                         (0xFF, b"\x05Value" + FILTER_SIGNATURE))
    assert "Callee filter: 0x02 (VERIFYING_CONTRACT)" in output
    assert "Spender filter: 0x01 (MESSAGE_FIELD)" in output
    assert "Value filter: true" in output
    assert "Chain ID filter: false" in output
    assert "P2: 0xf4 (CALLDATA_SPENDER)\nSend an EIP-712 filter\n    Calldata index: 0" in output
    assert "Name types: 0x01 (ACCOUNT), 0x02 (CONTRACT)" in output
    assert "Name sources: 0x02 (ENS)" in output
    assert "Display name: 'Date'" in output
    assert output.count("Join identifier: 3") == 2
    assert "Display name: 'Value'" in output
    assert output.count("Signature: " + DER_SIGNATURE.hex()) == 7


def test_eip712_v1_filter_with_extra_bytes_is_not_taken():
    output = run_filters((0xFF, b"\x05Value" + FILTER_SIGNATURE + b"\x00"))
    assert "RAW_FIELD" not in output


def test_eip712_v1_field_definition_refuses_an_unknown_array_level():
    # A dynamic array (level 0), then a level kind 2 that does not exist
    definition = bytes([0x80 | 0x03, 2, 0, 2, 1]) + b"\x02to"
    output = run_log((apdu(0x1A, 0, 0x00, b"Mail"), "9000"), (apdu(0x1A, 0, 0xFF, definition), "9000"))
    assert "STRUCT_FIELD" not in output


def test_swap_error_of_a_refused_transaction():
    output = run_log((apdu(0x04, 0, 0, PATH + legacy_payload()), "0001" + "6001"))
    assert "ERROR (0x6001 (MODE_CHECK_FAILED))" in output
    assert "Swap common error code: 0x00" in output
    assert "Swap application error code: 0x01 (CALLDATA_ISSUE)" in output


def test_path_45_is_taken():
    path = bytes([3]) + b"".join(struct.pack(">I", index) for index in (45 | HARDENED, 0, 0))
    output = run_log((apdu(0x02, 0, 0, path), "9000"))
    assert "Derivation path: 45'/0/0" in output


def test_map_ref_key_is_a_value():
    key = fields(field(0x00, b"\x01"), field(0x04, b"\x03"))
    map_ref = fields(field(0x00, b"\x01"), field(0x01, b"\x02"), field(0x02, key), field(0x03, b"\x00"))
    value = fields(field(0x00, b"\x01"), field(0x01, b"\x05"), field(0x06, map_ref))
    param = fields(field(0x00, b"\x01"), field(0x01, value))
    output = run_log((apdu(0x28, 1, 0, tlv_payload(gcs_field(b"To", 0x00, param))), "9000"))
    expected = """            MAP_REF:
                VERSION: 1
                ID: 2
                KEY:
                    VERSION: 1
                    CONTAINER_PATH: 0x03 (CHAIN_ID)
                SOURCE: 0x00 (CAL)"""
    assert expected in output


def test_int16_sign_depends_on_the_length():
    def slice_of(start: bytes) -> bytes:
        path = fields(field(0x00, b"\x01"), field(0x05, fields(field(0x01, start))))
        value = fields(field(0x00, b"\x01"), field(0x03, path))
        return tlv_payload(gcs_field(b"Data", 0x00, fields(field(0x00, b"\x01"), field(0x01, value))))
    output = run_log((apdu(0x28, 1, 0, slice_of(b"\xff")), "9000"), (apdu(0x28, 1, 0, slice_of(b"\xff\xff")), "9000"),
                     (apdu(0x28, 1, 0, slice_of(b"\x00\x00\x01")), "9000"))
    assert "START: 255" in output
    assert "START: -1" in output
    assert "START: 000001 (3 bytes, the application refuses an int16 that is not 1 or 2 bytes)" in output


def test_descriptors_name_only_the_tags_of_their_parser():
    network = tlv_payload(field(0x01, b"\x08"), field(0x12, struct.pack(">I", 42)), field(0x13, b"\x00"))
    proxy = tlv_payload(field(0x01, b"\x26"), field(0x12, struct.pack(">I", 42)), field(0x14, b"\x01"))
    output = run_log((apdu(0x30, 1, 0, network), "9000"), (apdu(0x2A, 1, 0, proxy), "9000"))
    assert "tag 0x12: 0000002a" in output
    assert "CHALLENGE: 0x0000002a" in output
    assert "tag 0x13: 00" in output
    assert "tag 0x14: 01" in output


def test_address_length_is_checked_except_for_the_padded_ones():
    proxy = tlv_payload(field(0x01, b"\x26"), field(0x22, bytes([0xAA] * 19)))
    name = tlv_payload(field(0x01, b"\x03"), field(0x74, bytes([0xBB] * 19)))
    output = run_log((apdu(0x2A, 1, 0, proxy), "9000"), (apdu(0x22, 1, 0, name), "9000"))
    assert "ADDRESS: " + "aa" * 19 + " (19 bytes, the application refuses an address that is not 20 bytes)" in output
    assert "OWNER: 0x00" + "bb" * 19 in output


def test_eip712_v1_state_ends_with_an_error():
    name = b"Mail"
    definition = (apdu(0x1A, 0, 0, name), "9000")
    value = (apdu(0x1C, 0, 0, name), "9000")
    assert "EIP712_STRUCT_IMPL" in run_log(definition, value)
    assert "EIP712_STRUCT_IMPL" not in run_log(definition, (apdu(0x1A, 0, 0, b"Bad"), "6a80"), value)
    # The application does not reset its state for this status word
    assert "EIP712_STRUCT_IMPL" in run_log(definition, (apdu(0x1A, 0, 0, b"Bad"), "911c"), value)


def test_extra_data_that_the_application_ignores_is_shown():
    output = run_log((apdu(0x0E, 0, 0, ETH2_PATH + b"\x01"), "11" * 48 + "9000"),
                     (apdu(0x18, 0, 0, PATH + b"\x02"), "22" * 32 + "9000"),
                     (apdu(0x0C, 0, 0, PATH + bytes(64) + b"\x03"), SIGNATURE.hex() + "9000"),
                     (apdu(0x0C, 5, 1, PATH + b"\x04"), SIGNATURE.hex() + "9000"),
                     (apdu(0x30, 0, 2, b"\x05"), "00" + "9000"))
    for index in range(1, 6):
        assert f"Ignored data: 0{index}" in output
    assert "P1: 0x05 - P2: 0x01 (V1)" in output


def test_eip712_v1_filters_take_extra_data_that_the_application_ignores():
    pairs = [(apdu(0x1A, 0, 0x00, b"Mail"), "9000"), (apdu(0x1E, 0, 0x00, b"\x01"), "9000"),
             (apdu(0x1E, 0, 0x01, b"\x04Mail\x02"), "9000")]
    output = run_log(*pairs)
    assert "Ignored data: 01" in output
    assert "Discarded path: 'Mail'" in output
    assert "Ignored data: 02" in output


def test_parameters_that_the_application_does_not_check():
    plugin = bytes([1, 1, 4]) + b"Test" + bytes([0xAA] * 20) + bytes(4) + bytes(8) + bytes([2, 1, 2]) + b"\x30\x00"
    output = run_log((apdu(0x16, 3, 4, plugin), "9000"), (apdu(0x04, 7, 2), SIGNATURE.hex() + "9000"))
    assert "Instruction: 0x16 (SET_PLUGIN) - P1: 0x03 - P2: 0x04" in output
    assert "Instruction: 0x04 (SIGN) - P1: 0x07 (UNRECOGNIZED) - P2: 0x02 (START_FLOW)" in output


def test_internal_error_codes_are_named():
    output = run_log((apdu(0x06), "6812"))
    assert "ERROR (0x6812 (INTERNAL_ERROR 0x012, remapped by the application))" in output


def test_gating_with_another_p2_is_not_taken():
    gating = tlv_payload(field(0x01, b"\x0d"), field(0x84, b"\x00"))
    assert "PROVIDE_GATING" in run_log((apdu(0x38, 1, 0, gating), "9000"))
    assert "ETHEREUM APDU" not in run_log((apdu(0x38, 1, 5, gating), "6b00"))


def test_a_chunk_of_another_handler_does_not_continue_the_payload():
    body = tlv_payload(gcs_field(b"Amount", 0x00, fields(field(0x00, b"\x01"))))
    output = run_log((apdu(0x28, 1, 0, body[:10]), "9000"), (apdu(0x28, 0, 2, body[10:]), "6a80"))
    assert output.count("ETHEREUM APDU") == 1


def test_a_payload_dropped_by_an_error_is_decoded_as_far_as_it_goes():
    payload = PATH + legacy_payload(chain_id=1)
    output = run_log((apdu(0x04, 0, 0, payload[:30]), "9000"), (apdu(0x04, 0x80, 0, payload[30:40]), "6985"))
    assert "Payload dropped: 2 APDUs, 40 bytes, decoded as far as it goes:" in output
    assert "Transaction error: item at offset 11 announces 20 bytes, 7 left" in output
    assert "Nonce: 9" in output
    # The chain ID is not received yet: it is not absent
    assert "Chain ID" not in output


def test_p1_names_are_shown_where_p1_means_something():
    pairs = [(apdu(0x1A, 0, 0x00, b"Mail"), "9000"), (apdu(0x1E, 1, 0xFF, b"\x05Value\x00"), "9000"),
             (apdu(0x1C, 0xFF, 0xFF, b"\x00\x02\x01"), "9000"), (apdu(0x1C, 0, 0xFF, b"\x02"), "9000")]
    output = run_log(*pairs)
    assert "P1: 0x01 (DISCARDED) - P2: 0xff (RAW_FIELD)" in output
    assert "P1: 0xff (PARTIAL) - P2: 0xff (FIELD)" in output
    assert "P1: 0x00 (COMPLETE) - P2: 0xff (FIELD)" in output


def test_callee_presence_none_is_refused():
    info = bytes([0, 1, 0, 1, 1, 1, 0]) + bytes([len(DER_SIGNATURE)]) + DER_SIGNATURE
    output = run_log((apdu(0x1A, 0, 0x00, b"Mail"), "9000"), (apdu(0x1E, 0, 0xFA, info), "9000"))
    assert "Callee filter: 0x00 (NONE, refused for the callee)" in output
    assert "Spender filter: 0x00 (NONE)" in output


def test_a_legacy_transaction_without_eip155_fields_is_not_replay_protected():
    output = run_log((apdu(0x04, 0, 0, PATH + legacy_payload()), "9000"))
    assert "Chain ID: (none, not replay protected)" in output
    assert "No EIP-155 fields" in output


def test_a_legacy_transaction_cut_before_its_eip155_fields_has_no_chain_id_yet():
    payload = PATH + legacy_payload(chain_id=1)
    # The chain ID and the two empty placeholders are one byte each
    output = run_log((apdu(0x04, 0, 0, payload[:-3]), "6a80"))
    assert f"Payload dropped: 1 APDU, {len(payload) - 3} bytes" in output
    assert "Data: (none)" in output
    assert "Chain ID" not in output


def test_padded_addresses_that_can_be_empty_and_the_others():
    name = tlv_payload(field(0x01, b"\x03"), field(0x74, b""))
    param = fields(field(0x00, b"\x01"), field(0x01, CALLDATA_AMOUNT), field(0x03, b""),
                   field(0x03, bytes([0xAA] * 21)))
    output = run_log((apdu(0x22, 1, 0, name), "9000"),
                     (apdu(0x28, 1, 0, tlv_payload(gcs_field(b"Amount", 0x02, param))), "9000"))
    assert "OWNER: (empty) (0 bytes, the application refuses an address that is not 1 to 20 bytes)" in output
    assert "NATIVE_CURRENCY: 0x" + "00" * 20 + " (empty, the zero address)" in output
    assert "NATIVE_CURRENCY: " + "aa" * 21 + " (21 bytes, longer than an address)" in output


def test_personal_message_with_whitespace_is_shown_as_text_on_one_line():
    message = b"example.com wants you to sign in\n\tNonce: 1\r"
    output = run_log((apdu(0x08, 0, 0, PATH + struct.pack(">I", len(message)) + message), "9000"))
    assert "Message: 'example.com wants you to sign in\\n\\tNonce: 1\\r'" in output


def test_personal_message_with_a_control_character_other_than_whitespace_is_shown_as_hex():
    message = b"a\x00b\n"
    output = run_log((apdu(0x08, 0, 0, PATH + struct.pack(">I", len(message)) + message), "9000"))
    assert "Message: " + message.hex() in output


def test_remapped_internal_errors_above_the_small_numbers_are_named():
    output = run_log((apdu(0x06), "6f85"))
    assert "ERROR (0x6f85 (UNKNOWN, or INTERNAL_ERROR 0x785 remapped by the application))" in output


def test_eip712_calldata_info_flags_are_booleans():
    output = run_log((apdu(0x1A, 0, 0, b"Mail"), "9000"),
                     (apdu(0x1E, 0, 0xFA, bytes([0, 2, 1, 0, 1, 1, 0]) + b"\x00"), "9000"))
    assert "Value filter: true (0x02)" in output
    assert "Chain ID filter: false" in output


def test_sign_with_an_invalid_mode_is_not_taken():
    output = run_log((apdu(0x04, 0, 3, PATH + legacy_payload(chain_id=1)), "6b00"))
    assert "ETHEREUM APDU" not in output


def test_a_sign_chunk_of_another_mode_does_not_continue_the_transaction():
    # The application refuses a next chunk whose P2 is not the mode of the first one
    payload = PATH + legacy_payload(chain_id=1)
    output = run_log((apdu(0x04, 0, 0, payload[:30]), "9000"), (apdu(0x04, 0x80, 1, payload[30:]), "6b00"))
    assert output.count("ETHEREUM APDU") == 1
    assert output.count("Chunk: 2") == 0
    output = run_log((apdu(0x04, 0, 1, payload[:30]), "9000"), (apdu(0x04, 0x80, 1, payload[30:]), "9000"))
    assert "Chunk: 2, last one, payload assembled" in output


def test_eip712_v1_field_value_does_not_continue_a_v2_values_payload():
    body = tlv_payload(field(0x00, b"\x01"), field(0x03, b"x" * 20))
    pairs = ((apdu(0x1C, 1, 0x02, body[:10]), "9000"), (apdu(0x1C, 0, 0xFF, b"\x02"), "6a80"))
    assert run_log(*pairs).count("ETHEREUM APDU") == 1
    # After a V1 struct definition, a V1 field value is an Ethereum APDU
    v1 = ((apdu(0x1A, 0, 0x00, b"Mail"), "9000"),) + pairs
    assert run_log(*v1).count("ETHEREUM APDU") == 3


def test_a_v2_values_chunk_does_not_continue_an_eip712_v1_field_value():
    body = tlv_payload(field(0x00, b"\x01"), field(0x03, b"x" * 20))
    pairs = ((apdu(0x1A, 0, 0x00, b"Mail"), "9000"), (apdu(0x1C, 0xFF, 0xFF, b"\x00\x02"), "9000"),
             (apdu(0x1C, 0, 0x02, body[10:]), "6a80"))
    assert run_log(*pairs).count("ETHEREUM APDU") == 2


def test_privacy_operation_needs_an_ethereum_path():
    assert "PERFORM_PRIVACY_OPERATION" in run_log((apdu(0x18, 0, 0, PATH), "9000"))
    assert "PERFORM_PRIVACY_OPERATION" in run_log((apdu(0x18, 1, 1, PATH + bytes(32)), "9000"))
    assert "ETHEREUM APDU" not in run_log((apdu(0x18, 0, 0, SOLANA_PATH), "9000"))
    assert "ETHEREUM APDU" not in run_log((apdu(0x18, 1, 1, SOLANA_PATH + bytes(32)), "9000"))


def test_a_tlv_chunk_with_a_position_that_the_application_refuses_is_not_a_next_chunk():
    safe = tlv_payload(field(0x01, b"\x27"), field(0x02, b"x" * 30))
    enum = tlv_payload(field(0x00, b"\x01"), field(0x03, b"x" * 30))
    check = tlv_payload(field(0x01, b"\x09"), field(0x02, b"x" * 30))
    for first, bad, response in ((apdu(0x36, 1, 0, safe[:10]), apdu(0x36, 5, 0, safe[10:]), "6b00"),
                                 (apdu(0x24, 1, 0, enum[:10]), apdu(0x24, 5, 0, enum[10:]), "6a86"),
                                 (apdu(0x24, 1, 0, enum[:10]), apdu(0x24, 0, 5, enum[10:]), "6a86"),
                                 (apdu(0x32, 0, 1, check[:10]), apdu(0x32, 0, 5, check[10:]), "6b00")):
        assert run_log((first, "9000"), (bad, response)).count("ETHEREUM APDU") == 1


def test_enum_value_and_map_entry_with_another_p2_are_not_taken():
    body = tlv_payload(field(0x00, b"\x01"))
    for ins in (0x24, 0x3A):
        assert run_log((apdu(ins, 1, 0, body), "9000")).count("ETHEREUM APDU") == 1
        assert "ETHEREUM APDU" not in run_log((apdu(ins, 1, 5, body), "6a86"))
        assert "ETHEREUM APDU" not in run_log((apdu(ins, 5, 0, body), "6a86"))
