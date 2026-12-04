"""Constants of the Ethereum application protocol: INS, P1 and P2 values and names, status words, tag tables."""

from enum import IntEnum
from typing import Dict, Optional, Tuple

from . import tlv

ETHEREUM_CLA = 0xE0
SUCCESS = 0x9000

# The starts of the derivation paths that the application can use (PATH_APP_LOAD_PARAMS): 44'/60', and 45'. 44'/1' is
# for the testnets.
ETHEREUM_PATH_PREFIXES = ((0x8000002C, 0x8000003C), (0x8000002C, 0x80000001), (0x8000002D,))
# Ethereum 2 keys: EIP-2334 paths m/12381/3600/i/0, not hardened
ETH2_PATH_PREFIXES = ((12381, 3600),)

SIGNATURE_SIZE = 65
ETH2_PUBLIC_KEY_SIZE = 48
PRIVACY_KEY_SIZE = 32
CHALLENGE_SIZE = 4
APP_CONFIGURATION_SIZE = 4
CHAIN_CODE_SIZE = 32

# P1 of the commands that send their payload in several APDUs (SIGN, SIGN_PERSONAL_MESSAGE)
P1_FIRST_CHUNK = 0x00
P1_MORE_CHUNKS = 0x80
# P1 and P2 of the TLV commands
P_FIRST_TLV_CHUNK = 0x01
# The sign modes (P2 of SIGN)
SIGN_MODE_BASIC = 0x00
SIGN_MODE_STORE = 0x01
SIGN_MODE_START_FLOW = 0x02
# The EIP-712 versions (P2 of SIGN_EIP_712_MESSAGE)
EIP712_V0 = 0x00
EIP712_V1 = 0x01
EIP712_V2 = 0x02
# P2 of the EIP-712 V1 struct commands
P2_STRUCT_NAME = 0x00
P2_STRUCT_FIELD = 0xFF
P2_ARRAY_SIZE = 0x0F
# P2 of the EIP-712 V1 filtering
P2_FILTERING_ACTIVATE = 0x00
P2_FILTERING_DISCARDED_PATH = 0x01
P2_FILTERING_MESSAGE_INFO = 0x0F
P2_FILTERING_CALLDATA_SPENDER = 0xF4
P2_FILTERING_CALLDATA_AMOUNT = 0xF5
P2_FILTERING_CALLDATA_SELECTOR = 0xF6
P2_FILTERING_CALLDATA_CHAIN_ID = 0xF7
P2_FILTERING_CALLDATA_CALLEE = 0xF8
P2_FILTERING_CALLDATA_VALUE = 0xF9
P2_FILTERING_CALLDATA_INFO = 0xFA
P2_FILTERING_TRUSTED_NAME = 0xFB
P2_FILTERING_DATETIME = 0xFC
P2_FILTERING_AMOUNT_JOIN_TOKEN = 0xFD
P2_FILTERING_AMOUNT_JOIN_VALUE = 0xFE
P2_FILTERING_RAW_FIELD = 0xFF
# P1 of GET_PUBLIC_KEY
P1_RETURN_ADDRESS = 0x00
P1_DISPLAY_ADDRESS = 0x01
P2_NO_CHAIN_CODE = 0x00
P2_CHAIN_CODE = 0x01
# P2 of the TLV commands that serve two kinds of descriptors
P2_TRANSACTION = 0x00
P2_EIP712 = 0x02
P2_SAFE = 0x00
P2_SIGNER = 0x01
# P2 of PROVIDE_NETWORK_INFO
P2_NETWORK_INFO = 0x00
P2_NETWORK_ICON = 0x01
P2_NETWORK_GET = 0x02
# P1 of PROVIDE_ERC20_TOKEN_INFORMATION in TLV mode
P1_ERC20_TLV = 0x01
# P1 of PROVIDE_TX_CHECK
P1_TX_CHECK_DESCRIPTOR = 0x00
P1_TX_CHECK_OPT_IN = 0x01
# P2 of PERFORM_PRIVACY_OPERATION
P2_PRIVACY_PUBLIC_KEY = 0x00
P2_PRIVACY_SHARED_SECRET = 0x01
APP_FLAG_DATA_ALLOWED = 0x01
APP_FLAG_EXTERNAL_TOKEN_NEEDED = 0x02
APP_FLAG_TX_CHECKS_ENABLE = 0x10
APP_FLAG_TX_CHECKS_OPT_IN = 0x20
APP_FLAGS = {
    APP_FLAG_DATA_ALLOWED: "DATA_ALLOWED",
    APP_FLAG_EXTERNAL_TOKEN_NEEDED: "EXTERNAL_TOKEN_NEEDED",
    APP_FLAG_TX_CHECKS_ENABLE: "TX_CHECKS_ENABLE",
    APP_FLAG_TX_CHECKS_OPT_IN: "TX_CHECKS_OPT_IN",
}

TLV_SIZE_LENGTH = 2


class Ins(IntEnum):
    GET_PUBLIC_KEY = 0x02
    SIGN = 0x04
    GET_APP_CONFIGURATION = 0x06
    SIGN_PERSONAL_MESSAGE = 0x08
    PROVIDE_ERC20_TOKEN_INFORMATION = 0x0A
    SIGN_EIP_712_MESSAGE = 0x0C
    GET_ETH2_PUBLIC_KEY = 0x0E
    SET_ETH2_WITHDRAWAL_INDEX = 0x10
    SET_EXTERNAL_PLUGIN = 0x12
    PROVIDE_NFT_INFORMATION = 0x14
    SET_PLUGIN = 0x16
    PERFORM_PRIVACY_OPERATION = 0x18
    EIP712_STRUCT_DEF = 0x1A
    EIP712_STRUCT_IMPL = 0x1C
    EIP712_FILTERING = 0x1E
    GET_CHALLENGE = 0x20
    PROVIDE_TRUSTED_NAME = 0x22
    PROVIDE_ENUM_VALUE = 0x24
    PROVIDE_OPERATION_INFO = 0x26
    PROVIDE_OPERATION_FIELD_DESC = 0x28
    PROVIDE_PROXY_INFO = 0x2A
    PROVIDE_NETWORK_INFO = 0x30
    PROVIDE_TX_CHECK = 0x32
    SIGN_EIP7702_AUTHORIZATION = 0x34
    PROVIDE_SAFE_ACCOUNT = 0x36
    PROVIDE_GATING = 0x38
    PROVIDE_MAP_ENTRY = 0x3A


KNOWN_INS = {int(ins) for ins in Ins}

INS_DESCRIPTIONS = {
    Ins.GET_PUBLIC_KEY: "Get the public key and the address of a derivation path",
    Ins.SIGN: "Sign a transaction",
    Ins.GET_APP_CONFIGURATION: "Get the application configuration",
    Ins.SIGN_PERSONAL_MESSAGE: "Sign a personal message (EIP-191)",
    Ins.PROVIDE_ERC20_TOKEN_INFORMATION: "Provide the information of an ERC-20 token",
    Ins.SIGN_EIP_712_MESSAGE: "Sign an EIP-712 typed data message",
    Ins.GET_ETH2_PUBLIC_KEY: "Get an Ethereum 2 public key",
    Ins.SET_ETH2_WITHDRAWAL_INDEX: "Set the Ethereum 2 withdrawal index",
    Ins.SET_EXTERNAL_PLUGIN: "Set an external plugin",
    Ins.PROVIDE_NFT_INFORMATION: "Provide the information of an NFT collection",
    Ins.SET_PLUGIN: "Set a plugin",
    Ins.PERFORM_PRIVACY_OPERATION: "Perform a privacy operation",
    Ins.EIP712_STRUCT_DEF: "Send an EIP-712 struct definition",
    Ins.EIP712_STRUCT_IMPL: "Send an EIP-712 struct implementation",
    Ins.EIP712_FILTERING: "Send an EIP-712 filter",
    Ins.GET_CHALLENGE: "Get a challenge",
    Ins.PROVIDE_TRUSTED_NAME: "Provide a trusted name",
    Ins.PROVIDE_ENUM_VALUE: "Provide an enum value",
    Ins.PROVIDE_OPERATION_INFO: "Provide the information of an operation",
    Ins.PROVIDE_OPERATION_FIELD_DESC: "Provide the description of a field of an operation",
    Ins.PROVIDE_PROXY_INFO: "Provide the information of a proxy",
    Ins.PROVIDE_NETWORK_INFO: "Provide the information of a network",
    Ins.PROVIDE_TX_CHECK: "Provide a transaction check",
    Ins.SIGN_EIP7702_AUTHORIZATION: "Sign an EIP-7702 authorization",
    Ins.PROVIDE_SAFE_ACCOUNT: "Provide a Safe account",
    Ins.PROVIDE_GATING: "Provide a gated signing descriptor",
    Ins.PROVIDE_MAP_ENTRY: "Provide a map entry",
}

# The application sends an internal error code that is not a 6xxx status word as 0x6800 | (code & 0x7FF)
INTERNAL_ERROR_BASE = 0x6800
INTERNAL_ERROR_MASK = 0x7FF

STATUS_WORDS = {
    0x9000: "SUCCESS",
    0x6001: "MODE_CHECK_FAILED",
    0x6501: "MEMORY_WRITE_ERROR",
    0x6700: "WRONG_LENGTH",
    0x6800: "NOT_SUPPORTED_ERROR_NO_INFO",
    # An internal error code that the application reports as 0x6800 | code
    0x6807: "EXCEPTION_OVERFLOW",
    0x6900: "COMMAND_ERROR_NO_INFO",
    0x6982: "SECURITY_CONDITION_NOT_SATISFIED",
    0x6980: "COMMAND_NOT_ALLOWED",
    0x6985: "CONDITIONS_NOT_SATISFIED",
    0x6A00: "PARAMETER_ERROR_NO_INFO",
    0x6A80: "INCORRECT_DATA",
    0x6A82: "FILE_NOT_FOUND",
    0x6A84: "INSUFFICIENT_MEMORY",
    0x6A86: "INCORRECT_P1_P2",
    0x6A87: "WRONG_DATA_LENGTH",
    0x6A88: "REFERENCED_DATA_NOT_FOUND",
    0x6A89: "FILE_ALREADY_EXISTS",
    0x6B00: "WRONG_P1_P2",
    0x6D00: "INVALID_INS",
    0x6E00: "INVALID_CLA",
    0x6F00: "UNKNOWN",
    0x911C: "COMMAND_CODE_NOT_SUPPORTED",
}

# In swap mode, a refused transaction answers this status word with the common error code, then this application code
SWAP_ERROR_STATUS_WORD = 0x6001
SWAP_ERROR_MIN_SIZE = 2
SWAP_APPLICATION_ERRORS = {0x00: "DEFAULT", 0x01: "CALLDATA_ISSUE", 0x02: "NO_STANDARD_UI"}

P1_NAMES: Dict[int, Dict[int, str]] = {
    Ins.GET_PUBLIC_KEY: {P1_RETURN_ADDRESS: "RETURN_ADDRESS", P1_DISPLAY_ADDRESS: "DISPLAY_AND_CONFIRM"},
    Ins.GET_ETH2_PUBLIC_KEY: {P1_RETURN_ADDRESS: "RETURN_KEY", P1_DISPLAY_ADDRESS: "DISPLAY_AND_CONFIRM"},
    Ins.PERFORM_PRIVACY_OPERATION: {0x00: "NO_CONFIRMATION", 0x01: "CONFIRM"},
    Ins.SIGN: {P1_FIRST_CHUNK: "FIRST_CHUNK", P1_MORE_CHUNKS: "NEXT_CHUNK"},
    Ins.SIGN_PERSONAL_MESSAGE: {P1_FIRST_CHUNK: "FIRST_CHUNK", P1_MORE_CHUNKS: "NEXT_CHUNK"},
    Ins.PROVIDE_ERC20_TOKEN_INFORMATION: {0x00: "LEGACY_STRUCTURE", 0x01: "TLV_DESCRIPTOR"},
    Ins.PROVIDE_TX_CHECK: {P1_TX_CHECK_DESCRIPTOR: "DESCRIPTOR", P1_TX_CHECK_OPT_IN: "OPT_IN"},
}
# The P1 of the commands whose P1 means something for some P2 only
# The EIP-712 V1 field value: P1 0 completes the value, any other P1 announces more pieces
P1_FIELD_VALUE_NAMES = {0x00: "COMPLETE", 0x01: "PARTIAL", 0xFF: "PARTIAL"}
# The filters of a field (P2 above MESSAGE_INFO): P1 1 targets a field that the message does not have
P1_FIELD_FILTER_NAMES = {0x00: "STANDARD", 0x01: "DISCARDED"}
# The commands whose P1 is the position of the TLV payload: 1 is the first APDU, the others follow
TLV_P1_INS = (Ins.PROVIDE_TRUSTED_NAME, Ins.PROVIDE_ENUM_VALUE, Ins.PROVIDE_OPERATION_INFO,
              Ins.PROVIDE_OPERATION_FIELD_DESC, Ins.PROVIDE_PROXY_INFO, Ins.SIGN_EIP7702_AUTHORIZATION,
              Ins.PROVIDE_SAFE_ACCOUNT, Ins.PROVIDE_GATING, Ins.PROVIDE_MAP_ENTRY)
TLV_P1_NAMES = {P_FIRST_TLV_CHUNK: "FIRST_CHUNK", 0x00: "NEXT_CHUNK"}
# The commands whose P2 is the position of the TLV payload, in their TLV mode: ERC-20 information (P1 1) and the
# transaction check descriptor (P1 0). ERC-20 information takes any P2 other than 0 as the first chunk.
TLV_P2_NAMES = {P_FIRST_TLV_CHUNK: "FIRST_CHUNK", 0x00: "NEXT_CHUNK"}

P2_NAMES: Dict[int, Dict[int, str]] = {
    Ins.GET_PUBLIC_KEY: {P2_NO_CHAIN_CODE: "NO_CHAIN_CODE", P2_CHAIN_CODE: "RETURN_CHAIN_CODE"},
    Ins.SIGN: {SIGN_MODE_BASIC: "BASIC", SIGN_MODE_STORE: "STORE_ONLY", SIGN_MODE_START_FLOW: "START_FLOW"},
    Ins.SIGN_EIP_712_MESSAGE: {EIP712_V0: "V0", EIP712_V1: "V1", EIP712_V2: "V2"},
    Ins.PERFORM_PRIVACY_OPERATION: {P2_PRIVACY_PUBLIC_KEY: "PUBLIC_ENCRYPTION_KEY",
                                    P2_PRIVACY_SHARED_SECRET: "SHARED_SECRET"},
    Ins.EIP712_STRUCT_DEF: {P2_STRUCT_NAME: "STRUCT_NAME", P2_STRUCT_FIELD: "STRUCT_FIELD", EIP712_V2: "V2_SCHEMA"},
    Ins.EIP712_STRUCT_IMPL: {P2_STRUCT_NAME: "ROOT_STRUCT", P2_ARRAY_SIZE: "ARRAY_SIZE", P2_STRUCT_FIELD: "FIELD",
                             EIP712_V2: "V2_VALUES"},
    Ins.EIP712_FILTERING: {
        P2_FILTERING_ACTIVATE: "ACTIVATE", P2_FILTERING_DISCARDED_PATH: "DISCARDED_PATH",
        P2_FILTERING_MESSAGE_INFO: "MESSAGE_INFO", P2_FILTERING_CALLDATA_SPENDER: "CALLDATA_SPENDER",
        P2_FILTERING_CALLDATA_AMOUNT: "CALLDATA_AMOUNT", P2_FILTERING_CALLDATA_SELECTOR: "CALLDATA_SELECTOR",
        P2_FILTERING_CALLDATA_CHAIN_ID: "CALLDATA_CHAIN_ID", P2_FILTERING_CALLDATA_CALLEE: "CALLDATA_CALLEE",
        P2_FILTERING_CALLDATA_VALUE: "CALLDATA_VALUE", P2_FILTERING_CALLDATA_INFO: "CALLDATA_INFO",
        P2_FILTERING_TRUSTED_NAME: "TRUSTED_NAME", P2_FILTERING_DATETIME: "DATETIME",
        P2_FILTERING_AMOUNT_JOIN_TOKEN: "AMOUNT_JOIN_TOKEN", P2_FILTERING_AMOUNT_JOIN_VALUE: "AMOUNT_JOIN_VALUE",
        P2_FILTERING_RAW_FIELD: "RAW_FIELD",
    },
    Ins.PROVIDE_OPERATION_INFO: {P2_TRANSACTION: "TRANSACTION", P2_EIP712: "EIP712_MESSAGE"},
    Ins.PROVIDE_OPERATION_FIELD_DESC: {P2_TRANSACTION: "TRANSACTION", P2_EIP712: "EIP712_MESSAGE"},
    Ins.PROVIDE_SAFE_ACCOUNT: {P2_SAFE: "SAFE_DESCRIPTOR", P2_SIGNER: "SIGNER_DESCRIPTOR"},
    Ins.PROVIDE_NETWORK_INFO: {P2_NETWORK_INFO: "NETWORK_INFO", P2_NETWORK_ICON: "ICON", P2_NETWORK_GET: "GET_INFO"},
}

# The tag table of the descriptor, by INS, or by INS and P2 when the INS serves several descriptors
TAG_TABLES: Dict[int, tlv.TagTable] = {
    Ins.PROVIDE_TRUSTED_NAME: tlv.TRUSTED_NAME_TAGS,
    Ins.PROVIDE_ENUM_VALUE: tlv.ENUM_VALUE_TAGS,
    Ins.PROVIDE_PROXY_INFO: tlv.PROXY_INFO_TAGS,
    Ins.PROVIDE_NETWORK_INFO: tlv.NETWORK_INFO_TAGS,
    Ins.PROVIDE_TX_CHECK: tlv.TRANSACTION_CHECK_TAGS,
    Ins.SIGN_EIP7702_AUTHORIZATION: tlv.AUTHORIZATION_7702_TAGS,
    Ins.PROVIDE_GATING: tlv.GATING_TAGS,
    Ins.PROVIDE_MAP_ENTRY: tlv.MAP_ENTRY_TAGS,
    Ins.PROVIDE_OPERATION_INFO: tlv.OPERATION_INFO_TAGS,
}
TAG_TABLES_BY_P2: Dict[Tuple[int, int], tlv.TagTable] = {
    (Ins.PROVIDE_SAFE_ACCOUNT, P2_SAFE): tlv.SAFE_DESCRIPTOR_TAGS,
    (Ins.PROVIDE_SAFE_ACCOUNT, P2_SIGNER): tlv.SIGNER_DESCRIPTOR_TAGS,
    (Ins.EIP712_STRUCT_DEF, EIP712_V2): tlv.EIP712_V2_SCHEMA_TAGS,
    (Ins.EIP712_STRUCT_IMPL, EIP712_V2): tlv.EIP712_V2_VALUES_TAGS,
}

# What identifies the first chunk of a descriptor: a field with this tag and one of these values. A descriptor sent by
# another application with the same INS and the same structure type cannot be told apart.
STRUCT_TYPE_MARKERS: Dict[int, Tuple[int, Tuple[bytes, ...]]] = {
    Ins.PROVIDE_TRUSTED_NAME: (0x01, (b"\x03",)),
    Ins.PROVIDE_PROXY_INFO: (0x01, (b"\x26",)),
    Ins.PROVIDE_NETWORK_INFO: (0x01, (b"\x08",)),
    Ins.PROVIDE_TX_CHECK: (0x01, (b"\x09",)),
    Ins.PROVIDE_GATING: (0x01, (b"\x0d",)),
    Ins.PROVIDE_ERC20_TOKEN_INFORMATION: (0x01, (b"\x90",)),
}
# The commands that serve two kinds of descriptors, told apart by P2
STRUCT_TYPE_MARKERS_BY_P2: Dict[Tuple[int, int], Tuple[int, Tuple[bytes, ...]]] = {
    (Ins.PROVIDE_SAFE_ACCOUNT, P2_SAFE): (0x01, (b"\x27",)),
    (Ins.PROVIDE_SAFE_ACCOUNT, P2_SIGNER): (0x01, (b"\x0a",)),
}
# The descriptors without structure type start with their version
VERSION_MARKER: Tuple[int, Tuple[bytes, ...]] = (0x00, (b"\x01",))
VERSION_MARKER_INS = (Ins.PROVIDE_ENUM_VALUE, Ins.PROVIDE_OPERATION_INFO, Ins.PROVIDE_OPERATION_FIELD_DESC,
                      Ins.PROVIDE_MAP_ENTRY)


# The commands that refuse a position other than 0 (next chunk) and 1 (first chunk). The others take any other value as
# a next chunk.
STRICT_POSITION = {P_FIRST_TLV_CHUNK: True, 0x00: False}
# The commands whose position is P1, and that also check that P2 is 0
TLV_P1_P2_ZERO_INS = (Ins.PROVIDE_ENUM_VALUE, Ins.PROVIDE_MAP_ENTRY)
# The commands whose position is P1 and that refuse any other value, with any P2 value that they serve
TLV_P1_STRICT_INS = (Ins.SIGN_EIP7702_AUTHORIZATION,)


def tlv_chunk_position(ins: int, p1: int, p2: int) -> Optional[bool]:
    """For the APDUs that carry a part of a TLV payload (size on 2 bytes, then the TLV): True if it is the first part,
    False if it follows another, None if the APDU is not one of them, or if the application refuses its parameters."""
    if ins == Ins.PROVIDE_ERC20_TOKEN_INFORMATION:
        return p2 != 0 if p1 == P1_ERC20_TLV else None
    elif ins == Ins.PROVIDE_NETWORK_INFO:
        return p1 == P_FIRST_TLV_CHUNK if p2 == P2_NETWORK_INFO else None
    elif ins == Ins.PROVIDE_TX_CHECK:
        return STRICT_POSITION.get(p2) if p1 == P1_TX_CHECK_DESCRIPTOR else None
    elif ins in (Ins.EIP712_STRUCT_DEF, Ins.EIP712_STRUCT_IMPL):
        return STRICT_POSITION.get(p1) if p2 == EIP712_V2 else None
    elif ins in (Ins.PROVIDE_OPERATION_INFO, Ins.PROVIDE_OPERATION_FIELD_DESC):
        return STRICT_POSITION.get(p1) if p2 in (P2_TRANSACTION, P2_EIP712) else None
    elif ins == Ins.PROVIDE_SAFE_ACCOUNT:
        return STRICT_POSITION.get(p1) if p2 in (P2_SAFE, P2_SIGNER) else None
    elif ins == Ins.PROVIDE_GATING:
        return p1 == P_FIRST_TLV_CHUNK if p2 == 0 else None
    elif ins in TLV_P1_P2_ZERO_INS:
        return STRICT_POSITION.get(p1) if p2 == 0 else None
    elif ins in TLV_P1_STRICT_INS:
        return STRICT_POSITION.get(p1)
    elif ins in TLV_P1_INS:
        return p1 == P_FIRST_TLV_CHUNK
    return None


# The commands whose P2 selects the handler of the payload. The application refuses a chunk whose handler is not the
# one of the payload in progress.
HANDLER_P2_INS = (Ins.SIGN, Ins.EIP712_STRUCT_IMPL, Ins.PROVIDE_OPERATION_INFO, Ins.PROVIDE_OPERATION_FIELD_DESC,
                  Ins.PROVIDE_SAFE_ACCOUNT)


def payload_handler(ins: int, p2: int) -> Tuple[int, ...]:
    """What identifies the handler of a payload sent in several APDUs: a chunk continues a payload of the same
    handler only"""
    return (ins, p2) if ins in HANDLER_P2_INS else (ins,)
