"""Tag tables of the TLV payloads that the host sends to the Ethereum application.

The TLV reader and the display of the generic kinds are in dale.tlv. The meaning of a tag depends on the command: the
tag table is selected by INS (and P2 for the commands shared by several structures).
"""

from typing import Dict, List, Tuple, Union

from dale import tlv
from dale.tlv import CHALLENGE, HEX, INTEGER, TEXT, TagTable, printable, read_tlv

from .encoding import (BIP32_INDEX_SIZE, PathError, format_address, format_derivation_path,
                       parse_derivation_path)

# An address of exactly 20 bytes: the application refuses any other length
ADDRESS = "address"
# An address of 1 to 20 bytes, that the application pads with zeros on the left
PADDED_ADDRESS = "padded_address"
# An address of at most 20 bytes, that the application pads with zeros on the left: empty is the zero address
PADDED_ADDRESS_OR_EMPTY = "padded_address_or_empty"
SELECTOR = "selector"
DERIVATION_PATH = "derivation_path"
NESTED_TUID = "tuid"
STRUCTURE_TYPE = "structure_type"
TRUSTED_NAME_TYPE = "trusted_name_type"
TRUSTED_NAME_SOURCE = "trusted_name_source"
DELEGATION_TYPE = "delegation_type"
TRANSACTION_TYPE = "transaction_type"
ROLE = "role"
MAP_SOURCE = "map_source"
BLOCKCHAIN_FAMILY = "blockchain_family"
PARAM_TYPE = "param_type"
VISIBLE_TYPE = "visible_type"
EIP712_TYPE = "eip712_type"
RISK = "risk"
RISK_CATEGORY = "risk_category"
TRUSTED_NAME_KEY_ID = "trusted_name_key_id"
TRUSTED_NAME_ALGORITHM = "trusted_name_algorithm"
SEMANTIC_VERSION = "semantic_version"
# An unsigned integer of any size, such as a uint256
BIG_INTEGER = "big_integer"
# An int16 on one byte (0 to 255) or on two bytes (two's complement). The application refuses any other length.
INT16 = "int16"
BOOLEAN = "boolean"
TYPE_FAMILY = "type_family"
CONTAINER_PATH = "container_path"
DATA_PATH_LEAF = "data_path_leaf"
DATETIME_TYPE = "datetime_type"
ITERATION_TYPE = "iteration_type"
TRUSTED_NAME_VALUE_TYPE = "trusted_name_value_type"
# Lists of one byte values
TRUSTED_NAME_TYPES = "trusted_name_types"
TRUSTED_NAME_SOURCES = "trusted_name_sources"
NESTED_GCS_VALUE = "gcs_value"
NESTED_MAP_REF = "map_ref"
# The table of a value path depends on the operation: a transaction or an EIP-712 message
NESTED_VALUE_PATH = "value_path"
NESTED_PATH_ARRAY = "path_array"
NESTED_PATH_SLICE = "path_slice"
NESTED_GCS_FIELD = "gcs_field"
ARRAY_DIMENSION = "array_dimension"
# A derivation path without its count byte: the u32 indexes only
INDEXES_PATH = "indexes_path"
LEAF = "leaf"
NESTED_EIP712_STRUCT = "eip712_struct"
NESTED_EIP712_FIELD = "eip712_field"
NESTED_EIP712_SEQUENCE = "eip712_sequence"

ADDRESS_SIZE = 20
# major, minor, patch
SEMANTIC_VERSION_SIZE = 3

ENUM_NAMES = {
    STRUCTURE_TYPE: {
        0x03: "TRUSTED_NAME", 0x08: "NETWORK_INFO", 0x09: "TRANSACTION_CHECK", 0x0A: "SIGNER_DESCRIPTOR",
        0x0D: "GATED_SIGNING", 0x26: "PROXY_INFO", 0x27: "SAFE_DESCRIPTOR", 0x90: "DYNAMIC_TOKEN",
    },
    TRUSTED_NAME_TYPE: {
        0x01: "ACCOUNT", 0x02: "CONTRACT", 0x03: "NFT_COLLECTION", 0x04: "TOKEN", 0x05: "WALLET",
        0x06: "CONTEXT_ADDRESS",
    },
    TRUSTED_NAME_SOURCE: {
        0x00: "LOCAL_ADDRESS_BOOK", 0x01: "CRYPTO_ASSET_LIST", 0x02: "ENS", 0x03: "UNSTOPPABLE_DOMAINS",
        0x04: "FREENAME", 0x05: "DNS", 0x06: "DYNAMIC_RESOLVER", 0x07: "MULTISIG_ADDRESS_BOOK",
    },
    DELEGATION_TYPE: {0x00: "PROXY", 0x01: "ISSUED_FROM_FACTORY", 0x02: "DELEGATOR"},
    TRANSACTION_TYPE: {0x00: "TRANSACTION", 0x01: "TYPED_DATA"},
    ROLE: {0x00: "SIGNER", 0x01: "PROPOSER"},
    MAP_SOURCE: {0x00: "CAL", 0x01: "TRUST_SERVICE"},
    RISK: {0x00: "BENIGN", 0x01: "WARNING", 0x02: "MALICIOUS"},
    RISK_CATEGORY: {0x00: "NA", 0x01: "OTHERS", 0x02: "ADDRESS", 0x03: "DAPP", 0x04: "LOSING_OPERATION"},
    TRUSTED_NAME_KEY_ID: {0x00: "TEST", 0x07: "DOMAIN_SVC", 0x09: "CAL"},
    # The application accepts only ECDSA_SHA256
    TRUSTED_NAME_ALGORITHM: {
        0x01: "ECDSA_SHA256", 0x02: "ECDSA_SHA3_256, refused", 0x03: "ECDSA_KECCAK_256, refused",
        0x04: "ECDSA_RIPEMD160, refused", 0x16: "ECDSA_SHA512, refused", 0x17: "EDDSA_KECCAK_256, refused",
        0x18: "EDDSA_SHA3_256, refused",
    },
    BLOCKCHAIN_FAMILY: {0x01: "ETHEREUM"},
    PARAM_TYPE: {
        0x00: "RAW", 0x01: "AMOUNT", 0x02: "TOKEN_AMOUNT", 0x03: "NFT", 0x04: "DATETIME", 0x05: "DURATION",
        0x06: "UNIT", 0x07: "ENUM", 0x08: "TRUSTED_NAME", 0x09: "CALLDATA", 0x0A: "TOKEN", 0x0B: "NETWORK",
        0x0C: "GROUP",
    },
    VISIBLE_TYPE: {0x00: "ALWAYS", 0x01: "MUST_BE", 0x02: "IF_NOT_IN"},
    TYPE_FAMILY: {
        0x01: "UINT", 0x02: "INT", 0x03: "UFIXED", 0x04: "FIXED", 0x05: "ADDRESS", 0x06: "BOOL", 0x07: "BYTES",
        0x08: "STRING",
    },
    CONTAINER_PATH: {0x00: "FROM", 0x01: "TO", 0x02: "VALUE", 0x03: "CHAIN_ID"},
    DATA_PATH_LEAF: {0x01: "ARRAY", 0x02: "TUPLE", 0x03: "STATIC", 0x04: "DYNAMIC"},
    DATETIME_TYPE: {0x00: "UNIX", 0x01: "BLOCKHEIGHT"},
    ITERATION_TYPE: {0x00: "BUNDLED", 0x01: "SEQUENTIAL"},
    TRUSTED_NAME_VALUE_TYPE: {0x00: "STANDARD", 0x01: "INTEROPERABLE"},
    EIP712_TYPE: {
        0x00: "STRUCT", 0x01: "INT", 0x02: "UINT", 0x03: "ADDRESS", 0x04: "BOOL", 0x05: "STRING", 0x06: "BYTES_FIX",
        0x07: "BYTES_DYN",
    },
}

# The tags of the descriptors that have a structure type. The application refuses a tag that its parser does not
# have, so each table has only the tags of its parser.
COMMON_TAGS: TagTable = {
    0x01: ("STRUCTURE_TYPE", STRUCTURE_TYPE),
    0x02: ("VERSION", INTEGER),
    0x15: ("DER_SIGNATURE", HEX),
}
# The descriptors that are bound to the challenge of the device
CHALLENGE_TAGS: TagTable = {
    **COMMON_TAGS,
    0x12: ("CHALLENGE", CHALLENGE),
}

TRUSTED_NAME_TAGS: TagTable = {
    **CHALLENGE_TAGS,
    0x10: ("NOT_VALID_AFTER", SEMANTIC_VERSION),
    0x13: ("SIGNER_KEY_ID", TRUSTED_NAME_KEY_ID),
    0x14: ("SIGNER_ALGO", TRUSTED_NAME_ALGORITHM),
    0x20: ("TRUSTED_NAME", TEXT),
    0x21: ("COIN_TYPE", INTEGER),
    0x22: ("ADDRESS", ADDRESS),
    0x23: ("CHAIN_ID", INTEGER),
    0x70: ("TRUSTED_NAME_TYPE", TRUSTED_NAME_TYPE),
    0x71: ("TRUSTED_NAME_SOURCE", TRUSTED_NAME_SOURCE),
    0x72: ("TRUSTED_NAME_NFT_ID", HEX),
    0x74: ("OWNER", PADDED_ADDRESS),
    0x75: ("OWNER_DERIVATION_PATH", DERIVATION_PATH),
}

PROXY_INFO_TAGS: TagTable = {
    **CHALLENGE_TAGS,
    0x22: ("ADDRESS", ADDRESS),
    0x23: ("CHAIN_ID", INTEGER),
    0x41: ("SELECTOR", SELECTOR),
    0x42: ("IMPLEMENTATION_ADDRESS", ADDRESS),
    0x43: ("DELEGATION_TYPE", DELEGATION_TYPE),
}

NETWORK_INFO_TAGS: TagTable = {
    **COMMON_TAGS,
    0x23: ("CHAIN_ID", INTEGER),
    0x24: ("TICKER", TEXT),
    0x51: ("BLOCKCHAIN_FAMILY", BLOCKCHAIN_FAMILY),
    0x52: ("NAME", TEXT),
    0x53: ("ICON_HASH", HEX),
}

TRANSACTION_CHECK_TAGS: TagTable = {
    **COMMON_TAGS,
    0x22: ("ADDRESS", ADDRESS),
    0x23: ("CHAIN_ID", INTEGER),
    0x27: ("TX_HASH", HEX),
    0x28: ("DOMAIN_HASH", HEX),
    0x80: ("NORMALIZED_RISK", RISK),
    0x81: ("NORMALIZED_CATEGORY", RISK_CATEGORY),
    0x82: ("PROVIDER_MESSAGE", TEXT),
    0x83: ("TINY_URL", TEXT),
    0x84: ("SIMULATION_TYPE", TRANSACTION_TYPE),
    0x85: ("ADDITIONAL_DATA", HEX),
}

SAFE_DESCRIPTOR_TAGS: TagTable = {
    **CHALLENGE_TAGS,
    0x22: ("ADDRESS", ADDRESS),
    0xA0: ("THRESHOLD", INTEGER),
    0xA1: ("SIGNERS_COUNT", INTEGER),
    0xA2: ("ROLE", ROLE),
}

SIGNER_DESCRIPTOR_TAGS: TagTable = {
    **CHALLENGE_TAGS,
    0x22: ("ADDRESS", ADDRESS),
}

GATING_TAGS: TagTable = {
    **COMMON_TAGS,
    0x22: ("ADDRESS", ADDRESS),
    0x23: ("CHAIN_ID", INTEGER),
    0x28: ("DOMAIN_SEPARATOR", HEX),
    0x2A: ("PRIMARY_TYPE_HASH", HEX),
    # The selector of a transaction (4 bytes), or the schema hash of an EIP-712 V1 message (28 bytes)
    0x40: ("HASH_SELECTOR", SELECTOR),
    0x82: ("INTRO_MESSAGE", TEXT),
    0x83: ("TINY_URL", TEXT),
    0x84: ("TRANSACTION_TYPE", TRANSACTION_TYPE),
}

AUTHORIZATION_7702_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("DELEGATE_ADDRESS", ADDRESS),
    0x02: ("CHAIN_ID", INTEGER),
    0x03: ("NONCE", INTEGER),
}

DYNAMIC_TOKEN_TUID_TAGS: TagTable = {
    0x22: ("ADDRESS", PADDED_ADDRESS),
    0x23: ("CHAIN_ID", INTEGER),
}

DYNAMIC_TOKEN_TAGS: TagTable = {
    0x01: ("STRUCTURE_TYPE", STRUCTURE_TYPE),
    0x02: ("VERSION", INTEGER),
    0x03: ("COIN_TYPE", INTEGER),
    0x04: ("APPLICATION_NAME", TEXT),
    0x05: ("TICKER", TEXT),
    0x06: ("MAGNITUDE", INTEGER),
    0x07: ("TUID", NESTED_TUID),
    0x08: ("SIGNATURE", HEX),
}

ENUM_VALUE_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("CHAIN_ID", INTEGER),
    0x02: ("CONTRACT_ADDRESS", ADDRESS),
    0x03: ("SELECTOR", SELECTOR),
    0x04: ("ID", INTEGER),
    0x05: ("VALUE", INTEGER),
    0x06: ("NAME", TEXT),
    0x07: ("DOMAIN_SEPARATOR", HEX),
    0x08: ("PRIMARY_TYPE_HASH", HEX),
    0xFF: ("SIGNATURE", HEX),
}

MAP_ENTRY_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("CHAIN_ID", INTEGER),
    0x02: ("CONTRACT_ADDRESS", ADDRESS),
    0x03: ("SELECTOR", SELECTOR),
    0x04: ("ID", INTEGER),
    0x05: ("KEY", HEX),
    0x06: ("VALUE", HEX),
    0x07: ("DOMAIN_SEPARATOR", HEX),
    0x08: ("PRIMARY_TYPE_HASH", HEX),
    0x09: ("SOURCE", MAP_SOURCE),
    0x0A: ("CHALLENGE", CHALLENGE),
    0xFF: ("SIGNATURE", HEX),
}

# The operation info of a transaction (P2 0) and of an EIP-712 message (P2 2) share the wire format
OPERATION_INFO_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("CHAIN_ID", INTEGER),
    0x02: ("CONTRACT_ADDRESS", ADDRESS),
    0x03: ("SELECTOR", SELECTOR),
    0x04: ("FIELDS_HASH", HEX),
    0x05: ("OPERATION_TYPE", TEXT),
    0x06: ("CREATOR_NAME", TEXT),
    0x07: ("CREATOR_LEGAL_NAME", TEXT),
    0x08: ("CREATOR_URL", TEXT),
    0x09: ("CONTRACT_NAME", TEXT),
    0x0A: ("DEPLOY_DATE", INTEGER),
    0x0B: ("DOMAIN_SEPARATOR", HEX),
    0x0C: ("PRIMARY_TYPE_HASH", HEX),
    0xFF: ("SIGNATURE", HEX),
}

# Generic clear signing: the field descriptor (PROVIDE_OPERATION_FIELD_DESC). Its PARAM is shown with the table of its
# PARAM_TYPE, see format_field_description.
FIELD_PARAM_TYPE_TAG = 0x02
FIELD_PARAM_TAG = 0x03
FIELD_DESCRIPTION_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("NAME", TEXT),
    FIELD_PARAM_TYPE_TAG: ("PARAM_TYPE", PARAM_TYPE),
    FIELD_PARAM_TAG: ("PARAM", HEX),
    0x04: ("VISIBLE", VISIBLE_TYPE),
    0x05: ("CONSTRAINT", HEX),
    0x06: ("SEPARATOR", TEXT),
}

GCS_VALUE_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("TYPE_FAMILY", TYPE_FAMILY),
    0x02: ("TYPE_SIZE", INTEGER),
    0x03: ("PATH", NESTED_VALUE_PATH),
    0x04: ("CONTAINER_PATH", CONTAINER_PATH),
    0x05: ("CONSTANT", HEX),
    0x06: ("MAP_REF", NESTED_MAP_REF),
}

MAP_REF_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("ID", INTEGER),
    # The value of the operation that is the key to look up
    0x02: ("KEY", NESTED_GCS_VALUE),
    0x03: ("SOURCE", MAP_SOURCE),
}

# The path of a value in the calldata of a transaction
DATA_PATH_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("TUPLE", INTEGER),
    0x02: ("ARRAY", NESTED_PATH_ARRAY),
    0x03: ("REF", HEX),
    0x04: ("LEAF", DATA_PATH_LEAF),
    0x05: ("SLICE", NESTED_PATH_SLICE),
}

PATH_ARRAY_TAGS: TagTable = {
    0x01: ("WEIGHT", INTEGER),
    0x02: ("START", INT16),
    0x03: ("END", INT16),
}

PATH_SLICE_TAGS: TagTable = {
    0x01: ("START", INT16),
    0x02: ("END", INT16),
}

# The path of a value in an EIP-712 message
EIP712_PATH_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("STRUCT_FIELD", INTEGER),
    0x02: ("ARRAY_SLICE", NESTED_PATH_SLICE),
    0x03: ("LEAF_SLICE", NESTED_PATH_SLICE),
}

_PARAM_VERSION = {0x00: ("VERSION", INTEGER)}
_PARAM_VALUE = {**_PARAM_VERSION, 0x01: ("VALUE", NESTED_GCS_VALUE)}

# The table of the parameter of a field, by PARAM_TYPE
PARAM_TABLES: Dict[int, TagTable] = {
    0x00: _PARAM_VALUE,  # RAW
    0x01: _PARAM_VALUE,  # AMOUNT
    0x02: {**_PARAM_VALUE, 0x02: ("TOKEN", NESTED_GCS_VALUE), 0x03: ("NATIVE_CURRENCY", PADDED_ADDRESS_OR_EMPTY),
           0x04: ("THRESHOLD", BIG_INTEGER), 0x05: ("ABOVE_THRESHOLD_MSG", TEXT)},  # TOKEN_AMOUNT
    0x03: {**_PARAM_VERSION, 0x01: ("ID", NESTED_GCS_VALUE), 0x02: ("COLLECTION", NESTED_GCS_VALUE)},  # NFT
    0x04: {**_PARAM_VALUE, 0x02: ("TYPE", DATETIME_TYPE)},  # DATETIME
    0x05: _PARAM_VALUE,  # DURATION
    0x06: {**_PARAM_VALUE, 0x02: ("BASE", TEXT), 0x03: ("DECIMALS", INTEGER), 0x04: ("PREFIX", BOOLEAN)},  # UNIT
    0x07: {**_PARAM_VERSION, 0x01: ("ID", INTEGER), 0x02: ("VALUE", NESTED_GCS_VALUE)},  # ENUM
    0x08: {**_PARAM_VALUE, 0x02: ("TYPES", TRUSTED_NAME_TYPES), 0x03: ("SOURCES", TRUSTED_NAME_SOURCES),
           0x04: ("SENDER_ADDR", PADDED_ADDRESS_OR_EMPTY),
           0x05: ("VALUE_TYPE", TRUSTED_NAME_VALUE_TYPE)},  # TRUSTED_NAME
    0x09: {**_PARAM_VALUE, 0x02: ("CALLEE", NESTED_GCS_VALUE), 0x03: ("CHAIN_ID", NESTED_GCS_VALUE),
           0x04: ("SELECTOR", NESTED_GCS_VALUE), 0x05: ("AMOUNT", NESTED_GCS_VALUE),
           0x06: ("SPENDER", NESTED_GCS_VALUE)},  # CALLDATA
    0x0A: {**_PARAM_VERSION, 0x01: ("ADDRESS", NESTED_GCS_VALUE),
           0x02: ("NATIVE_CURRENCY", PADDED_ADDRESS_OR_EMPTY)},  # TOKEN
    0x0B: _PARAM_VALUE,  # NETWORK
    0x0C: {**_PARAM_VERSION, 0x01: ("ITERATION_TYPE", ITERATION_TYPE), 0x02: ("FIELD", NESTED_GCS_FIELD)},  # GROUP
}


def _param_kind(param_type: int) -> str:
    return f"gcs_param_{param_type}"


# EIP-712 v2: the schema (EIP712_STRUCT_DEF, P2 2) and the values (EIP712_STRUCT_IMPL, P2 2)
EIP712_V2_SCHEMA_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("STRUCT", NESTED_EIP712_STRUCT),
}

EIP712_V2_STRUCT_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("NAME", TEXT),
    0x02: ("FIELD", NESTED_EIP712_FIELD),
}

EIP712_V2_FIELD_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("NAME", TEXT),
    0x02: ("TYPE", EIP712_TYPE),
    0x03: ("TYPE_SIZE", INTEGER),
    0x04: ("ARRAY_DIM", ARRAY_DIMENSION),
    0x05: ("STRUCT_NAME", TEXT),
}

EIP712_V2_VALUES_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("PRIMARY_TYPE", TEXT),
    0x02: ("DERIVATION_PATH", INDEXES_PATH),
    0x03: ("DOMAIN", NESTED_EIP712_SEQUENCE),
    0x04: ("MESSAGE", NESTED_EIP712_SEQUENCE),
}

# The values of a struct or of an array, in order: a leaf for an atomic value, a sequence for a struct or an array
EIP712_V2_SEQUENCE_TAGS: TagTable = {
    0x00: ("LEAF", LEAF),
    0x01: ("SEQ", NESTED_EIP712_SEQUENCE),
}

NESTED_TABLES = {
    NESTED_TUID: DYNAMIC_TOKEN_TUID_TAGS,
    NESTED_EIP712_STRUCT: EIP712_V2_STRUCT_TAGS,
    NESTED_EIP712_FIELD: EIP712_V2_FIELD_TAGS,
    NESTED_EIP712_SEQUENCE: EIP712_V2_SEQUENCE_TAGS,
}


def format_value(kind: str, value: bytes) -> str:
    if kind == ADDRESS and len(value) == ADDRESS_SIZE:
        return format_address(value)
    elif kind == ADDRESS:
        return f"{value.hex() or '(empty)'} ({len(value)} bytes, the application refuses an address that is not " \
               f"{ADDRESS_SIZE} bytes)"
    elif kind in (PADDED_ADDRESS, PADDED_ADDRESS_OR_EMPTY) and 0 < len(value) <= ADDRESS_SIZE:
        return format_address(value.rjust(ADDRESS_SIZE, b"\x00"))
    elif kind == PADDED_ADDRESS_OR_EMPTY and not value:
        return f"{format_address(bytes(ADDRESS_SIZE))} (empty, the zero address)"
    elif kind == PADDED_ADDRESS:
        return f"{value.hex() or '(empty)'} ({len(value)} bytes, the application refuses an address that is not 1 to " \
               f"{ADDRESS_SIZE} bytes)"
    elif kind == PADDED_ADDRESS_OR_EMPTY:
        return f"{value.hex()} ({len(value)} bytes, longer than an address)"
    elif kind == SEMANTIC_VERSION and len(value) == SEMANTIC_VERSION_SIZE:
        return ".".join(str(part) for part in value)
    elif kind == SELECTOR and value:
        return "0x" + value.hex()
    elif kind == ARRAY_DIMENSION:
        return "dynamic" if not value else f"fixed, {int.from_bytes(value, 'big')} elements"
    elif kind == INDEXES_PATH and value and len(value) % BIP32_INDEX_SIZE == 0:
        return format_derivation_path([int.from_bytes(value[i:i + BIP32_INDEX_SIZE], "big")
                                       for i in range(0, len(value), BIP32_INDEX_SIZE)])
    elif kind == LEAF:
        if not value:
            return "(empty)"
        # A printable value is likely a string, but a number can look printable too: both are shown
        text = f" ('{value.decode()}')" if len(value) > 1 and printable(value) else ""
        return value.hex() + text
    elif kind == BIG_INTEGER and value:
        return str(int.from_bytes(value, "big"))
    elif kind == INT16 and len(value) in (1, 2):
        # The length gives the sign: one byte is unsigned, two bytes are two's complement
        return str(int.from_bytes(value, "big", signed=len(value) == 2))
    elif kind == INT16:
        return f"{value.hex() or '(empty)'} ({len(value)} bytes, the application refuses an int16 that is not 1 or " \
               "2 bytes)"
    elif kind == BOOLEAN and value in (b"\x00", b"\x01"):
        return "true" if value == b"\x01" else "false"
    elif kind in (TRUSTED_NAME_TYPES, TRUSTED_NAME_SOURCES) and value:
        names = ENUM_NAMES[TRUSTED_NAME_TYPE if kind == TRUSTED_NAME_TYPES else TRUSTED_NAME_SOURCE]
        return ", ".join(f"0x{byte:02x} ({names.get(byte, 'UNRECOGNIZED')})" for byte in value)
    elif kind == DERIVATION_PATH and value:
        try:
            indexes, used = parse_derivation_path(value)
        except PathError:
            return value.hex()
        if used == len(value):
            return format_derivation_path(indexes)
    return tlv.format_value(kind, value, ENUM_NAMES)


def format_tlv(payload: bytes, table: TagTable, level: int) -> List[str]:
    return tlv.format_tlv(payload, table, level, format_value, NESTED_TABLES)


def format_field_description(payload: bytes, eip712: bool, level: int,
                             depth_left: int = tlv.MAX_NESTING_DEPTH) -> List[str]:
    """A generic clear signing field. eip712: the field of an EIP-712 message, else of a transaction."""
    nested: Dict[str, Union[TagTable, tlv.NestedFormatter]] = {
        **NESTED_TABLES,
        **{_param_kind(param_type): table for param_type, table in PARAM_TABLES.items()},
        NESTED_GCS_VALUE: GCS_VALUE_TAGS,
        NESTED_MAP_REF: MAP_REF_TAGS,
        NESTED_VALUE_PATH: EIP712_PATH_TAGS if eip712 else DATA_PATH_TAGS,
        NESTED_PATH_ARRAY: PATH_ARRAY_TAGS,
        NESTED_PATH_SLICE: PATH_SLICE_TAGS,
    }

    def describe(field: bytes, field_level: int, field_depth_left: int) -> List[str]:
        fields, _ = read_tlv(field)
        param_types = [value for tag, value in fields if tag == FIELD_PARAM_TYPE_TAG]
        param_kind = HEX
        if len(param_types) == 1 and len(param_types[0]) == 1 and param_types[0][0] in PARAM_TABLES:
            param_kind = _param_kind(param_types[0][0])
        table = {**FIELD_DESCRIPTION_TAGS, FIELD_PARAM_TAG: ("PARAM", param_kind)}
        return tlv.format_tlv(field, table, field_level, format_value, nested, field_depth_left)

    # The fields of a GROUP parameter are fields too
    nested[NESTED_GCS_FIELD] = describe
    return describe(payload, level, depth_left)


def has_field(payload: bytes, tag: int, values: Tuple[bytes, ...]) -> bool:
    """Whether the TLV fields read from payload have the tag with one of the values. A TLV cut in the middle is read as
    far as it goes."""
    fields, _ = read_tlv(payload)
    return any(field_tag == tag and field_value in values for field_tag, field_value in fields)
