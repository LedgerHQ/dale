"""TLV reader and tag tables of the descriptors that the host sends to the Solana application.

Tags and lengths use the DER style: a value below 0x80 is one byte, otherwise one byte 0x80 | n, then n bytes (big
endian).
The meaning of a tag depends on the command: the tag table is selected by INS.
"""

from typing import Dict, List, Optional, Tuple

from dale.display import item_str, title
from dale.utils import base58_encode

TEXT = "text"
INTEGER = "int"
HEX = "hex"
CHALLENGE = "challenge"
PUBKEY = "pubkey"
NESTED_TUID = "tuid"
STRUCTURE_TYPE = "structure_type"
TRUSTED_NAME_TYPE = "trusted_name_type"
TRUSTED_NAME_SOURCE = "trusted_name_source"

TagTable = Dict[int, Tuple[str, str]]

STRUCTURE_TYPE_NAMES = {
    0x03: "TRUSTED_NAME",
    0x09: "TRANSACTION_CHECK",
    0x0D: "GATED_SIGNING",
    0x15: "TOKEN_ACCOUNT_STATE",
    0x16: "ALT_RESOLUTION",
    0x17: "ENUM_VARIANT",
    0x90: "DYNAMIC_TOKEN",
}

TRUSTED_NAME_TYPE_NAMES = {
    0x01: "EOA", 0x02: "SMART_CONTRACT", 0x03: "COLLECTION", 0x04: "TOKEN", 0x05: "WALLET", 0x06: "CONTEXT_ADDRESS",
}

TRUSTED_NAME_SOURCE_NAMES = {
    0x00: "LOCAL_ADDRESS_BOOK", 0x01: "CRYPTO_ASSET_LIST", 0x02: "ENS", 0x03: "UNSTOPPABLE_DOMAINS",
    0x04: "FREENAME", 0x05: "DNS", 0x06: "DYNAMIC_RESOLVER",
}

ENUM_NAMES = {
    STRUCTURE_TYPE: STRUCTURE_TYPE_NAMES,
    TRUSTED_NAME_TYPE: TRUSTED_NAME_TYPE_NAMES,
    TRUSTED_NAME_SOURCE: TRUSTED_NAME_SOURCE_NAMES,
}

COMMON_TAGS: TagTable = {
    0x01: ("STRUCTURE_TYPE", STRUCTURE_TYPE),
    0x02: ("VERSION", INTEGER),
    0x10: ("NOT_VALID_AFTER", HEX),
    0x12: ("CHALLENGE", CHALLENGE),
    0x13: ("SIGNER_KEY_ID", INTEGER),
    0x14: ("SIGNER_ALGO", INTEGER),
    0x15: ("DER_SIGNATURE", HEX),
}

# INS 0x21: the address fields are base58 text
TRUSTED_NAME_TOKEN_ACCOUNT_TAGS: TagTable = {
    **COMMON_TAGS,
    0x20: ("TRUSTED_NAME", TEXT),
    0x22: ("ADDRESS", TEXT),
    0x23: ("CHAIN_ID", INTEGER),
    0x70: ("TRUSTED_NAME_TYPE", TRUSTED_NAME_TYPE),
    0x71: ("TRUSTED_NAME_SOURCE", TRUSTED_NAME_SOURCE),
    0x72: ("TRUSTED_NAME_NFT_ID", HEX),
    0x73: ("TRUSTED_NAME_SOURCE_CONTRACT", TEXT),
}

# INS 0x29: ADDRESS is a raw public key
TRUSTED_NAME_TAGS: TagTable = {
    **TRUSTED_NAME_TOKEN_ACCOUNT_TAGS,
    0x22: ("ADDRESS", PUBKEY),
    0x51: ("BLOCKCHAIN_FAMILY", INTEGER),
}

DYNAMIC_TOKEN_TUID_TAGS: TagTable = {
    0x10: ("TOKEN_TYPE", INTEGER),
    0x11: ("MINT", TEXT),
    0x12: ("EXT_CODE", HEX),
}

DYNAMIC_TOKEN_TAGS: TagTable = {
    0x01: ("STRUCTURE_TYPE", STRUCTURE_TYPE),
    0x02: ("VERSION", INTEGER),
    0x03: ("COIN_TYPE", INTEGER),
    0x04: ("APP", TEXT),
    0x05: ("TICKER", TEXT),
    0x06: ("MAGNITUDE", INTEGER),
    0x07: ("TUID", NESTED_TUID),
    0x08: ("SIGNATURE", HEX),
}

TRANSACTION_CHECK_TAGS: TagTable = {
    0x01: ("STRUCTURE_TYPE", STRUCTURE_TYPE),
    0x02: ("VERSION", INTEGER),
    0x15: ("DER_SIGNATURE", HEX),
    0x22: ("ADDRESS", TEXT),
    0x23: ("CHAIN_ID", INTEGER),
    0x27: ("TX_HASH", HEX),
    0x28: ("DOMAIN_HASH", HEX),
    0x80: ("NORMALIZED_RISK", INTEGER),
    0x81: ("NORMALIZED_CATEGORY", INTEGER),
    0x82: ("PROVIDER_MESSAGE", TEXT),
    0x83: ("TINY_URL", TEXT),
    0x84: ("SIMULATION_TYPE", INTEGER),
    0x85: ("ADDITIONAL_DATA", HEX),
}

GATING_TAGS: TagTable = {
    0x01: ("STRUCTURE_TYPE", STRUCTURE_TYPE),
    0x02: ("VERSION", INTEGER),
    0x15: ("DER_SIGNATURE", HEX),
    0x22: ("PROGRAM_ID", PUBKEY),
    0x40: ("DISCRIMINATOR", HEX),
    0x82: ("INTRO_MESSAGE", TEXT),
    0x83: ("TINY_URL", TEXT),
    0x84: ("TRANSACTION_TYPE", INTEGER),
}

INSTRUCTION_INFO_TAGS: TagTable = {
    0x00: ("VERSION", INTEGER),
    0x01: ("PROGRAM_ID", PUBKEY),
    0x02: ("DISCRIMINATOR", HEX),
    0x03: ("OPERATION_TYPE", TEXT),
    0x04: ("PROGRAM_NAME", TEXT),
    0x05: ("SUBSTRUCTURES_HASH", HEX),
    0x06: ("IDL_TYPE_POOL", HEX),
    0x07: ("IDL_ROOT_TYPE", INTEGER),
    0x08: ("MINT_ASSOC_ACCOUNT", INTEGER),
    0x09: ("MINT_ASSOC_MINT", INTEGER),
    0x0A: ("OWNER_ASSOC_ACCOUNT", INTEGER),
    0x0B: ("OWNER_ASSOC_OWNER", HEX),
    0x0C: ("ACCOUNT_SCHEMA", HEX),
    0x15: ("SIGNATURE", HEX),
}

ENUM_VARIANT_TAGS: TagTable = {
    0x01: ("STRUCT_TYPE", STRUCTURE_TYPE),
    0x02: ("STRUCT_VERSION", INTEGER),
    0x15: ("SIGNATURE", HEX),
    0x20: ("PROGRAM_ID", PUBKEY),
    0x21: ("ENUM_ID", TEXT),
    0x22: ("VARIANT_INDEX", INTEGER),
    0x23: ("VARIANT_NAME", TEXT),
    0x24: ("PAYLOAD_KIND", INTEGER),
    0x25: ("PAYLOAD", HEX),
}

TOKEN_ACCOUNT_STATE_TAGS: TagTable = {
    0x01: ("STRUCT_TYPE", STRUCTURE_TYPE),
    0x02: ("STRUCT_VERSION", INTEGER),
    0x12: ("CHALLENGE", CHALLENGE),
    0x15: ("SIGNATURE", HEX),
    0x20: ("ACCOUNT_ADDRESS", PUBKEY),
    0x21: ("MINT", PUBKEY),
    0x22: ("OWNER", PUBKEY),
    0x23: ("PRE_BALANCE", INTEGER),
    0x24: ("NATIVE_PRE_BALANCE", INTEGER),
}

ALT_RESOLUTION_TAGS: TagTable = {
    0x01: ("STRUCT_TYPE", STRUCTURE_TYPE),
    0x02: ("STRUCT_VERSION", INTEGER),
    0x12: ("CHALLENGE", CHALLENGE),
    0x15: ("SIGNATURE", HEX),
    0x20: ("ALT_ADDRESS", PUBKEY),
    0x21: ("ENTRY_INDEX", INTEGER),
    0x22: ("RESOLVED_ADDRESS", PUBKEY),
}

SUBSTRUCTURE_TYPE_NAMES = {
    0x00: "DISPLAY_FIELD",
    0x01: "VALUE_FLOW_PORT",
    0x02: "HIDE_RULE",
    0x03: "ACCOUNT_RESET",
}


class TlvError(Exception):
    pass


def _read_der_number(payload: bytes, position: int) -> Tuple[int, int]:
    if position >= len(payload):
        raise TlvError(f"truncated at offset {position}")
    first = payload[position]
    position += 1
    if first < 0x80:
        return first, position
    size = first & 0x7F
    if size == 0 or size > 4 or position + size > len(payload):
        raise TlvError(f"bad long form number at offset {position - 1}")
    return int.from_bytes(payload[position:position + size], "big"), position + size


def read_tlv(payload: bytes) -> Tuple[List[Tuple[int, bytes]], Optional[str]]:
    """Returns the (tag, value) pairs read, and an error text when the payload is malformed"""
    fields: List[Tuple[int, bytes]] = []
    position = 0
    try:
        while position < len(payload):
            tag, position = _read_der_number(payload, position)
            length, position = _read_der_number(payload, position)
            if position + length > len(payload):
                raise TlvError(f"tag 0x{tag:02x} announces {length} bytes, {len(payload) - position} left")
            fields.append((tag, payload[position:position + length]))
            position += length
    except TlvError as error:
        return fields, str(error)
    return fields, None


def _printable(value: bytes) -> bool:
    return all(0x20 <= byte <= 0x7E for byte in value)


def format_value(kind: str, value: bytes) -> str:
    if kind == TEXT and _printable(value):
        return f"'{value.decode()}'"
    elif kind == PUBKEY and len(value) == 32:
        return base58_encode(value)
    elif kind in ENUM_NAMES:
        number = int.from_bytes(value, "big")
        return f"0x{number:02x} ({ENUM_NAMES[kind].get(number, 'UNRECOGNIZED')})"
    elif kind == INTEGER and 0 < len(value) <= 8:
        return str(int.from_bytes(value, "big"))
    elif kind == CHALLENGE and 0 < len(value) <= 4:
        return f"0x{int.from_bytes(value, 'big'):08x}"
    elif len(value) == 0:
        return "(empty)"
    else:
        return value.hex()


def format_tlv(payload: bytes, table: TagTable, level: int) -> List[str]:
    fields, error = read_tlv(payload)
    lines = []
    for tag, value in fields:
        name, kind = table.get(tag, (f"tag 0x{tag:02x}", HEX))
        if kind == NESTED_TUID:
            lines.append(title(level, f"{name}:"))
            lines.extend(format_tlv(value, DYNAMIC_TOKEN_TUID_TAGS, level + 1))
        else:
            lines.append(item_str(level, name, format_value(kind, value)))
    if error is not None:
        lines.append(item_str(level, "TLV error", error))
        lines.append(item_str(level, "Raw payload", payload.hex()))
    return lines
