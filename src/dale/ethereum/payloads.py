"""Decoders of the payloads of the Ethereum application commands that are not TLV.

Each function returns the lines to display, or raises PayloadError when the payload does not have the expected layout.
"""

from typing import Dict, List

from dale.display import item_str
from dale.tlv import printable

from .encoding import PathError, format_address, format_derivation_path, parse_derivation_path
from .tlv import ENUM_NAMES, TRUSTED_NAME_SOURCE, TRUSTED_NAME_TYPE

MAX_DERIVATION_PATH_LENGTH = 10
CHAIN_ID_SIZE = 8
ADDRESS_SIZE = 20
SELECTOR_SIZE = 4
HASH_SIZE = 32
DER_SEQUENCE_TAG = 0x30
# The version and the type of the signed structures of NFT_INFORMATION and SET_PLUGIN
STRUCTURE_VERSION = 1
STRUCTURE_TYPE = 1

# The EIP-712 field types, as sent by the host in the type descriptor
EIP712_TYPE_NAMES = {0: "custom", 1: "int", 2: "uint", 3: "address", 4: "bool", 5: "string", 6: "bytes (fixed)",
                     7: "bytes (dynamic)"}
EIP712_TYPE_CUSTOM = 0
EIP712_TYPE_INT = 1
EIP712_TYPE_UINT = 2
EIP712_TYPE_FIXED_BYTES = 6
EIP712_ARRAY_BIT = 0x80
EIP712_SIZE_BIT = 0x40
EIP712_TYPE_MASK = 0x0F
# The kind of an array level of an EIP-712 V1 field definition
EIP712_ARRAY_DYNAMIC = 0
EIP712_ARRAY_FIXED = 1
# Where the callee and the spender of a calldata filter come from. The callee cannot be absent.
CALLDATA_SPENDER_PRESENCE = {0: "NONE", 1: "MESSAGE_FIELD", 2: "VERIFYING_CONTRACT"}
CALLDATA_CALLEE_PRESENCE = {0: "NONE, refused for the callee", 1: "MESSAGE_FIELD", 2: "VERIFYING_CONTRACT"}


class PayloadError(Exception):
    pass


class Cursor:
    def __init__(self, data: bytes):
        self.data = data
        self.position = 0

    def left(self) -> int:
        return len(self.data) - self.position

    def take(self, size: int, name: str = "data") -> bytes:
        if self.left() < size:
            raise PayloadError(f"{name} needs {size} bytes, {self.left()} left")
        value = self.data[self.position:self.position + size]
        self.position += size
        return value

    def u8(self, name: str = "byte") -> int:
        return self.take(1, name)[0]

    def u32(self, name: str = "u32") -> int:
        return int.from_bytes(self.take(4, name), "big")

    def u64(self, name: str = "u64") -> int:
        return int.from_bytes(self.take(8, name), "big")

    def rest(self) -> bytes:
        value = self.data[self.position:]
        self.position = len(self.data)
        return value

    def prefixed(self, name: str) -> bytes:
        return self.take(self.u8(f"{name} length"), name)


def _text(value: bytes) -> str:
    return f"'{value.decode()}'" if printable(value) else value.hex()


def derivation_path(cursor: Cursor) -> str:
    try:
        indexes, used = parse_derivation_path(cursor.data[cursor.position:])
    except PathError as error:
        raise PayloadError(str(error)) from error
    if not 1 <= len(indexes) <= MAX_DERIVATION_PATH_LENGTH:
        raise PayloadError(f"derivation path of {len(indexes)} indexes, expected 1 to {MAX_DERIVATION_PATH_LENGTH}")
    cursor.take(used, "derivation path")
    return format_derivation_path(indexes)


def _der_signature(cursor: Cursor) -> bytes:
    signature = cursor.rest()
    if len(signature) < 2 or signature[0] != DER_SEQUENCE_TAG or signature[1] + 2 != len(signature):
        raise PayloadError("the signature is not a DER sequence")
    return signature


def _no_more(cursor: Cursor) -> None:
    """For the payloads whose extra bytes the application refuses"""
    if cursor.left():
        raise PayloadError(f"{cursor.left()} unexpected bytes: {cursor.rest().hex()}")


def ignored_rest(cursor: Cursor) -> List[str]:
    """For the payloads whose extra bytes the application ignores"""
    if cursor.left():
        return [item_str(1, "Ignored data", cursor.rest().hex())]
    return []


def public_key_request(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    lines = [item_str(1, "Derivation path", derivation_path(cursor))]
    if cursor.left() == CHAIN_ID_SIZE:
        lines.append(item_str(1, "Chain ID", cursor.u64("chain ID")))
    _no_more(cursor)
    return lines


def eth2_public_key_request(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    return [item_str(1, "Derivation path", derivation_path(cursor))] + ignored_rest(cursor)


def erc20_information(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    ticker = cursor.prefixed("ticker")
    address = cursor.take(ADDRESS_SIZE, "address")
    decimals = cursor.u32("decimals")
    chain_id = cursor.u32("chain ID")
    return [item_str(1, "Ticker", _text(ticker)), item_str(1, "Address", format_address(address)),
            item_str(1, "Decimals", decimals), item_str(1, "Chain ID", chain_id),
            item_str(1, "Signature", _der_signature(cursor).hex())]


def external_plugin(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    name = cursor.prefixed("plugin name")
    address = cursor.take(ADDRESS_SIZE, "contract address")
    selector = cursor.take(SELECTOR_SIZE, "selector")
    return [item_str(1, "Plugin name", _text(name)), item_str(1, "Contract address", format_address(address)),
            item_str(1, "Selector", "0x" + selector.hex()), item_str(1, "Signature", _der_signature(cursor).hex())]


def _signed_structure_header(cursor: Cursor) -> None:
    if cursor.u8("type") != STRUCTURE_TYPE or cursor.u8("version") != STRUCTURE_VERSION:
        raise PayloadError(f"the type and the version are not {STRUCTURE_TYPE} and {STRUCTURE_VERSION}")


def _signed_structure_trailer(cursor: Cursor, strict: bool) -> List[str]:
    """strict: the application refuses extra bytes, else it ignores them"""
    key_id = cursor.u8("key ID")
    algorithm = cursor.u8("algorithm")
    signature = cursor.prefixed("signature")
    lines = [item_str(1, "Key ID", key_id), item_str(1, "Algorithm", algorithm),
             item_str(1, "Signature", signature.hex())]
    if strict:
        _no_more(cursor)
        return lines
    return lines + ignored_rest(cursor)


def nft_information(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    _signed_structure_header(cursor)
    name = cursor.prefixed("collection name")
    address = cursor.take(ADDRESS_SIZE, "address")
    chain_id = cursor.u64("chain ID")
    return [item_str(1, "Collection name", _text(name)), item_str(1, "Address", format_address(address)),
            item_str(1, "Chain ID", chain_id)] + _signed_structure_trailer(cursor, strict=True)


def set_plugin(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    _signed_structure_header(cursor)
    name = cursor.prefixed("plugin name")
    address = cursor.take(ADDRESS_SIZE, "address")
    selector = cursor.take(SELECTOR_SIZE, "selector")
    chain_id = cursor.u64("chain ID")
    return [item_str(1, "Plugin name", _text(name)), item_str(1, "Address", format_address(address)),
            item_str(1, "Selector", "0x" + selector.hex()), item_str(1, "Chain ID", chain_id)
            ] + _signed_structure_trailer(cursor, strict=False)


def privacy_operation(payload: bytes, shared_secret: bool) -> List[str]:
    cursor = Cursor(payload)
    lines = [item_str(1, "Derivation path", derivation_path(cursor))]
    if shared_secret:
        lines.append(item_str(1, "Peer public key", cursor.take(HASH_SIZE, "peer public key").hex()))
    return lines + ignored_rest(cursor)


def eth2_withdrawal_index(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    index = cursor.u32("index")
    _no_more(cursor)
    return [item_str(1, "Withdrawal index", index)]


def eip712_v0_sign(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    path = derivation_path(cursor)
    domain_hash = cursor.take(HASH_SIZE, "domain hash")
    message_hash = cursor.take(HASH_SIZE, "message hash")
    return [item_str(1, "Derivation path", path), item_str(1, "Domain hash", domain_hash.hex()),
            item_str(1, "Message hash", message_hash.hex())] + ignored_rest(cursor)


def eip712_v1_sign(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    return [item_str(1, "Derivation path", derivation_path(cursor))] + ignored_rest(cursor)


def eip712_struct_name(payload: bytes) -> List[str]:
    if not payload or not printable(payload):
        raise PayloadError("the name is empty or not printable")
    return [item_str(1, "Struct name", f"'{payload.decode()}'")]


def eip712_struct_field_definition(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    descriptor = cursor.u8("type descriptor")
    kind = descriptor & EIP712_TYPE_MASK
    if kind not in EIP712_TYPE_NAMES:
        raise PayloadError(f"unknown type {kind}")
    type_name = EIP712_TYPE_NAMES[kind]
    if kind == EIP712_TYPE_CUSTOM:
        type_name = cursor.prefixed("struct type name").decode(errors="replace")
    if descriptor & EIP712_SIZE_BIT:
        size = cursor.u8("type size")
        if kind in (EIP712_TYPE_INT, EIP712_TYPE_UINT):
            type_name = f"{type_name}{size * 8}"
        elif kind == EIP712_TYPE_FIXED_BYTES:
            type_name = f"bytes{size}"
        else:
            type_name = f"{type_name} (size {size})"
    if descriptor & EIP712_ARRAY_BIT:
        for _ in range(cursor.u8("array level count")):
            level = cursor.u8("array level")
            if level == EIP712_ARRAY_FIXED:
                type_name += f"[{cursor.u8('array size')}]"
            elif level == EIP712_ARRAY_DYNAMIC:
                type_name += "[]"
            else:
                raise PayloadError(f"unknown array level kind {level}")
    key = cursor.prefixed("key name")
    _no_more(cursor)
    return [item_str(1, "Field", f"{type_name} {key.decode(errors='replace')}")]


def eip712_array_size(payload: bytes) -> List[str]:
    if len(payload) != 1:
        raise PayloadError(f"the array size is 1 byte, got {len(payload)}")
    return [item_str(1, "Array size", payload[0])]


def eip712_field_value(payload: bytes) -> List[str]:
    """The value is prefixed by its length on 2 bytes"""
    cursor = Cursor(payload)
    size = int.from_bytes(cursor.take(2, "value length"), "big")
    value = cursor.rest()
    lines = [item_str(1, "Value", value.hex() if value else "(empty)")]
    if value and printable(value):
        lines.append(item_str(1, "Value as text", f"'{value.decode()}'"))
    if len(value) != size:
        lines.append(item_str(1, "Length mismatch", f"announced {size} bytes, got {len(value)}"))
    return lines


def eip712_message_info(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    name = cursor.prefixed("display name")
    count = cursor.u8("filters count")
    signature = cursor.prefixed("signature")
    _no_more(cursor)
    return [item_str(1, "Display name", _text(name)), item_str(1, "Filters count", count),
            item_str(1, "Signature", signature.hex())]


def _filter_signature(cursor: Cursor) -> List[str]:
    """The signature that ends every EIP-712 filter"""
    signature = cursor.prefixed("signature")
    _no_more(cursor)
    return [item_str(1, "Signature", signature.hex())]


def _flag(value: int) -> str:
    """The application reads these flags as C booleans: any value other than 0 is true"""
    return {0: "false", 1: "true"}.get(value, f"true (0x{value:02x})")


def _named(names: Dict[int, str], value: int) -> str:
    return f"0x{value:02x} ({names.get(value, 'UNRECOGNIZED')})"


def eip712_calldata_param_filter(payload: bytes) -> List[str]:
    """The filters of a parameter of a calldata: value, callee, chain ID, selector, amount, spender"""
    cursor = Cursor(payload)
    lines = [item_str(1, "Calldata index", cursor.u8("calldata index"))]
    return lines + _filter_signature(cursor)


def eip712_calldata_info(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    lines = [item_str(1, "Calldata index", cursor.u8("calldata index")),
             item_str(1, "Value filter", _flag(cursor.u8("value flag"))),
             item_str(1, "Callee filter", _named(CALLDATA_CALLEE_PRESENCE, cursor.u8("callee flag"))),
             item_str(1, "Chain ID filter", _flag(cursor.u8("chain ID flag"))),
             item_str(1, "Selector filter", _flag(cursor.u8("selector flag"))),
             item_str(1, "Amount filter", _flag(cursor.u8("amount flag"))),
             item_str(1, "Spender filter", _named(CALLDATA_SPENDER_PRESENCE, cursor.u8("spender flag")))]
    return lines + _filter_signature(cursor)


def eip712_trusted_name_filter(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    name = cursor.prefixed("display name")
    types = cursor.prefixed("name types")
    sources = cursor.prefixed("name sources")
    lines = [item_str(1, "Display name", _text(name)),
             item_str(1, "Name types", ", ".join(_named(ENUM_NAMES[TRUSTED_NAME_TYPE], t) for t in types)),
             item_str(1, "Name sources", ", ".join(_named(ENUM_NAMES[TRUSTED_NAME_SOURCE], s) for s in sources))]
    return lines + _filter_signature(cursor)


def eip712_display_name_filter(payload: bytes) -> List[str]:
    """The filters made of a display name only: date / time, raw field"""
    cursor = Cursor(payload)
    lines = [item_str(1, "Display name", _text(cursor.prefixed("display name")))]
    return lines + _filter_signature(cursor)


def eip712_amount_join_token(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    lines = [item_str(1, "Join identifier", cursor.u8("join identifier"))]
    return lines + _filter_signature(cursor)


def eip712_amount_join_value(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    lines = [item_str(1, "Display name", _text(cursor.prefixed("display name"))),
             item_str(1, "Join identifier", cursor.u8("join identifier"))]
    return lines + _filter_signature(cursor)


def eip712_discarded_path(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    path = cursor.prefixed("path")
    return [item_str(1, "Discarded path", _text(path))] + ignored_rest(cursor)
