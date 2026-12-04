"""Decoder of the transactions that the host sends to the Ethereum application for signing (RLP).

The device receives the payload to sign, so the signature fields are absent: a legacy transaction has at most the
EIP-155 placeholders (chain ID, empty r, empty s), and a typed transaction is the type byte followed by the RLP list of
its fields. No dependency on the rest of dale.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Union

# An RLP item: a string of bytes, or a list of items
RlpItem = Union[bytes, List["RlpItem"]]

LEGACY = 0x00
EIP2930 = 0x01
EIP1559 = 0x02
EIP7702 = 0x04

TYPE_NAMES = {
    LEGACY: "Legacy",
    EIP2930: "EIP-2930 (access list)",
    EIP1559: "EIP-1559 (dynamic fee)",
    EIP7702: "EIP-7702 (set code)",
}

# In the first byte of the payload, up to this value it is a transaction type, above it is the start of a legacy list
MAX_TYPE = 0x7F
STRING_SHORT_BASE = 0x80
STRING_LONG_BASE = 0xB7
LIST_SHORT_BASE = 0xC0
LIST_LONG_BASE = 0xF7
ADDRESS_SIZE = 20
MAX_DEPTH = 4
# The smallest size that the long form of an RLP header encodes, smaller sizes have the short form
LONG_SIZE_MIN = 56

# The names of the fields, in order, of each transaction type. Legacy has the EIP-155 placeholders after them.
LEGACY_FIELDS = ("nonce", "gas_price", "gas_limit", "to", "value", "data")
EIP2930_FIELDS = ("chain_id", "nonce", "gas_price", "gas_limit", "to", "value", "data", "access_list")
EIP1559_FIELDS = ("chain_id", "nonce", "max_priority_fee_per_gas", "max_fee_per_gas", "gas_limit", "to", "value",
                  "data", "access_list")
EIP7702_FIELDS = EIP1559_FIELDS + ("authorization_list",)
TYPED_FIELDS = {EIP2930: EIP2930_FIELDS, EIP1559: EIP1559_FIELDS, EIP7702: EIP7702_FIELDS}

LEGACY_EIP155_FIELD_COUNT = len(LEGACY_FIELDS) + 3
AUTHORIZATION_FIELD_COUNT = 6


class RlpError(Exception):
    pass


@dataclass
class AccessListEntry:
    address: bytes
    storage_keys: List[bytes]


@dataclass
class Authorization:
    chain_id: int
    address: bytes
    nonce: int
    y_parity: int
    r: bytes
    s: bytes


@dataclass
class Transaction:
    tx_type: int
    chain_id: Optional[int] = None
    nonce: Optional[int] = None
    gas_price: Optional[int] = None
    max_priority_fee_per_gas: Optional[int] = None
    max_fee_per_gas: Optional[int] = None
    gas_limit: Optional[int] = None
    # None: not decoded yet. b"": contract creation
    to: Optional[bytes] = None
    value: Optional[int] = None
    data: Optional[bytes] = None
    access_list: Optional[List[AccessListEntry]] = None
    authorization_list: Optional[List[Authorization]] = None
    # The legacy EIP-155 placeholders were present, with the chain ID in them
    eip155: bool = False
    # A whole legacy transaction without the EIP-155 placeholders. False when the list is cut before its end.
    unprotected: bool = False
    # What is wrong with the content that was decoded, without stopping the decoding
    warnings: List[str] = field(default_factory=list)


class TransactionError(Exception):
    """The payload is not a transaction. partial has the fields decoded before the problem, if the type is known."""

    def __init__(self, reason: str, partial: Optional[Transaction] = None):
        super().__init__(reason)
        self.reason = reason
        self.partial = partial


def _header(data: bytes, position: int, warnings: Optional[List[str]] = None) -> Tuple[bool, int, int]:
    """Returns (is a list, offset of the content, size of the content) of the item that starts at position.
    The encodings that are not canonical, which the application refuses, are added to warnings."""
    if position >= len(data):
        raise RlpError(f"truncated at offset {position}")
    first = data[position]
    start = position
    position += 1
    if first < STRING_SHORT_BASE:
        return False, position - 1, 1
    elif first < LIST_SHORT_BASE:
        is_list, short_base, long_base = False, STRING_SHORT_BASE, STRING_LONG_BASE
    else:
        is_list, short_base, long_base = True, LIST_SHORT_BASE, LIST_LONG_BASE
    if first <= long_base:
        size = first - short_base
        single_byte = not is_list and size == 1 and position < len(data)
        if warnings is not None and single_byte and data[position] < STRING_SHORT_BASE:
            warnings.append(f"Non-canonical RLP at offset {start}: a byte below 0x80 encoded as a string")
        return is_list, position, size
    size_of_size = first - long_base
    if position + size_of_size > len(data):
        raise RlpError(f"truncated length at offset {position}")
    size = int.from_bytes(data[position:position + size_of_size], "big")
    if warnings is not None:
        if data[position] == 0:
            warnings.append(f"Non-canonical RLP at offset {start}: a length with a leading zero byte")
        elif size < LONG_SIZE_MIN:
            warnings.append(f"Non-canonical RLP at offset {start}: the long form for a size of {size} bytes")
    return is_list, position + size_of_size, size


def item_size(data: bytes) -> Optional[int]:
    """The size of the RLP item that starts data, or None when data is too short to tell"""
    try:
        _, offset, size = _header(data, 0)
    except RlpError:
        return None
    return offset + size


def transaction_size(payload: bytes) -> Optional[int]:
    """The size of the whole transaction (type byte included) that starts payload, or None when it is not known yet"""
    if not payload:
        return None
    prefix = 0
    if payload[0] <= MAX_TYPE:
        prefix = 1
    size = item_size(payload[prefix:])
    return None if size is None else prefix + size


def decode_rlp(data: bytes, position: int = 0, depth: int = 0,
               warnings: Optional[List[str]] = None) -> Tuple[RlpItem, int]:
    """Returns the item that starts at position and the position after it"""
    if depth > MAX_DEPTH:
        raise RlpError(f"lists nested more than {MAX_DEPTH} levels at offset {position}")
    is_list, offset, size = _header(data, position, warnings)
    end = offset + size
    if end > len(data):
        raise RlpError(f"item at offset {position} announces {size} bytes, {len(data) - offset} left")
    if not is_list:
        return data[offset:end], end
    items: List[RlpItem] = []
    while offset < end:
        item, offset = decode_rlp(data[:end], offset, depth + 1, warnings)
        items.append(item)
    return items, end


def _bytes(item: RlpItem, name: str) -> bytes:
    if not isinstance(item, bytes):
        raise TransactionError(f"{name} is a list, a string was expected")
    return item


def _integer(item: RlpItem, name: str, warnings: Optional[List[str]] = None) -> int:
    value = _bytes(item, name)
    if warnings is not None and value[:1] == b"\x00":
        warnings.append(f"Non-canonical RLP: {name} has a leading zero byte")
    return int.from_bytes(value, "big")


def _items(item: RlpItem, name: str) -> List[RlpItem]:
    if isinstance(item, bytes):
        raise TransactionError(f"{name} is a string, a list was expected")
    return item


def _access_list(item: RlpItem) -> List[AccessListEntry]:
    entries = []
    for entry in _items(item, "access_list"):
        parts = _items(entry, "access list entry")
        if len(parts) != 2:
            raise TransactionError(f"access list entry has {len(parts)} fields instead of 2")
        keys = [_bytes(key, "storage key") for key in _items(parts[1], "storage keys")]
        entries.append(AccessListEntry(_bytes(parts[0], "access list address"), keys))
    return entries


def _authorization_list(item: RlpItem) -> List[Authorization]:
    authorizations = []
    for entry in _items(item, "authorization_list"):
        parts = _items(entry, "authorization")
        if len(parts) != AUTHORIZATION_FIELD_COUNT:
            raise TransactionError(
                f"authorization has {len(parts)} fields instead of {AUTHORIZATION_FIELD_COUNT}")
        authorizations.append(Authorization(_integer(parts[0], "authorization chain ID"),
                                            _bytes(parts[1], "authorization address"),
                                            _integer(parts[2], "authorization nonce"),
                                            _integer(parts[3], "authorization y parity"),
                                            _bytes(parts[4], "authorization r"),
                                            _bytes(parts[5], "authorization s")))
    return authorizations


def _store(tx: Transaction, name: str, item: RlpItem) -> None:
    if name in ("to", "data"):
        value = _bytes(item, name)
        if name == "to" and len(value) not in (0, ADDRESS_SIZE):
            tx.to = value
            raise TransactionError(f"to is {len(value)} bytes, expected 0 or {ADDRESS_SIZE}", tx)
        setattr(tx, name, value)
    elif name == "access_list":
        tx.access_list = _access_list(item)
    elif name == "authorization_list":
        tx.authorization_list = _authorization_list(item)
    else:
        setattr(tx, name, _integer(item, name, tx.warnings))


def _legacy(items: List[RlpItem], tx: Transaction) -> None:
    if len(items) not in (len(LEGACY_FIELDS), LEGACY_EIP155_FIELD_COUNT):
        expected = f"{len(LEGACY_FIELDS)} or {LEGACY_EIP155_FIELD_COUNT}"
        raise TransactionError(f"legacy transaction has {len(items)} fields instead of {expected}", tx)
    for name, item in zip(LEGACY_FIELDS, items):
        _store(tx, name, item)
    if len(items) == LEGACY_EIP155_FIELD_COUNT:
        tx.eip155 = True
        chain_id = _bytes(items[len(LEGACY_FIELDS)], "chain_id")
        tx.chain_id = _integer(chain_id, "chain_id", tx.warnings)
        if chain_id == b"":
            tx.warnings.append("The EIP-155 chain ID is empty: the application refuses a transaction without replay "
                               "protection")
        for placeholder in items[len(LEGACY_FIELDS) + 1:]:
            if _bytes(placeholder, "EIP-155 placeholder") != b"":
                tx.warnings.append("The EIP-155 placeholders for r and s are not empty")
                break
    else:
        tx.unprotected = True
        tx.warnings.append("No EIP-155 fields: the application waits for the chain ID and the empty r and s, and "
                           "does not sign without them")


def _typed(items: List[RlpItem], tx: Transaction) -> None:
    names = TYPED_FIELDS[tx.tx_type]
    if len(items) != len(names):
        raise TransactionError(f"{TYPE_NAMES[tx.tx_type]} transaction has {len(items)} fields instead of {len(names)}",
                               tx)
    for name, item in zip(names, items):
        _store(tx, name, item)
    if tx.tx_type == EIP7702:
        if tx.to == b"":
            tx.warnings.append("An EIP-7702 transaction must have a destination")
        if tx.authorization_list == []:
            tx.warnings.append("An EIP-7702 transaction must have at least one authorization")


def _field_names(tx_type: int) -> Tuple[str, ...]:
    return LEGACY_FIELDS if tx_type == LEGACY else TYPED_FIELDS[tx_type]


def _decode_fields(payload: bytes, position: int, tx: Transaction) -> List[RlpItem]:
    """The items of the transaction list, one at a time: when one is malformed, the fields decoded before it are
    stored in tx, and TransactionError is raised"""
    try:
        is_list, offset, size = _header(payload, position, tx.warnings)
    except RlpError as error:
        raise TransactionError(str(error), tx) from error
    if not is_list:
        raise TransactionError("the transaction is a string, a list was expected", tx)
    end = offset + size
    available = payload[:end]
    items: List[RlpItem] = []
    try:
        while offset < min(end, len(payload)):
            item, offset = decode_rlp(available, offset, 1, tx.warnings)
            items.append(item)
        if end > len(payload):
            raise RlpError(f"the transaction announces {size} bytes, {len(payload) - (end - size)} received")
    except RlpError as error:
        try:
            for name, item in zip(_field_names(tx.tx_type), items):
                _store(tx, name, item)
        except TransactionError:
            # A field received before the RLP error is wrong too: the RLP error comes first in the payload
            pass
        raise TransactionError(str(error), tx) from error
    if end != len(payload):
        tx.warnings.append(f"{len(payload) - end} unexpected bytes after the transaction")
    return items


def parse_transaction(payload: bytes) -> Transaction:
    """Decodes the whole payload (type byte included for a typed transaction), or raises TransactionError"""
    if not payload:
        raise TransactionError("empty transaction")
    tx_type = LEGACY
    position = 0
    if payload[0] <= MAX_TYPE:
        tx_type = payload[0]
        position = 1
        if tx_type not in TYPED_FIELDS:
            raise TransactionError(f"unsupported transaction type 0x{tx_type:02x}")
    tx = Transaction(tx_type)
    items = _decode_fields(payload, position, tx)
    try:
        if tx_type == LEGACY:
            _legacy(items, tx)
        else:
            _typed(items, tx)
    except TransactionError as error:
        if error.partial is None:
            error.partial = tx
        raise
    return tx
