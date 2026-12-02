"""Parser for Solana transaction messages and off-chain messages.

This module has no dependency on the rest of dale. It follows the byte layouts that the Solana application parses
(app-solana libsol/parser.c). On a malformed input it raises MessageError, which carries what was decoded before the
error.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

OFFCHAIN_SIGNING_DOMAIN = b"\xffsolana offchain"
PUBKEY_SIZE = 32
HASH_SIZE = 32
HARDENED = 0x80000000
VERSION_PREFIX_BIT = 0x80
V1_INSTRUCTION_HEADER_SIZE = 4

CONFIG_PRIORITY_FEE_BITS = 0x03
CONFIG_COMPUTE_UNIT_LIMIT_BIT = 0x04
CONFIG_LOADED_ACCOUNTS_DATA_SIZE_LIMIT_BIT = 0x08
CONFIG_HEAP_SIZE_BIT = 0x10
CONFIG_KNOWN_BITS = CONFIG_PRIORITY_FEE_BITS | CONFIG_COMPUTE_UNIT_LIMIT_BIT
CONFIG_KNOWN_BITS |= CONFIG_LOADED_ACCOUNTS_DATA_SIZE_LIMIT_BIT | CONFIG_HEAP_SIZE_BIT


class MessageError(Exception):
    def __init__(self, reason: str, partial=None):
        super().__init__(reason)
        self.reason = reason
        self.partial = partial


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.position = 0

    @property
    def remaining(self) -> int:
        return len(self.data) - self.position

    def take(self, size: int) -> bytes:
        if size > self.remaining:
            raise MessageError(f"need {size} bytes at offset {self.position}, only {self.remaining} left")
        chunk = self.data[self.position:self.position + size]
        self.position += size
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "little")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "little")

    def compact_u16(self) -> int:
        """Solana short vector length: 1 to 3 bytes, 7 bits each, little endian"""
        value = 0
        for index in range(3):
            byte = self.u8()
            value |= (byte & 0x7F) << (7 * index)
            if not byte & 0x80:
                break
        return value


@dataclass
class Instruction:
    program_index: int
    account_indexes: List[int]
    data: bytes


@dataclass
class LookupTable:
    address: bytes
    writable_indexes: List[int]
    readonly_indexes: List[int]


@dataclass
class Account:
    index: int
    key: Optional[bytes]
    signer: bool
    writable: bool
    lookup_table: Optional[bytes] = None
    lookup_entry: Optional[int] = None


@dataclass
class TransactionConfig:
    priority_fee_lamports: Optional[int] = None
    compute_unit_limit: Optional[int] = None
    loaded_accounts_data_size_limit: Optional[int] = None
    heap_size: Optional[int] = None


@dataclass
class Message:
    version: str = ""
    required_signatures: int = 0
    readonly_signed: int = 0
    readonly_unsigned: int = 0
    static_keys: List[bytes] = field(default_factory=list)
    blockhash: bytes = b""
    config: Optional[TransactionConfig] = None
    instructions: List[Instruction] = field(default_factory=list)
    lookup_tables: List[LookupTable] = field(default_factory=list)
    accounts: List[Account] = field(default_factory=list)


def _static_account(message: Message, index: int) -> Account:
    static_count = len(message.static_keys)
    signer = index < message.required_signatures
    if signer:
        writable = index < message.required_signatures - message.readonly_signed
    else:
        writable = index < static_count - message.readonly_unsigned
    return Account(index, message.static_keys[index], signer, writable)


def _loaded_accounts(message: Message) -> List[Account]:
    """Accounts loaded from lookup tables: every writable one of every table first, then the readonly ones"""
    loaded: List[Account] = []
    index = len(message.static_keys)
    for table in message.lookup_tables:
        for entry in table.writable_indexes:
            loaded.append(Account(index, None, False, True, table.address, entry))
            index += 1
    for table in message.lookup_tables:
        for entry in table.readonly_indexes:
            loaded.append(Account(index, None, False, False, table.address, entry))
            index += 1
    return loaded


def _check_counts(message: Message) -> None:
    static_count = len(message.static_keys)
    if message.required_signatures > static_count:
        raise MessageError("more required signatures than accounts", message)
    if message.readonly_signed > message.required_signatures:
        raise MessageError("more readonly signers than signers", message)
    if message.readonly_unsigned > static_count - message.required_signatures:
        raise MessageError("more readonly unsigned accounts than unsigned accounts", message)


def _parse_config(reader: Reader, mask: int) -> TransactionConfig:
    if mask & ~CONFIG_KNOWN_BITS:
        raise MessageError(f"unknown config mask bits 0x{mask & ~CONFIG_KNOWN_BITS:x}")
    priority_bits = mask & CONFIG_PRIORITY_FEE_BITS
    if priority_bits not in (0, CONFIG_PRIORITY_FEE_BITS):
        raise MessageError("only one of the two priority fee bits is set")
    config = TransactionConfig()
    if priority_bits:
        config.priority_fee_lamports = reader.u64()
    if mask & CONFIG_COMPUTE_UNIT_LIMIT_BIT:
        config.compute_unit_limit = reader.u32()
    if mask & CONFIG_LOADED_ACCOUNTS_DATA_SIZE_LIMIT_BIT:
        config.loaded_accounts_data_size_limit = reader.u32()
    if mask & CONFIG_HEAP_SIZE_BIT:
        config.heap_size = reader.u32()
    return config


def _parse_v1(reader: Reader, message: Message) -> None:
    message.required_signatures = reader.u8()
    message.readonly_signed = reader.u8()
    message.readonly_unsigned = reader.u8()
    config_mask = reader.u32()
    message.blockhash = reader.take(HASH_SIZE)
    instruction_count = reader.u8()
    account_count = reader.u8()
    message.static_keys = [reader.take(PUBKEY_SIZE) for _ in range(account_count)]
    message.accounts = [_static_account(message, index) for index in range(account_count)]
    _check_counts(message)
    try:
        message.config = _parse_config(reader, config_mask)
    except MessageError as error:
        raise MessageError(error.reason, message)
    headers = [reader.take(V1_INSTRUCTION_HEADER_SIZE) for _ in range(instruction_count)]
    for header in headers:
        accounts_length = header[1]
        data_length = int.from_bytes(header[2:4], "little")
        account_indexes = list(reader.take(accounts_length))
        message.instructions.append(Instruction(header[0], account_indexes, reader.take(data_length)))


def _parse_lookup_tables(reader: Reader) -> List[LookupTable]:
    tables = []
    for _ in range(reader.compact_u16()):
        address = reader.take(PUBKEY_SIZE)
        writable = list(reader.take(reader.compact_u16()))
        readonly = list(reader.take(reader.compact_u16()))
        tables.append(LookupTable(address, writable, readonly))
    return tables


def _parse_legacy_or_v0(reader: Reader, message: Message) -> None:
    message.required_signatures = reader.u8()
    message.readonly_signed = reader.u8()
    message.readonly_unsigned = reader.u8()
    account_count = reader.compact_u16()
    message.static_keys = [reader.take(PUBKEY_SIZE) for _ in range(account_count)]
    message.accounts = [_static_account(message, index) for index in range(account_count)]
    _check_counts(message)
    message.blockhash = reader.take(HASH_SIZE)
    for _ in range(reader.compact_u16()):
        program_index = reader.u8()
        account_indexes = list(reader.take(reader.compact_u16()))
        data = reader.take(reader.compact_u16())
        message.instructions.append(Instruction(program_index, account_indexes, data))
    if message.version == "v0":
        message.lookup_tables = _parse_lookup_tables(reader)
        message.accounts.extend(_loaded_accounts(message))


def parse_message(data: bytes) -> Message:
    """Parses a legacy, v0 or v1 message (the serialized transaction without its signatures)"""
    message = Message()
    reader = Reader(data)
    try:
        first_byte = data[0] if data else None
        if first_byte is None:
            raise MessageError("empty message")
        if not first_byte & VERSION_PREFIX_BIT:
            message.version = "legacy"
        elif first_byte == 0x80:
            message.version = "v0"
            reader.take(1)
        elif first_byte == 0x81:
            message.version = "v1"
            reader.take(1)
        else:
            raise MessageError(f"unsupported version byte 0x{first_byte:02x}")
        if message.version == "v1":
            _parse_v1(reader, message)
        else:
            _parse_legacy_or_v0(reader, message)
        if reader.remaining:
            raise MessageError(f"{reader.remaining} trailing bytes")
    except MessageError as error:
        raise MessageError(error.reason, message)
    return message


@dataclass
class OffchainMessage:
    version: int = -1
    application_domain: Optional[bytes] = None
    format: Optional[int] = None
    signers: List[bytes] = field(default_factory=list)
    text: bytes = b""


def parse_offchain_message(data: bytes) -> OffchainMessage:
    """Parses an off-chain message, version 0 or 1"""
    message = OffchainMessage()
    reader = Reader(data)
    try:
        if reader.take(len(OFFCHAIN_SIGNING_DOMAIN)) != OFFCHAIN_SIGNING_DOMAIN:
            raise MessageError("wrong signing domain")
        message.version = reader.u8()
        if message.version == 0:
            message.application_domain = reader.take(PUBKEY_SIZE)
            message.format = reader.u8()
        elif message.version != 1:
            raise MessageError(f"unsupported off-chain message version {message.version}")
        message.signers = [reader.take(PUBKEY_SIZE) for _ in range(reader.u8())]
        if not message.signers:
            raise MessageError("no signer")
        if message.version == 1:
            for index in range(1, len(message.signers)):
                if message.signers[index - 1] >= message.signers[index]:
                    raise MessageError("signers are not in strictly ascending order")
            message.text = reader.take(reader.remaining)
        else:
            declared_length = reader.u16()
            message.text = reader.take(reader.remaining)
            if declared_length != len(message.text):
                raise MessageError(f"declared message length {declared_length}, actual {len(message.text)}")
    except MessageError as error:
        raise MessageError(error.reason, message)
    return message


def parse_derivation_path(data: bytes) -> Tuple[List[int], int]:
    """Returns the indexes and the number of bytes used: one count byte, then one big endian u32 per index"""
    reader = Reader(data)
    count = reader.u8()
    indexes = [int.from_bytes(reader.take(4), "big") for _ in range(count)]
    return indexes, reader.position


def format_derivation_path(indexes: List[int]) -> str:
    parts = []
    for index in indexes:
        if index & HARDENED:
            parts.append(f"{index & ~HARDENED}'")
        else:
            parts.append(str(index))
    return "/".join(parts)
