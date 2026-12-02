from enum import IntEnum
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple, Type

from dale.base import Command, Factory, Response

from . import tlv
from .message import (HARDENED, Account, Message, MessageError, OffchainMessage, format_derivation_path,
                      parse_derivation_path, parse_message, parse_offchain_message)
from .programs import decode_instruction
from ..display import item_str, summary, title
from ..utils import base58_encode

SOLANA_CLA = 0xE0

P2_EXTEND = 0x01
P2_MORE = 0x02
P2_IS_ATA_OR_TOKEN_ACCOUNT = 0x08
P2_KNOWN_BITS = P2_EXTEND | P2_MORE | P2_IS_ATA_OR_TOKEN_ACCOUNT

SOLANA_PURPOSE = 44 | HARDENED
SOLANA_COIN_TYPE = 501 | HARDENED
MIN_DERIVATION_PATH_LENGTH = 2
MAX_DERIVATION_PATH_LENGTH = 5


class Ins(IntEnum):
    GET_APP_CONFIGURATION = 0x04
    GET_PUBKEY = 0x05
    SIGN_TRANSACTION = 0x06
    SIGN_OFFCHAIN_MESSAGE = 0x07
    SIGN_TRANSACTION_PREVIEW = 0x08
    SIGN_TRANSACTION_DELAYED = 0x09
    START_GENERIC_CLEAR_SIGNING = 0x0A
    PROMPT_UI_DISPLAY = 0x0B
    FINALIZE_GENERIC_CLEAR_SIGNING = 0x0C
    GET_CHALLENGE = 0x20
    PROVIDE_TRUSTED_NAME_TOKEN_ACCOUNT = 0x21
    PROVIDE_DYNAMIC_TOKEN = 0x22
    PROVIDE_TRANSACTION_CHECK = 0x23
    PROVIDE_INSTRUCTION_INFO = 0x24
    PROVIDE_INSTRUCTION_SUBSTRUCTURE = 0x25
    PROVIDE_ENUM_VARIANT = 0x26
    PROVIDE_TOKEN_ACCOUNT_STATE = 0x27
    PROVIDE_ALT_RESOLUTION = 0x28
    PROVIDE_TRUSTED_NAME = 0x29
    PROVIDE_GATING_DESCRIPTOR = 0x2A


KNOWN_INS = set(int(value) for value in Ins)

TRANSACTION_INS = (Ins.SIGN_TRANSACTION, Ins.SIGN_TRANSACTION_PREVIEW, Ins.SIGN_TRANSACTION_DELAYED,
                   Ins.START_GENERIC_CLEAR_SIGNING)

DESCRIPTOR_INS = (Ins.PROVIDE_TRUSTED_NAME_TOKEN_ACCOUNT, Ins.PROVIDE_DYNAMIC_TOKEN, Ins.PROVIDE_TRANSACTION_CHECK,
                  Ins.PROVIDE_INSTRUCTION_INFO, Ins.PROVIDE_INSTRUCTION_SUBSTRUCTURE, Ins.PROVIDE_ENUM_VARIANT,
                  Ins.PROVIDE_TOKEN_ACCOUNT_STATE, Ins.PROVIDE_ALT_RESOLUTION, Ins.PROVIDE_TRUSTED_NAME,
                  Ins.PROVIDE_GATING_DESCRIPTOR)

# The (tag, value) that identifies each descriptor: its structure type, or its version for the instruction info
DESCRIPTOR_MARKERS: Dict[int, Tuple[int, bytes]] = {
    Ins.PROVIDE_TRUSTED_NAME_TOKEN_ACCOUNT: (0x01, b"\x03"),
    Ins.PROVIDE_DYNAMIC_TOKEN: (0x01, b"\x90"),
    Ins.PROVIDE_TRANSACTION_CHECK: (0x01, b"\x09"),
    Ins.PROVIDE_INSTRUCTION_INFO: (0x00, b"\x01"),
    Ins.PROVIDE_ENUM_VARIANT: (0x01, b"\x17"),
    Ins.PROVIDE_TOKEN_ACCOUNT_STATE: (0x01, b"\x15"),
    Ins.PROVIDE_ALT_RESOLUTION: (0x01, b"\x16"),
    Ins.PROVIDE_TRUSTED_NAME: (0x01, b"\x03"),
    Ins.PROVIDE_GATING_DESCRIPTOR: (0x01, b"\x0d"),
}

CHUNKED_INS = (Ins.SIGN_TRANSACTION, Ins.SIGN_OFFCHAIN_MESSAGE, Ins.SIGN_TRANSACTION_PREVIEW,
               Ins.SIGN_TRANSACTION_DELAYED, Ins.START_GENERIC_CLEAR_SIGNING,
               Ins.PROVIDE_TRUSTED_NAME_TOKEN_ACCOUNT, Ins.PROVIDE_DYNAMIC_TOKEN, Ins.PROVIDE_TRANSACTION_CHECK,
               Ins.PROVIDE_INSTRUCTION_INFO, Ins.PROVIDE_INSTRUCTION_SUBSTRUCTURE, Ins.PROVIDE_ENUM_VARIANT,
               Ins.PROVIDE_TOKEN_ACCOUNT_STATE, Ins.PROVIDE_ALT_RESOLUTION, Ins.PROVIDE_TRUSTED_NAME,
               Ins.PROVIDE_GATING_DESCRIPTOR)

# Commands without data, sent with P1 = P2 = 0
EMPTY_INS = (Ins.GET_APP_CONFIGURATION, Ins.PROMPT_UI_DISPLAY, Ins.FINALIZE_GENERIC_CLEAR_SIGNING,
             Ins.GET_CHALLENGE)

INS_DESCRIPTIONS = {
    Ins.GET_APP_CONFIGURATION: "Request the application configuration",
    Ins.GET_PUBKEY: "Request a public key",
    Ins.SIGN_TRANSACTION: "Sign a transaction",
    Ins.SIGN_OFFCHAIN_MESSAGE: "Sign an off-chain message",
    Ins.SIGN_TRANSACTION_PREVIEW: "Preview a transaction, to sign it later",
    Ins.SIGN_TRANSACTION_DELAYED: "Sign a previewed transaction (delayed signing)",
    Ins.START_GENERIC_CLEAR_SIGNING: "Start a generic clear signing session with a transaction",
    Ins.PROMPT_UI_DISPLAY: "Show the review of the generic clear signing session",
    Ins.FINALIZE_GENERIC_CLEAR_SIGNING: "Finalize the generic clear signing session",
    Ins.GET_CHALLENGE: "Request a challenge for the next descriptor",
    Ins.PROVIDE_TRUSTED_NAME_TOKEN_ACCOUNT: "Provide a trusted name descriptor (owner of a token account)",
    Ins.PROVIDE_DYNAMIC_TOKEN: "Provide a dynamic token descriptor",
    Ins.PROVIDE_TRANSACTION_CHECK: "Provide a transaction check descriptor",
    Ins.PROVIDE_INSTRUCTION_INFO: "Provide an instruction info descriptor",
    Ins.PROVIDE_INSTRUCTION_SUBSTRUCTURE: "Provide an instruction substructure descriptor",
    Ins.PROVIDE_ENUM_VARIANT: "Provide an enum variant descriptor",
    Ins.PROVIDE_TOKEN_ACCOUNT_STATE: "Provide a token account state descriptor",
    Ins.PROVIDE_ALT_RESOLUTION: "Provide an address lookup table resolution descriptor",
    Ins.PROVIDE_TRUSTED_NAME: "Provide a trusted name descriptor",
    Ins.PROVIDE_GATING_DESCRIPTOR: "Provide a gating descriptor",
}

DESCRIPTOR_TAG_TABLES: Dict[int, tlv.TagTable] = {
    Ins.PROVIDE_TRUSTED_NAME_TOKEN_ACCOUNT: tlv.TRUSTED_NAME_TOKEN_ACCOUNT_TAGS,
    Ins.PROVIDE_DYNAMIC_TOKEN: tlv.DYNAMIC_TOKEN_TAGS,
    Ins.PROVIDE_TRANSACTION_CHECK: tlv.TRANSACTION_CHECK_TAGS,
    Ins.PROVIDE_INSTRUCTION_INFO: tlv.INSTRUCTION_INFO_TAGS,
    Ins.PROVIDE_ENUM_VARIANT: tlv.ENUM_VARIANT_TAGS,
    Ins.PROVIDE_TOKEN_ACCOUNT_STATE: tlv.TOKEN_ACCOUNT_STATE_TAGS,
    Ins.PROVIDE_ALT_RESOLUTION: tlv.ALT_RESOLUTION_TAGS,
    Ins.PROVIDE_TRUSTED_NAME: tlv.TRUSTED_NAME_TAGS,
    Ins.PROVIDE_GATING_DESCRIPTOR: tlv.GATING_TAGS,
}

STATUS_WORDS = {
    0x6801: "SDK_EXCEPTION",
    0x6802: "SDK_INVALID_PARAMETER",
    0x6803: "SDK_EXCEPTION_OVERFLOW",
    0x6804: "SDK_EXCEPTION_SECURITY",
    0x6805: "SDK_INVALID_CRC",
    0x6806: "SDK_INVALID_CHECKSUM",
    0x6807: "SDK_INVALID_COUNTER",
    0x6808: "SDK_NOT_SUPPORTED",
    0x6809: "SDK_INVALID_STATE",
    0x6810: "SDK_TIMEOUT",
    0x6811: "SDK_EXCEPTION_PIC",
    0x6812: "SDK_EXCEPTION_APP_EXIT",
    0x6813: "SDK_EXCEPTION_IO_OVERFLOW",
    0x6814: "SDK_EXCEPTION_IO_HEADER",
    0x6815: "SDK_EXCEPTION_IO_STATE",
    0x6816: "SDK_EXCEPTION_IO_RESET",
    0x6817: "SDK_EXCEPTION_CX_PORT",
    0x6818: "SDK_EXCEPTION_SYSTEM",
    0x6819: "SDK_NOT_ENOUGH_SPACE",
    0x6982: "NO_APDU_RECEIVED",
    0x6985: "USER_REFUSAL",
    0x6A80: "INVALID_MESSAGE",
    0x6A81: "INVALID_MESSAGE_HEADER",
    0x6A82: "INVALID_MESSAGE_FORMAT",
    0x6A83: "INVALID_MESSAGE_SIZE",
    0x6A84: "INVALID_DERIVATION_PATH",
    0x6A85: "UNSUPPORTED_MESSAGE_VERSION",
    0x6C00: "INVALID_TRUSTED_INFO",
    0x6CA0: "INVALID_DYNAMIC_TOKEN",
    0x6CB0: "INVALID_TRANSACTION_CHECK",
    0x6CC0: "INVALID_INSTRUCTION_INFO",
    0x6CD0: "INVALID_INSTRUCTION_SUBSTRUCTURE",
    0x6CE0: "INVALID_ENUM_VARIANT",
    0x6CF0: "INVALID_TOKEN_ACCOUNT_STATE",
    0x6D00: "UNIMPLEMENTED_INSTRUCTION",
    0x6D10: "INVALID_ALT_RESOLUTION",
    0x6D20: "INVALID_GENERIC_PREVIEW",
    0x6D21: "CLEAR_SIGNING_INCOMPLETE",
    0x6D22: "CLEAR_SIGNING_INVALID_STATE",
    0x6D30: "INVALID_TRUSTED_NAME",
    0x6D40: "INVALID_GATING_DESCRIPTOR",
    0x6D41: "GATING_DESCRIPTOR_MISMATCH",
    0x6E00: "INVALID_CLA",
    0x6F00: "SUMMARY_FINALIZE_FAILED",
    0x6F01: "SUMMARY_UPDATE_FAILED",
    0x6F10: "DELAYED_PREVIEW_NOT_FOUND",
    0x6F11: "DELAYED_HASH_MISMATCH",
    0x6F12: "DELAYED_LENGTH_MISMATCH",
    0x6F13: "DELAYED_DERIVATION_MISMATCH",
}

SWAP_ERROR_STATUS_WORD = 0x6F00

SWAP_APPLICATION_ERRORS = {
    0x00: "GENERIC",
    0x09: "INVALID_SWAP_PROTOCOL",
    0x0B: "TRANSFER_CHECKED_WITH_FEES_REQUIRED",
    0x0C: "TRANSFER_HOOK_REFUSED",
    0x0D: "TRUSTED_INFO_MISSING",
    0x0E: "ATA_VALIDATION_FAILED",
    0x0F: "DUPLICATE_AMOUNT",
    0x10: "UNEXPECTED_TOKEN_CONTEXT",
    0x11: "PREVIEW_NOT_SUPPORTED",
    0x13: "BLIND_SIGNING_REFUSED",
    0x17: "SOURCE_ATA_VALIDATION_FAILED",
    0x18: "UNSUPPORTED_MESSAGE_VERSION",
    0x19: "INVALID_MESSAGE",
}

P1_NAMES = {0x00: "NON_CONFIRM", 0x01: "CONFIRM"}
TRANSACTION_CHECK_P1_NAMES = {0x00: "PROVIDE_DESCRIPTOR", 0x01: "OPT_IN_REQUEST"}
OFFCHAIN_FORMAT_NAMES = {0: "RESTRICTED_ASCII", 1: "UTF8"}


def is_solana_derivation_path(data: bytes) -> bool:
    """Whether data starts with a derivation path of the Solana application: count, then 44'/501'/..."""
    if len(data) < 1:
        return False
    count = data[0]
    if count < MIN_DERIVATION_PATH_LENGTH or count > MAX_DERIVATION_PATH_LENGTH or len(data) < 1 + 4 * count:
        return False
    purpose = int.from_bytes(data[1:5], "big")
    coin_type = int.from_bytes(data[5:9], "big")
    return purpose == SOLANA_PURPOSE and coin_type == SOLANA_COIN_TYPE


def looks_like_descriptor_start(ins: int, p1: int, payload: bytes) -> bool:
    """Whether payload can be the first chunk of a descriptor sent with this INS"""
    if ins == Ins.PROVIDE_TRANSACTION_CHECK and p1 == 0x01:
        return payload == b"\x00"
    elif ins == Ins.PROVIDE_INSTRUCTION_SUBSTRUCTURE:
        # The substructure type is the first byte, and again in the TLV that follows
        fields, _ = tlv.read_tlv(payload[1:])
        return len(payload) >= 2 and (0x01, payload[:1]) in fields
    # The first chunk can end in the middle of a TLV: the TLVs read before that point are enough
    fields, _ = tlv.read_tlv(payload)
    return DESCRIPTOR_MARKERS[ins] in fields


class ChunkInfo(NamedTuple):
    received: int
    more: bool
    payload: Optional[bytes]


class SolanaFactory(Factory):
    """Takes the APDUs that look like Solana ones. The state of the payload in progress lives in the instance.

    Not taken: the deprecated INS 01 to 03, and a chunk that continues no payload. A payload in progress is dropped
    when a response has a status word other than 9000.
    Taken with no check of their content, so also from other applications with CLA E0: INS 04, 0B, 0C and 20 without
    data. A descriptor is taken when its first chunk holds the TLV that identifies it, which another application can
    also send if it uses the same structure type.
    """

    app_names = ("Solana",)

    def __init__(self) -> None:
        self._payload_ins: Optional[int] = None
        self._payload = bytearray()
        self._count = 0

    def _reset(self) -> None:
        self._payload_ins = None
        self._payload = bytearray()
        self._count = 0

    def _looks_like_solana(self, data: bytes) -> bool:
        ins, p1, p2, lc = data[1], data[2], data[3], data[4]
        payload = data[5:]
        if ins == Ins.GET_PUBKEY:
            return is_solana_derivation_path(payload)
        elif ins in EMPTY_INS:
            return lc == 0 and p1 == 0 and p2 == 0
        elif p2 & P2_EXTEND and ins in CHUNKED_INS:
            return self._payload_ins == ins
        elif ins in TRANSACTION_INS or ins == Ins.SIGN_OFFCHAIN_MESSAGE:
            return len(payload) >= 1 and payload[0] == 1 and is_solana_derivation_path(payload[1:])
        elif ins in DESCRIPTOR_INS:
            return looks_like_descriptor_start(ins, p1, payload)
        return False

    def is_recognized(self, data: bytes, hint_chaining: bool) -> Tuple[bool, bool]:
        if len(data) < 5 or data[0] != SOLANA_CLA:
            return (False, False)
        # An APDU taken by mistake in the middle of an Exchange chain must not end this chain
        return (self._looks_like_solana(data), hint_chaining)

    def _accumulate(self, ins: int, p2: int, chunk_data: bytes) -> ChunkInfo:
        if p2 & P2_EXTEND and self._payload_ins == ins:
            self._payload += chunk_data
            self._count += 1
        else:
            self._payload_ins = ins
            self._payload = bytearray(chunk_data)
            self._count = 1
        more = bool(p2 & P2_MORE)
        info = ChunkInfo(self._count, more, None if more else bytes(self._payload))
        if not more:
            self._reset()
        return info

    def translate_command(self, data: bytes) -> Command:
        ins = data[1]
        chunk = None
        if ins in CHUNKED_INS:
            chunk = self._accumulate(ins, data[3], data[5:])
        else:
            self._reset()
        command_class = COMMAND_CLASSES.get(ins, SolanaCommand)
        return command_class(data, chunk, self._reset)


def status_word_text(code: int) -> str:
    return f"0x{code:04x} ({STATUS_WORDS.get(code, 'UNKNOWN')})"


class SolanaResponse(Response):
    expected_data_length: Optional[int] = None

    def __init__(self, data: bytes):
        super().__init__(data)
        self.lines: List[str] = []
        if self.code == 0x9000:
            try:
                self.lines = self.describe_checked()
            except Exception as error:
                self.lines = [item_str(1, "Decoding error", str(error)), item_str(1, "Raw data", self.data.hex())]
        elif self.code == SWAP_ERROR_STATUS_WORD and len(self.data) >= 2:
            self.lines = self.describe_swap_error()

    def describe_checked(self) -> List[str]:
        if self.expected_data_length is not None and len(self.data) != self.expected_data_length:
            return [item_str(1, "Unexpected data length", f"{len(self.data)} instead of {self.expected_data_length}"),
                    item_str(1, "Raw data", self.data.hex())]
        return self.describe()

    def describe(self) -> List[str]:
        if self.data:
            return [item_str(1, "Data", self.data.hex())]
        return []

    def describe_swap_error(self) -> List[str]:
        name = SWAP_APPLICATION_ERRORS.get(self.data[1], "UNKNOWN")
        lines = [item_str(1, "Swap common error code", f"0x{self.data[0]:02x}"),
                 item_str(1, "Swap application error code", f"0x{self.data[1]:02x} ({name})")]
        if len(self.data) > 2:
            lines.append(item_str(1, "Swap error text", repr(self.data[2:].decode("utf-8", errors="replace"))))
        return lines

    def __str__(self):
        if self.code == 0x9000:
            result = "SUCCESS"
        else:
            result = f"ERROR ({status_word_text(self.code)})"
        return "\n".join([super().__str__(), result] + self.lines)


class GetAppConfigurationResponse(SolanaResponse):
    def describe(self) -> List[str]:
        names = ["Blind signing", "Public key display", "Major version", "Minor version", "Patch version",
                 "Transaction check opt-in", "Transaction check enabled"]
        if len(self.data) not in (5, 7):
            return [item_str(1, "Unexpected configuration length", len(self.data)),
                    item_str(1, "Raw data", self.data.hex())]
        lines = []
        for name, value in zip(names, self.data):
            lines.append(item_str(1, name, value))
        return lines


class PubkeyResponse(SolanaResponse):
    expected_data_length = 32

    def describe(self) -> List[str]:
        return [item_str(1, "Public key", base58_encode(self.data)), item_str(1, "Public key (hex)", self.data.hex())]


class SignatureResponse(SolanaResponse):
    expected_data_length = 64

    def describe(self) -> List[str]:
        return [item_str(1, "Signature", base58_encode(self.data)), item_str(1, "Signature (hex)", self.data.hex())]


class ChallengeResponse(SolanaResponse):
    expected_data_length = 4

    def describe(self) -> List[str]:
        return [item_str(1, "Challenge", f"0x{int.from_bytes(self.data, 'big'):08x}")]


class OptInResponse(SolanaResponse):
    expected_data_length = 1

    def describe(self) -> List[str]:
        return [item_str(1, "Transaction check enabled", int.from_bytes(self.data, "big"))]


def p2_text(p2: int) -> str:
    names = []
    if p2 & P2_EXTEND:
        names.append("P2_EXTEND")
    if p2 & P2_MORE:
        names.append("P2_MORE")
    if p2 & P2_IS_ATA_OR_TOKEN_ACCOUNT:
        names.append("P2_IS_ATA_OR_TOKEN_ACCOUNT")
    if p2 & ~P2_KNOWN_BITS:
        names.append("UNRECOGNIZED bits")
    if not names:
        names.append("P2_NONE")
    return f"0x{p2:02x} ({' & '.join(names)})"


def account_key_text(account: Account) -> str:
    if account.key is not None:
        return base58_encode(account.key)
    return f"lookup table {base58_encode(account.lookup_table or b'')}, entry {account.lookup_entry}"


def account_text(message: Message, index: int) -> str:
    if index >= len(message.accounts):
        return f"index {index} (out of range, the message has {len(message.accounts)} accounts)"
    return f"{account_key_text(message.accounts[index])} (account {index})"


def role_text(account: Account) -> str:
    roles = []
    if account.signer:
        roles.append("signer")
    if account.writable:
        roles.append("writable")
    if not roles:
        roles.append("readonly")
    return ", ".join(roles)


def instruction_lines(message: Message, number: int) -> List[str]:
    instruction = message.instructions[number]
    program_key = None
    if instruction.program_index < len(message.accounts):
        program_key = message.accounts[instruction.program_index].key
    if program_key is not None:
        program_id = base58_encode(program_key)
    else:
        program_id = f"account {instruction.program_index} (out of range or loaded from a lookup table)"
    decoded = decode_instruction(program_id, instruction.data)
    name = decoded.instruction_name if decoded.instruction_name else "not decoded"
    lines = [title(2, f"Instruction {number}: {decoded.program_name} - {name}"),
             item_str(3, "Program", program_id)]
    for field_name, field_value in decoded.fields:
        lines.append(item_str(3, field_name, field_value))
    if decoded.error:
        lines.append(item_str(3, "Instruction decoding error", decoded.error))
    for position, account_index in enumerate(instruction.account_indexes):
        if position < len(decoded.account_labels):
            label = decoded.account_labels[position]
        else:
            label = f"Instruction account {position}"
        lines.append(item_str(3, label, account_text(message, account_index)))
    return lines


def config_lines(message: Message) -> List[str]:
    lines: List[str] = []
    if message.config is None:
        return lines
    if message.config.priority_fee_lamports is not None:
        lines.append(item_str(1, "Priority fee", f"{message.config.priority_fee_lamports} lamports"))
    if message.config.compute_unit_limit is not None:
        lines.append(item_str(1, "Compute unit limit", message.config.compute_unit_limit))
    if message.config.loaded_accounts_data_size_limit is not None:
        lines.append(item_str(1, "Loaded accounts data size limit", message.config.loaded_accounts_data_size_limit))
    if message.config.heap_size is not None:
        lines.append(item_str(1, "Heap size", message.config.heap_size))
    return lines


def message_lines(message: Message) -> List[str]:
    lines = [item_str(1, "Message version", message.version),
             item_str(1, "Required signatures", message.required_signatures),
             item_str(1, "Readonly signed accounts", message.readonly_signed),
             item_str(1, "Readonly unsigned accounts", message.readonly_unsigned)]
    if message.blockhash:
        lines.append(item_str(1, "Blockhash", base58_encode(message.blockhash)))
    lines.extend(config_lines(message))
    lines.append(title(1, f"Accounts ({len(message.accounts)}):"))
    for account in message.accounts:
        lines.append(item_str(2, str(account.index), f"{account_key_text(account)} [{role_text(account)}]"))
    lines.append(title(1, f"Instructions ({len(message.instructions)}):"))
    for number in range(len(message.instructions)):
        lines.extend(instruction_lines(message, number))
    return lines


def offchain_lines(message: OffchainMessage) -> List[str]:
    lines = [item_str(1, "Off-chain message version", message.version)]
    if message.application_domain is not None:
        lines.append(item_str(1, "Application domain", message.application_domain.hex()))
    if message.format is not None:
        format_name = OFFCHAIN_FORMAT_NAMES.get(message.format, "UNRECOGNIZED")
        lines.append(item_str(1, "Format", f"{message.format} ({format_name})"))
    for signer in message.signers:
        lines.append(item_str(1, "Signer", base58_encode(signer)))
    lines.append(item_str(1, "Text", repr(message.text.decode("utf-8", errors="replace"))))
    return lines


def signing_payload_lines(payload: bytes, offchain: bool) -> List[str]:
    lines = [item_str(1, "Number of signers", payload[0] if payload else "(missing)")]
    try:
        indexes, used = parse_derivation_path(payload[1:])
    except MessageError as error:
        return lines + [item_str(1, "Derivation path error", error.reason), item_str(1, "Raw payload", payload.hex())]
    lines.append(item_str(1, "Derivation path", format_derivation_path(indexes)))
    body = payload[1 + used:]
    try:
        if offchain:
            lines.extend(offchain_lines(parse_offchain_message(body)))
        else:
            lines.extend(message_lines(parse_message(body)))
    except MessageError as error:
        if offchain and error.partial is not None and error.partial.version >= 0:
            lines.extend(offchain_lines(error.partial))
        elif not offchain and error.partial is not None and error.partial.version:
            lines.extend(message_lines(error.partial))
        lines.append(item_str(1, "Message error", error.reason))
        lines.append(item_str(1, "Raw message", body.hex()))
    return lines


class SolanaCommand(Command):
    def __init__(self, data: bytes, chunk: Optional[ChunkInfo] = None,
                 discard_payload: Optional[Callable[[], None]] = None):
        super().__init__(data)
        self.chunk = chunk
        self.discard_payload = discard_payload
        if self.ins in KNOWN_INS:
            self.ins_str = f"Instruction: 0x{self.ins:02x} ({Ins(self.ins).name})"
        else:
            self.ins_str = f"Instruction: 0x{self.ins:02x} (UNRECOGNIZED)"
        self.p1_str = f"P1: 0x{self.p1:02x} ({self.p1_name()})"
        self.p2_str = f"P2: {p2_text(self.p2)}"
        self.description = self.describe_ins()
        try:
            self.lines = self.describe_chunks()
        except Exception as error:
            raw_payload = self.data
            if chunk is not None and chunk.payload is not None:
                raw_payload = chunk.payload
            self.lines = [item_str(1, "Decoding error", str(error)), item_str(1, "Raw payload", raw_payload.hex())]

    def p1_name(self) -> str:
        return P1_NAMES.get(self.p1, "UNRECOGNIZED")

    def describe_ins(self) -> str:
        if self.ins in KNOWN_INS:
            return INS_DESCRIPTIONS[Ins(self.ins)]
        return "Unknown instruction"

    def describe_chunks(self) -> List[str]:
        if self.chunk is None:
            return self.describe_payload(self.data)
        lines = []
        if self.chunk.more:
            lines.append(item_str(1, "Chunk", f"{self.chunk.received}, more APDUs follow"))
        else:
            if self.chunk.received > 1:
                lines.append(item_str(1, "Chunk", f"{self.chunk.received}, last one, payload assembled"))
            lines.extend(self.describe_payload(self.chunk.payload or b""))
        return lines

    def describe_payload(self, payload: bytes) -> List[str]:
        if payload:
            return [item_str(1, "Data", payload.hex())]
        return []

    @property
    def response_type(self) -> Type[Response]:
        return SolanaResponse

    @property
    def next(self) -> Callable[[bytes], Response]:
        def build_response(data: bytes) -> Response:
            response = self.response_type(data)
            if response.code != 0x9000 and self.discard_payload is not None:
                self.discard_payload()
            return response
        return build_response

    def __str__(self):
        return "\n".join([
            super().__str__(),
            summary(f"SOLANA APDU | {self.ins_str} - {self.p1_str} - {self.p2_str}"),
            summary(self.description),
        ] + self.lines)


class GetAppConfigurationCommand(SolanaCommand):
    @property
    def response_type(self) -> Type[Response]:
        return GetAppConfigurationResponse


class GetPubkeyCommand(SolanaCommand):
    def describe_payload(self, payload: bytes) -> List[str]:
        indexes, _ = parse_derivation_path(payload)
        return [item_str(1, "Derivation path", format_derivation_path(indexes))]

    @property
    def response_type(self) -> Type[Response]:
        return PubkeyResponse


class SigningCommand(SolanaCommand):
    def describe_payload(self, payload: bytes) -> List[str]:
        return signing_payload_lines(payload, offchain=False)

    @property
    def response_type(self) -> Type[Response]:
        if self.chunk is not None and self.chunk.more:
            return SolanaResponse
        elif self.ins in (Ins.SIGN_TRANSACTION, Ins.SIGN_TRANSACTION_DELAYED, Ins.SIGN_OFFCHAIN_MESSAGE):
            return SignatureResponse
        return SolanaResponse


class SignOffchainMessageCommand(SigningCommand):
    def describe_payload(self, payload: bytes) -> List[str]:
        return signing_payload_lines(payload, offchain=True)


class GetChallengeCommand(SolanaCommand):
    @property
    def response_type(self) -> Type[Response]:
        return ChallengeResponse


class DescriptorCommand(SolanaCommand):
    def p1_name(self) -> str:
        if self.ins == Ins.PROVIDE_TRANSACTION_CHECK:
            return TRANSACTION_CHECK_P1_NAMES.get(self.p1, "UNRECOGNIZED")
        return super().p1_name()

    def describe_ins(self) -> str:
        if self.ins == Ins.PROVIDE_TRANSACTION_CHECK and self.p1 == 0x01:
            return "Ask the transaction check opt-in setting"
        return super().describe_ins()

    def describe_payload(self, payload: bytes) -> List[str]:
        if self.ins == Ins.PROVIDE_TRANSACTION_CHECK and self.p1 == 0x01:
            return [item_str(1, "Opt-in payload", payload.hex())]
        elif self.ins == Ins.PROVIDE_INSTRUCTION_SUBSTRUCTURE:
            if not payload:
                return [item_str(1, "Warning", "empty payload")]
            kind = tlv.SUBSTRUCTURE_TYPE_NAMES.get(payload[0], "UNRECOGNIZED")
            lines = [item_str(1, "Substructure type", f"0x{payload[0]:02x} ({kind})")]
            lines.extend(tlv.format_tlv(payload[1:], {}, 1))
            return lines
        return tlv.format_tlv(payload, DESCRIPTOR_TAG_TABLES[self.ins], 1)

    @property
    def response_type(self) -> Type[Response]:
        if self.ins == Ins.PROVIDE_TRANSACTION_CHECK and self.p1 == 0x01:
            return OptInResponse
        return SolanaResponse


COMMAND_CLASSES: Dict[int, Type[SolanaCommand]] = {
    Ins.GET_APP_CONFIGURATION: GetAppConfigurationCommand,
    Ins.GET_PUBKEY: GetPubkeyCommand,
    Ins.SIGN_TRANSACTION: SigningCommand,
    Ins.SIGN_OFFCHAIN_MESSAGE: SignOffchainMessageCommand,
    Ins.SIGN_TRANSACTION_PREVIEW: SigningCommand,
    Ins.SIGN_TRANSACTION_DELAYED: SigningCommand,
    Ins.START_GENERIC_CLEAR_SIGNING: SigningCommand,
    Ins.PROMPT_UI_DISPLAY: SolanaCommand,
    Ins.FINALIZE_GENERIC_CLEAR_SIGNING: SolanaCommand,
    Ins.GET_CHALLENGE: GetChallengeCommand,
    Ins.PROVIDE_TRUSTED_NAME_TOKEN_ACCOUNT: DescriptorCommand,
    Ins.PROVIDE_DYNAMIC_TOKEN: DescriptorCommand,
    Ins.PROVIDE_TRANSACTION_CHECK: DescriptorCommand,
    Ins.PROVIDE_INSTRUCTION_INFO: DescriptorCommand,
    Ins.PROVIDE_INSTRUCTION_SUBSTRUCTURE: DescriptorCommand,
    Ins.PROVIDE_ENUM_VARIANT: DescriptorCommand,
    Ins.PROVIDE_TOKEN_ACCOUNT_STATE: DescriptorCommand,
    Ins.PROVIDE_ALT_RESOLUTION: DescriptorCommand,
    Ins.PROVIDE_TRUSTED_NAME: DescriptorCommand,
    Ins.PROVIDE_GATING_DESCRIPTOR: DescriptorCommand,
}
