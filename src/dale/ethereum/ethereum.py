import functools
from typing import Callable, Dict, List, Optional, Tuple, Type

from dale.base import ChunkInfo, Command, Factory, Response
from dale.display import item_str, status_word_text, summary, swap_error_lines, title
from dale.tlv import WHITESPACE_ESCAPES, printable, printable_or_space

from . import payloads, tlv
from .constants import (APP_CONFIGURATION_SIZE, APP_FLAGS, CHAIN_CODE_SIZE, CHALLENGE_SIZE, EIP712_V0, EIP712_V1,
                        EIP712_V2, ETH2_PATH_PREFIXES, ETH2_PUBLIC_KEY_SIZE, ETHEREUM_CLA, ETHEREUM_PATH_PREFIXES,
                        INS_DESCRIPTIONS, INTERNAL_ERROR_BASE, INTERNAL_ERROR_MASK, Ins, KNOWN_INS, P1_ERC20_TLV,
                        P1_FIELD_FILTER_NAMES, P1_FIELD_VALUE_NAMES, P1_FIRST_CHUNK, P1_MORE_CHUNKS, P1_NAMES,
                        P1_TX_CHECK_DESCRIPTOR, P1_TX_CHECK_OPT_IN,
                        P2_ARRAY_SIZE, P2_EIP712, P2_FILTERING_ACTIVATE, P2_FILTERING_AMOUNT_JOIN_TOKEN,
                        P2_FILTERING_AMOUNT_JOIN_VALUE, P2_FILTERING_CALLDATA_AMOUNT, P2_FILTERING_CALLDATA_CALLEE,
                        P2_FILTERING_CALLDATA_CHAIN_ID, P2_FILTERING_CALLDATA_INFO, P2_FILTERING_CALLDATA_SELECTOR,
                        P2_FILTERING_CALLDATA_SPENDER, P2_FILTERING_CALLDATA_VALUE, P2_FILTERING_DATETIME,
                        P2_FILTERING_DISCARDED_PATH, P2_FILTERING_MESSAGE_INFO, P2_FILTERING_RAW_FIELD,
                        P2_FILTERING_TRUSTED_NAME, P2_NAMES, P2_NETWORK_GET, P2_NETWORK_INFO, P2_SAFE, P2_SIGNER,
                        P2_PRIVACY_SHARED_SECRET, P2_STRUCT_FIELD, P2_STRUCT_NAME, PRIVACY_KEY_SIZE, SIGNATURE_SIZE,
                        SIGN_MODE_BASIC, SIGN_MODE_START_FLOW, SIGN_MODE_STORE, STATUS_WORDS, STRUCT_TYPE_MARKERS,
                        STRUCT_TYPE_MARKERS_BY_P2, SUCCESS, SWAP_APPLICATION_ERRORS, SWAP_ERROR_MIN_SIZE,
                        SWAP_ERROR_STATUS_WORD, TAG_TABLES, TAG_TABLES_BY_P2, TLV_P1_INS, TLV_P1_NAMES, TLV_P2_NAMES,
                        TLV_SIZE_LENGTH, VERSION_MARKER, VERSION_MARKER_INS, payload_handler, tlv_chunk_position)
from .encoding import WEI_DECIMALS, PathError, format_address, format_units, parse_derivation_path
from .payloads import Cursor, PayloadError
from .transaction import (TYPE_NAMES, Transaction, TransactionError, parse_transaction, transaction_size)

GWEI_DECIMALS = 9
PayloadDecoder = Callable[[bytes], List[str]]
# The status word that the application answers without resetting its state
COMMAND_CODE_NOT_SUPPORTED = 0x911C


def is_ethereum_derivation_path(data: bytes,
                                prefixes: Tuple[Tuple[int, ...], ...] = ETHEREUM_PATH_PREFIXES) -> bool:
    """Whether data starts with a derivation path that begins with one of the prefixes"""
    try:
        indexes, _ = parse_derivation_path(data)
    except PathError:
        return False
    if len(indexes) > payloads.MAX_DERIVATION_PATH_LENGTH:
        return False
    return any(tuple(indexes[:len(prefix)]) == prefix for prefix in prefixes)


def status_word_name(code: int) -> str:
    if code in STATUS_WORDS or code & ~INTERNAL_ERROR_MASK != INTERNAL_ERROR_BASE:
        return status_word_text(code, STATUS_WORDS)
    elif code & ~0xFF == INTERNAL_ERROR_BASE:
        return f"0x{code:04x} (INTERNAL_ERROR 0x{code & INTERNAL_ERROR_MASK:03x}, remapped by the application)"
    # The internal errors that are not small numbers, such as the cryptographic ones (CX_INTERNAL_ERROR gives 0x6f85),
    # cannot be told from a status word of the application
    return f"0x{code:04x} (UNKNOWN, or INTERNAL_ERROR 0x{code & INTERNAL_ERROR_MASK:03x} remapped by the application)"


def value_text(value: int) -> str:
    return f"{value} wei ({format_units(value, WEI_DECIMALS)} of the native currency)"


def fee_text(value: int) -> str:
    return f"{value} wei ({format_units(value, GWEI_DECIMALS)} gwei)"


def data_lines(level: int, data: bytes) -> List[str]:
    if not data:
        return [item_str(level, "Data", "(none)")]
    lines = [item_str(level, "Data", f"0x{data.hex()} ({len(data)} bytes)")]
    if len(data) >= payloads.SELECTOR_SIZE:
        lines.append(item_str(level + 1, "Selector", "0x" + data[:payloads.SELECTOR_SIZE].hex()))
    return lines


def transaction_lines(tx: Transaction) -> List[str]:
    lines = [item_str(1, "Transaction type", f"{TYPE_NAMES[tx.tx_type]} (0x{tx.tx_type:02x})")]
    if tx.chain_id is not None:
        lines.append(item_str(1, "Chain ID", tx.chain_id))
    elif tx.unprotected:
        lines.append(item_str(1, "Chain ID", "(none, not replay protected)"))
    for name, value, formatter in (
            ("Nonce", tx.nonce, str),
            ("Gas price", tx.gas_price, fee_text),
            ("Max priority fee per gas", tx.max_priority_fee_per_gas, fee_text),
            ("Max fee per gas", tx.max_fee_per_gas, fee_text),
            ("Gas limit", tx.gas_limit, str)):
        if value is not None:
            lines.append(item_str(1, name, formatter(value)))
    if tx.to is not None:
        if tx.to:
            lines.append(item_str(1, "To", "0x" + tx.to.hex()))
        else:
            lines.append(item_str(1, "To", "(none, contract creation)"))
    if tx.value is not None:
        lines.append(item_str(1, "Value", value_text(tx.value)))
    if tx.data is not None:
        lines.extend(data_lines(1, tx.data))
    if tx.access_list is not None:
        lines.append(item_str(1, "Access list", f"{len(tx.access_list)} entries"))
        for index, entry in enumerate(tx.access_list):
            lines.append(item_str(2, f"{index}", format_address(entry.address)))
            lines.extend(item_str(3, "Storage key", "0x" + key.hex()) for key in entry.storage_keys)
    if tx.authorization_list is not None:
        lines.append(item_str(1, "Authorization list", f"{len(tx.authorization_list)} entries"))
        for index, authorization in enumerate(tx.authorization_list):
            lines.append(title(2, f"{index}:"))
            lines.extend([item_str(3, "Chain ID", authorization.chain_id),
                          item_str(3, "Delegate address", format_address(authorization.address)),
                          item_str(3, "Nonce", authorization.nonce),
                          item_str(3, "Y parity", authorization.y_parity),
                          item_str(3, "R", authorization.r.hex()),
                          item_str(3, "S", authorization.s.hex())])
    lines.extend(item_str(1, "Warning", warning) for warning in tx.warnings)
    return lines


def sign_payload(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    lines = [item_str(1, "Derivation path", payloads.derivation_path(cursor))]
    transaction = cursor.rest()
    try:
        lines.extend(transaction_lines(parse_transaction(transaction)))
    except TransactionError as error:
        lines.append(item_str(1, "Transaction error", error.reason))
        if error.partial is not None:
            lines.extend(transaction_lines(error.partial))
        lines.append(item_str(1, "Raw transaction", transaction.hex()))
    return lines


def personal_message_payload(payload: bytes) -> List[str]:
    cursor = Cursor(payload)
    lines = [item_str(1, "Derivation path", payloads.derivation_path(cursor))]
    length = cursor.u32("message length")
    message = cursor.rest()
    lines.append(item_str(1, "Message length", length))
    # The application shows the whitespace as text, so a message of several lines is text. The escapes keep one line.
    text = message.decode().translate(WHITESPACE_ESCAPES) if printable_or_space(message) else None
    lines.append(item_str(1, "Message", f"'{text}'" if text is not None else message.hex()))
    if len(message) != length:
        lines.append(item_str(1, "Length mismatch", f"announced {length} bytes, got {len(message)}"))
    return lines


def sized_tlv_payload(describe_tlv: Callable[[bytes], List[str]]) -> PayloadDecoder:
    """The decoder of a TLV payload: its size on 2 bytes, then the TLV"""
    def describe(payload: bytes) -> List[str]:
        cursor = Cursor(payload)
        size = int.from_bytes(cursor.take(TLV_SIZE_LENGTH, "TLV size"), "big")
        lines = describe_tlv(cursor.rest())
        if size != len(payload) - TLV_SIZE_LENGTH:
            got = len(payload) - TLV_SIZE_LENGTH
            lines.append(item_str(1, "Length mismatch", f"announced {size} bytes, got {got}"))
        return lines
    return describe


def tlv_payload(table: tlv.TagTable) -> PayloadDecoder:
    return sized_tlv_payload(lambda body: tlv.format_tlv(body, table, 1))


def field_description_payload(eip712: bool) -> PayloadDecoder:
    return sized_tlv_payload(lambda body: tlv.format_field_description(body, eip712, 1))


def authorization_7702_payload(payload: bytes) -> List[str]:
    """The derivation path, then the TLV payload: its size on 2 bytes, then the TLV"""
    cursor = Cursor(payload)
    lines = [item_str(1, "Derivation path", payloads.derivation_path(cursor))]
    return lines + tlv_payload(tlv.AUTHORIZATION_7702_TAGS)(cursor.rest())


def no_payload(payload: bytes) -> List[str]:
    """For the commands that the application refuses with data"""
    if payload:
        raise PayloadError(f"{len(payload)} unexpected bytes")
    return []


def ignored_payload(payload: bytes) -> List[str]:
    """For the commands whose data the application ignores"""
    return payloads.ignored_rest(Cursor(payload))


def raw_payload(payload: bytes) -> List[str]:
    return [item_str(1, "Data", payload.hex())] if payload else []


def tlv_table(ins: int, p2: int) -> tlv.TagTable:
    return TAG_TABLES_BY_P2.get((ins, p2), TAG_TABLES.get(ins, {}))


# Selects the decoder of a whole payload from P1 and P2. None: the command is not decoded with these parameters.
DecoderSelector = Callable[[int, int], Optional[PayloadDecoder]]


def always(decoder: PayloadDecoder) -> DecoderSelector:
    return lambda p1, p2: decoder


def tlv_descriptor(ins: int) -> DecoderSelector:
    return lambda p1, p2: tlv_payload(tlv_table(ins, p2))


EIP712_FILTER_DECODERS: Dict[int, PayloadDecoder] = {
    P2_FILTERING_ACTIVATE: ignored_payload,
    P2_FILTERING_DISCARDED_PATH: payloads.eip712_discarded_path,
    P2_FILTERING_MESSAGE_INFO: payloads.eip712_message_info,
    P2_FILTERING_CALLDATA_SPENDER: payloads.eip712_calldata_param_filter,
    P2_FILTERING_CALLDATA_AMOUNT: payloads.eip712_calldata_param_filter,
    P2_FILTERING_CALLDATA_SELECTOR: payloads.eip712_calldata_param_filter,
    P2_FILTERING_CALLDATA_CHAIN_ID: payloads.eip712_calldata_param_filter,
    P2_FILTERING_CALLDATA_CALLEE: payloads.eip712_calldata_param_filter,
    P2_FILTERING_CALLDATA_VALUE: payloads.eip712_calldata_param_filter,
    P2_FILTERING_CALLDATA_INFO: payloads.eip712_calldata_info,
    P2_FILTERING_TRUSTED_NAME: payloads.eip712_trusted_name_filter,
    P2_FILTERING_DATETIME: payloads.eip712_display_name_filter,
    P2_FILTERING_AMOUNT_JOIN_TOKEN: payloads.eip712_amount_join_token,
    P2_FILTERING_AMOUNT_JOIN_VALUE: payloads.eip712_amount_join_value,
    P2_FILTERING_RAW_FIELD: payloads.eip712_display_name_filter,
}

DECODERS: Dict[int, DecoderSelector] = {
    Ins.GET_PUBLIC_KEY: always(payloads.public_key_request),
    Ins.SIGN: lambda p1, p2: no_payload if p2 == SIGN_MODE_START_FLOW else sign_payload,
    Ins.GET_APP_CONFIGURATION: always(no_payload),
    Ins.SIGN_PERSONAL_MESSAGE: always(personal_message_payload),
    Ins.PROVIDE_ERC20_TOKEN_INFORMATION:
        lambda p1, p2: payloads.erc20_information if p1 == 0 else tlv_payload(tlv.DYNAMIC_TOKEN_TAGS),
    Ins.SIGN_EIP_712_MESSAGE:
        lambda p1, p2: {EIP712_V0: payloads.eip712_v0_sign, EIP712_V1: payloads.eip712_v1_sign,
                        EIP712_V2: no_payload}.get(p2),
    Ins.GET_ETH2_PUBLIC_KEY: always(payloads.eth2_public_key_request),
    Ins.SET_ETH2_WITHDRAWAL_INDEX: always(payloads.eth2_withdrawal_index),
    Ins.SET_EXTERNAL_PLUGIN: always(payloads.external_plugin),
    Ins.PROVIDE_NFT_INFORMATION: always(payloads.nft_information),
    Ins.SET_PLUGIN: always(payloads.set_plugin),
    Ins.PERFORM_PRIVACY_OPERATION:
        lambda p1, p2: functools.partial(payloads.privacy_operation, shared_secret=p2 == P2_PRIVACY_SHARED_SECRET),
    Ins.EIP712_STRUCT_DEF:
        lambda p1, p2: {P2_STRUCT_NAME: payloads.eip712_struct_name,
                        P2_STRUCT_FIELD: payloads.eip712_struct_field_definition,
                        EIP712_V2: tlv_payload(tlv_table(Ins.EIP712_STRUCT_DEF, p2))}.get(p2),
    Ins.EIP712_STRUCT_IMPL:
        lambda p1, p2: {P2_STRUCT_NAME: payloads.eip712_struct_name, P2_ARRAY_SIZE: payloads.eip712_array_size,
                        P2_STRUCT_FIELD: payloads.eip712_field_value,
                        EIP712_V2: tlv_payload(tlv_table(Ins.EIP712_STRUCT_IMPL, p2))}.get(p2),
    Ins.EIP712_FILTERING: lambda p1, p2: EIP712_FILTER_DECODERS.get(p2),
    Ins.GET_CHALLENGE: always(no_payload),
    Ins.PROVIDE_TRUSTED_NAME: tlv_descriptor(Ins.PROVIDE_TRUSTED_NAME),
    Ins.PROVIDE_ENUM_VALUE: tlv_descriptor(Ins.PROVIDE_ENUM_VALUE),
    Ins.PROVIDE_OPERATION_INFO: tlv_descriptor(Ins.PROVIDE_OPERATION_INFO),
    Ins.PROVIDE_OPERATION_FIELD_DESC: lambda p1, p2: field_description_payload(eip712=p2 == P2_EIP712),
    Ins.PROVIDE_PROXY_INFO: tlv_descriptor(Ins.PROVIDE_PROXY_INFO),
    # The network icon (P2 1) is not decoded
    Ins.PROVIDE_NETWORK_INFO:
        lambda p1, p2: {P2_NETWORK_GET: ignored_payload,
                        P2_NETWORK_INFO: tlv_descriptor(Ins.PROVIDE_NETWORK_INFO)(p1, p2)}.get(p2),
    Ins.PROVIDE_TX_CHECK:
        lambda p1, p2: no_payload if p1 == P1_TX_CHECK_OPT_IN else tlv_payload(tlv_table(Ins.PROVIDE_TX_CHECK, p2)),
    Ins.SIGN_EIP7702_AUTHORIZATION: always(authorization_7702_payload),
    Ins.PROVIDE_SAFE_ACCOUNT:
        lambda p1, p2: tlv_payload(tlv_table(Ins.PROVIDE_SAFE_ACCOUNT, p2)) if p2 in (P2_SAFE, P2_SIGNER) else None,
    Ins.PROVIDE_GATING: lambda p1, p2: tlv_descriptor(Ins.PROVIDE_GATING)(p1, p2) if p2 == 0 else None,
    Ins.PROVIDE_MAP_ENTRY: tlv_descriptor(Ins.PROVIDE_MAP_ENTRY),
}


def payload_decoder(ins: int, p1: int, p2: int) -> Optional[PayloadDecoder]:
    """The decoder of the payload of a whole command, or None for the commands that are not decoded"""
    selector = DECODERS.get(ins)
    return None if selector is None else selector(p1, p2)


def never(p1: int, p2: int, lc: int) -> bool:
    """For the commands that are always chunked: with the parameters that tlv_chunk_position refuses, the application
    refuses them too, so they are not a whole command."""
    return False


# The P1, P2 and Lc that a command sent in one APDU must have to be taken: (p1, p2, lc) -> accepted. A command without
# an entry is taken with any parameters.
PARAMETER_CHECKS: Dict[int, Callable[[int, int, int], bool]] = {
    Ins.GET_APP_CONFIGURATION: lambda p1, p2, lc: lc == 0 and p1 == 0 and p2 == 0,
    Ins.GET_CHALLENGE: lambda p1, p2, lc: lc == 0 and p1 == 0 and p2 == 0,
    # The other modes are chunked. The application does not check P1.
    Ins.SIGN: lambda p1, p2, lc: lc == 0 and p2 == SIGN_MODE_START_FLOW,
    # V1 does not check P1
    Ins.SIGN_EIP_712_MESSAGE: lambda p1, p2, lc: (p1 == 0 or p2 == EIP712_V1) and (p2 != EIP712_V2 or lc == 0),
    # The payload is chunked: these P1 values go through the chunks, any other one is refused by the application
    Ins.SIGN_PERSONAL_MESSAGE: lambda p1, p2, lc: p1 in (P1_FIRST_CHUNK, P1_MORE_CHUNKS),
    Ins.PROVIDE_TX_CHECK: lambda p1, p2, lc: lc == 0 and p1 == P1_TX_CHECK_OPT_IN and p2 == 0,
    Ins.PROVIDE_NETWORK_INFO: lambda p1, p2, lc: p1 == 0 and p2 == P2_NETWORK_GET,
    Ins.GET_PUBLIC_KEY: lambda p1, p2, lc: p1 <= 1 and p2 <= 1,
    Ins.GET_ETH2_PUBLIC_KEY: lambda p1, p2, lc: p1 <= 1 and p2 == 0,
    Ins.PERFORM_PRIVACY_OPERATION: lambda p1, p2, lc: p1 <= 1 and p2 <= 1,
    Ins.SET_ETH2_WITHDRAWAL_INDEX: lambda p1, p2, lc: lc == 4 and p1 == 0 and p2 == 0,
    Ins.PROVIDE_ERC20_TOKEN_INFORMATION: lambda p1, p2, lc: p1 == 0 and p2 == 0,
    Ins.PROVIDE_NFT_INFORMATION: lambda p1, p2, lc: p1 == 0 and p2 == 0,
    Ins.EIP712_FILTERING: lambda p1, p2, lc: p2 in P2_NAMES[Ins.EIP712_FILTERING],
    Ins.EIP712_STRUCT_DEF: lambda p1, p2, lc: p2 != EIP712_V2,
    Ins.EIP712_STRUCT_IMPL: lambda p1, p2, lc: p2 != EIP712_V2,
    Ins.PROVIDE_ENUM_VALUE: never,
    Ins.PROVIDE_MAP_ENTRY: never,
    Ins.PROVIDE_OPERATION_INFO: never,
    Ins.PROVIDE_OPERATION_FIELD_DESC: never,
    Ins.PROVIDE_SAFE_ACCOUNT: never,
    Ins.SIGN_EIP7702_AUTHORIZATION: never,
}


class EthereumFactory(Factory):
    """Takes the APDUs that look like Ethereum ones. The state of the payload in progress lives in the instance.

    Not taken: a chunk that continues no payload of the same handler, and the network icon.
    Taken with no check of their content, so also from other applications with CLA E0: GET_APP_CONFIGURATION and
    GET_CHALLENGE (no data, P1 and P2 at 0). The other commands are taken when their payload has the expected layout:
    a derivation path of the Ethereum coin types for the keys and the signatures, the structure type for the TLV
    descriptors, the layout of the fixed structures.
    The EIP-712 V1 commands are taken once a struct definition has been taken, and until the signature.

    State:
    - _payload_handler, _payload, _count: the payload sent in several APDUs, and the handler it goes to (see
      payload_handler). Set by its first chunk, extended by the next ones. Reset when it is complete and when a command
      sent in one APDU is taken.
    - _eip712_v1: set by an EIP-712 V1 struct definition, reset by SIGN_EIP_712_MESSAGE. It survives the other
      commands, because the filters and the field values come between the definitions and the signature.
    Like the application, which resets its state on an error, an error status word resets both, except 0x911C.
    """

    app_names = ("Ethereum",)

    def __init__(self) -> None:
        self._payload_handler: Optional[Tuple[int, ...]] = None
        self._payload = bytearray()
        self._count = 0
        self._eip712_v1 = False

    def _reset(self) -> None:
        self._payload_handler = None
        self._payload = bytearray()
        self._count = 0

    def _on_error(self, code: int) -> None:
        if code != COMMAND_CODE_NOT_SUPPORTED:
            self._reset()
            self._eip712_v1 = False

    def _chunk_position(self, ins: int, p1: int, p2: int) -> Optional[bool]:
        """True: first APDU of a payload sent in several. False: the next ones. None: the payload is in one APDU."""
        if ins == Ins.SIGN and p2 not in (SIGN_MODE_BASIC, SIGN_MODE_STORE):
            # START_FLOW has no payload, the application refuses the other modes
            return None
        elif ins in (Ins.SIGN, Ins.SIGN_PERSONAL_MESSAGE):
            return {P1_FIRST_CHUNK: True, P1_MORE_CHUNKS: False}.get(p1)
        elif ins == Ins.EIP712_STRUCT_IMPL and p2 == P2_STRUCT_FIELD:
            # A value is split in pieces, the last one has P1 at 0: nothing tells that a piece is the first
            return self._payload_handler != payload_handler(ins, p2)
        return tlv_chunk_position(ins, p1, p2)

    @staticmethod
    def _is_complete(ins: int, p1: int, p2: int, payload: bytes) -> bool:
        if ins == Ins.EIP712_STRUCT_IMPL and p2 == P2_STRUCT_FIELD:
            return p1 == 0
        try:
            cursor = Cursor(payload)
            if ins == Ins.SIGN:
                payloads.derivation_path(cursor)
                transaction = cursor.rest()
                size = transaction_size(transaction)
                return size is not None and size <= len(transaction)
            elif ins == Ins.SIGN_PERSONAL_MESSAGE:
                payloads.derivation_path(cursor)
                length = cursor.u32("message length")
                return len(cursor.rest()) >= length
            elif ins == Ins.SIGN_EIP7702_AUTHORIZATION:
                payloads.derivation_path(cursor)
            size = int.from_bytes(cursor.take(TLV_SIZE_LENGTH, "TLV size"), "big")
            return len(cursor.rest()) >= size
        except PayloadError:
            return False

    def _looks_like_first_chunk(self, ins: int, p2: int, payload: bytes) -> bool:
        if ins in (Ins.SIGN, Ins.SIGN_PERSONAL_MESSAGE):
            return is_ethereum_derivation_path(payload)
        elif ins == Ins.EIP712_STRUCT_IMPL and p2 == P2_STRUCT_FIELD:
            return self._eip712_v1
        elif ins == Ins.SIGN_EIP7702_AUTHORIZATION:
            return self._looks_like_authorization_7702(payload)
        elif ins in (Ins.EIP712_STRUCT_DEF, Ins.EIP712_STRUCT_IMPL) and p2 == EIP712_V2:
            tag, values = VERSION_MARKER
        elif (ins, p2) in STRUCT_TYPE_MARKERS_BY_P2:
            tag, values = STRUCT_TYPE_MARKERS_BY_P2[(ins, p2)]
        elif ins in STRUCT_TYPE_MARKERS:
            tag, values = STRUCT_TYPE_MARKERS[ins]
        elif ins in VERSION_MARKER_INS:
            tag, values = VERSION_MARKER
        else:
            return False
        return tlv.has_field(payload[TLV_SIZE_LENGTH:], tag, values)

    @staticmethod
    def _looks_like_authorization_7702(payload: bytes) -> bool:
        if not is_ethereum_derivation_path(payload):
            return False
        cursor = Cursor(payload)
        try:
            payloads.derivation_path(cursor)
            cursor.take(TLV_SIZE_LENGTH, "TLV size")
        except PayloadError:
            return False
        tag, values = VERSION_MARKER
        return tlv.has_field(cursor.rest(), tag, values)

    @staticmethod
    def _has_expected_parameters(ins: int, p1: int, p2: int, lc: int) -> bool:
        check = PARAMETER_CHECKS.get(ins)
        return check is None or check(p1, p2, lc)

    @staticmethod
    def _has_expected_path(ins: int, p2: int, payload: bytes) -> bool:
        if ins in (Ins.GET_PUBLIC_KEY, Ins.PERFORM_PRIVACY_OPERATION) or (
                ins == Ins.SIGN_EIP_712_MESSAGE and p2 in (EIP712_V0, EIP712_V1)):
            return is_ethereum_derivation_path(payload)
        elif ins == Ins.GET_ETH2_PUBLIC_KEY:
            return is_ethereum_derivation_path(payload, ETH2_PATH_PREFIXES)
        return True

    def _looks_like_whole_command(self, ins: int, p1: int, p2: int, lc: int, payload: bytes) -> bool:
        decoder = payload_decoder(ins, p1, p2)
        if decoder is None or not self._has_expected_parameters(ins, p1, p2, lc):
            return False
        elif ins in (Ins.EIP712_STRUCT_IMPL, Ins.EIP712_FILTERING) and not self._eip712_v1:
            return False
        elif not self._has_expected_path(ins, p2, payload):
            return False
        try:
            decoder(payload)
        except PayloadError:
            return False
        return True

    def _looks_like_ethereum(self, data: bytes) -> bool:
        ins, p1, p2, lc = data[1], data[2], data[3], data[4]
        payload = data[5:]
        if ins not in KNOWN_INS:
            return False
        position = self._chunk_position(ins, p1, p2)
        if position is False:
            return self._payload_handler == payload_handler(ins, p2)
        elif position is True:
            return self._looks_like_first_chunk(ins, p2, payload)
        return self._looks_like_whole_command(ins, p1, p2, lc, payload)

    def is_recognized(self, data: bytes, hint_chaining: bool) -> Tuple[bool, bool]:
        if len(data) < 5 or data[0] != ETHEREUM_CLA:
            return (False, False)
        # An APDU taken by mistake in the middle of an Exchange chain must not end this chain
        return (self._looks_like_ethereum(data), hint_chaining)

    def _accumulate(self, ins: int, first: bool, p1: int, p2: int, chunk_data: bytes) -> ChunkInfo:
        handler = payload_handler(ins, p2)
        if first or self._payload_handler != handler:
            self._payload_handler = handler
            self._payload = bytearray(chunk_data)
            self._count = 1
        else:
            self._payload += chunk_data
            self._count += 1
        payload = bytes(self._payload)
        complete = self._is_complete(ins, p1, p2, payload)
        info = ChunkInfo(self._count, not complete, payload if complete else None, payload)
        if complete:
            self._reset()
        return info

    def translate_command(self, data: bytes) -> Command:
        ins, p1, p2 = data[1], data[2], data[3]
        position = self._chunk_position(ins, p1, p2)
        chunk = None
        if position is None:
            self._reset()
        else:
            chunk = self._accumulate(ins, position, p1, p2, data[5:])
        if ins == Ins.EIP712_STRUCT_DEF and p2 in (P2_STRUCT_NAME, P2_STRUCT_FIELD):
            self._eip712_v1 = True
        elif ins == Ins.SIGN_EIP_712_MESSAGE:
            self._eip712_v1 = False
        return EthereumCommand(data, chunk, self._on_error)


class EthereumResponse(Response):
    # The sizes that the data can have. None: the data is not checked
    expected_data_lengths: Optional[Tuple[int, ...]] = None

    def __init__(self, data: bytes):
        super().__init__(data)
        self.lines: List[str] = []
        if self.code == SUCCESS:
            try:
                self.lines = self.describe_checked()
            except Exception as error:
                self.lines = [item_str(1, "Decoding error", str(error)), item_str(1, "Raw data", self.data.hex())]
        elif self.code == SWAP_ERROR_STATUS_WORD and len(self.data) >= SWAP_ERROR_MIN_SIZE:
            self.lines = swap_error_lines(self.data, SWAP_APPLICATION_ERRORS)

    def describe_checked(self) -> List[str]:
        if self.expected_data_lengths is not None and len(self.data) not in self.expected_data_lengths:
            expected = " or ".join(str(size) for size in self.expected_data_lengths)
            return [item_str(1, "Unexpected data length", f"{len(self.data)} instead of {expected}"),
                    item_str(1, "Raw data", self.data.hex())]
        elif not self.data:
            return []
        return self.describe()

    def describe(self) -> List[str]:
        return [item_str(1, "Data", self.data.hex())]

    def __str__(self):
        result = "SUCCESS" if self.code == SUCCESS else f"ERROR ({status_word_name(self.code)})"
        return "\n".join([super().__str__(), result] + self.lines)


class PublicKeyResponse(EthereumResponse):
    def describe(self) -> List[str]:
        cursor = Cursor(self.data)
        key = cursor.prefixed("public key")
        address = cursor.prefixed("address")
        chain_code = cursor.rest()
        lines = [item_str(1, "Public key", key.hex()),
                 item_str(1, "Address", "0x" + address.decode() if printable(address) else address.hex())]
        if chain_code:
            lines.append(item_str(1, "Chain code", chain_code.hex()))
            if len(chain_code) != CHAIN_CODE_SIZE:
                lines.append(item_str(1, "Unexpected chain code length", len(chain_code)))
        return lines


class Eth2PublicKeyResponse(EthereumResponse):
    expected_data_lengths = (ETH2_PUBLIC_KEY_SIZE,)

    def describe(self) -> List[str]:
        return [item_str(1, "Public key", self.data.hex())]


class SignatureResponse(EthereumResponse):
    # Empty for the APDUs that do not end the payload to sign
    expected_data_lengths = (0, SIGNATURE_SIZE)

    def describe(self) -> List[str]:
        return [item_str(1, "V", f"0x{self.data[0]:02x}"), item_str(1, "R", self.data[1:33].hex()),
                item_str(1, "S", self.data[33:].hex())]


class AppConfigurationResponse(EthereumResponse):
    expected_data_lengths = (APP_CONFIGURATION_SIZE,)

    def describe(self) -> List[str]:
        flags = self.data[0]
        names = [name for bit, name in APP_FLAGS.items() if flags & bit]
        unknown = flags & ~sum(APP_FLAGS)
        if unknown:
            names.append(f"UNRECOGNIZED 0x{unknown:02x}")
        return [item_str(1, "Flags", f"0x{flags:02x} ({' & '.join(names) or 'NONE'})"),
                item_str(1, "Version", ".".join(str(part) for part in self.data[1:]))]


class ChallengeResponse(EthereumResponse):
    expected_data_lengths = (CHALLENGE_SIZE,)

    def describe(self) -> List[str]:
        return [item_str(1, "Challenge", f"0x{int.from_bytes(self.data, 'big'):08x}")]


class PrivacyOperationResponse(EthereumResponse):
    expected_data_lengths = (PRIVACY_KEY_SIZE,)

    def describe(self) -> List[str]:
        return [item_str(1, "Key", self.data.hex())]


class AssetIndexResponse(EthereumResponse):
    # Empty for the APDUs that do not end the descriptor
    expected_data_lengths = (0, 1)

    def describe(self) -> List[str]:
        return [item_str(1, "Asset index", self.data[0])]


class OptInResponse(EthereumResponse):
    expected_data_lengths = (1,)

    def describe(self) -> List[str]:
        return [item_str(1, "Transaction check enabled", self.data[0])]


class NetworkListResponse(EthereumResponse):
    def describe(self) -> List[str]:
        cursor = Cursor(self.data)
        count = cursor.u8("network count")
        lines = [item_str(1, "Networks", count)]
        lines.extend(item_str(2, f"{index}", cursor.u64("chain ID")) for index in range(count))
        if cursor.left():
            lines.append(item_str(1, "Unexpected data", cursor.rest().hex()))
        return lines


def p_text(names: Optional[Dict[int, str]], value: int) -> str:
    if names is None:
        return f"0x{value:02x}"
    return f"0x{value:02x} ({names.get(value, 'UNRECOGNIZED')})"


class EthereumCommand(Command):
    def __init__(self, data: bytes, chunk: Optional[ChunkInfo] = None,
                 on_error: Optional[Callable[[int], None]] = None):
        super().__init__(data)
        self.chunk = chunk
        self.on_error = on_error
        if self.ins in KNOWN_INS:
            self.ins_str = f"Instruction: 0x{self.ins:02x} ({Ins(self.ins).name})"
            self.description = INS_DESCRIPTIONS[Ins(self.ins)]
        else:
            self.ins_str = f"Instruction: 0x{self.ins:02x} (UNRECOGNIZED)"
            self.description = "Unknown instruction"
        self.p1_str = f"P1: {p_text(self.p1_names(), self.p1)}"
        self.p2_str = f"P2: {p_text(self.p2_names(), self.p2)}"
        try:
            self.lines = self.describe_chunks()
        except Exception as error:
            raw_payload_bytes = self.data
            if chunk is not None and chunk.payload is not None:
                raw_payload_bytes = chunk.payload
            self.lines = [item_str(1, "Decoding error", str(error)),
                          item_str(1, "Raw payload", raw_payload_bytes.hex())]

    def p1_names(self) -> Optional[Dict[int, str]]:
        if self.ins in TLV_P1_INS:
            return TLV_P1_NAMES
        elif self.ins in (Ins.EIP712_STRUCT_DEF, Ins.EIP712_STRUCT_IMPL) and self.p2 == EIP712_V2:
            return TLV_P1_NAMES
        elif self.ins == Ins.PROVIDE_NETWORK_INFO and self.p2 == P2_NETWORK_INFO:
            return TLV_P1_NAMES
        elif self.ins == Ins.EIP712_STRUCT_IMPL and self.p2 == P2_STRUCT_FIELD:
            return P1_FIELD_VALUE_NAMES
        elif self.ins == Ins.EIP712_FILTERING and self.p2 > P2_FILTERING_MESSAGE_INFO:
            return P1_FIELD_FILTER_NAMES
        return P1_NAMES.get(self.ins)

    def p2_names(self) -> Optional[Dict[int, str]]:
        """In TLV mode, the P2 of these commands is the position of the chunk"""
        if self.ins == Ins.PROVIDE_ERC20_TOKEN_INFORMATION and self.p1 == P1_ERC20_TLV:
            return TLV_P2_NAMES
        elif self.ins == Ins.PROVIDE_TX_CHECK and self.p1 == P1_TX_CHECK_DESCRIPTOR:
            return TLV_P2_NAMES
        return P2_NAMES.get(self.ins)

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
        decoder = payload_decoder(self.ins, self.p1, self.p2)
        if decoder is None:
            return raw_payload(payload)
        return decoder(payload)

    @property
    def response_type(self) -> Type[Response]:
        ins = self.ins
        if ins == Ins.GET_PUBLIC_KEY:
            return PublicKeyResponse
        elif ins == Ins.GET_ETH2_PUBLIC_KEY:
            return Eth2PublicKeyResponse
        elif ins in (Ins.SIGN, Ins.SIGN_PERSONAL_MESSAGE, Ins.SIGN_EIP_712_MESSAGE, Ins.SIGN_EIP7702_AUTHORIZATION):
            return SignatureResponse
        elif ins == Ins.GET_APP_CONFIGURATION:
            return AppConfigurationResponse
        elif ins == Ins.GET_CHALLENGE:
            return ChallengeResponse
        elif ins == Ins.PERFORM_PRIVACY_OPERATION:
            return PrivacyOperationResponse
        elif ins in (Ins.PROVIDE_ERC20_TOKEN_INFORMATION, Ins.PROVIDE_NFT_INFORMATION):
            return AssetIndexResponse
        elif ins == Ins.PROVIDE_TX_CHECK and self.p1 == P1_TX_CHECK_OPT_IN:
            return OptInResponse
        elif ins == Ins.PROVIDE_NETWORK_INFO and self.p2 == P2_NETWORK_GET:
            return NetworkListResponse
        return EthereumResponse

    def dropped_payload_lines(self) -> List[str]:
        """The payload in progress that an error ends, decoded as far as it goes"""
        if self.chunk is None or not self.chunk.more:
            return []
        apdus = f"{self.chunk.received} APDU{'s' if self.chunk.received > 1 else ''}"
        lines = [item_str(1, "Payload dropped", f"{apdus}, {len(self.chunk.assembled)} bytes, "
                                                "decoded as far as it goes:")]
        try:
            return lines + self.describe_payload(self.chunk.assembled)
        except Exception as error:
            return lines + [item_str(1, "Decoding error", str(error)),
                            item_str(1, "Raw payload", self.chunk.assembled.hex())]

    @property
    def next(self) -> Callable[[bytes], Response]:
        def build_response(data: bytes) -> Response:
            response = self.response_type(data)
            if response.code not in (SUCCESS, COMMAND_CODE_NOT_SUPPORTED):
                if isinstance(response, EthereumResponse):
                    response.lines.extend(self.dropped_payload_lines())
                if self.on_error is not None:
                    self.on_error(response.code)
            return response
        return build_response

    def __str__(self):
        return "\n".join([
            super().__str__(),
            summary(f"ETHEREUM APDU | {self.ins_str} - {self.p1_str} - {self.p2_str}"),
            summary(self.description),
        ] + self.lines)
