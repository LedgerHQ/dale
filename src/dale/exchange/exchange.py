from enum import IntEnum
from base64 import urlsafe_b64decode
from typing import Any, Callable, NamedTuple, Optional, List, Tuple
from ecdsa import curves
from ecdsa.curves import Curve
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from dale.base import Command, Response, Factory

from .pb import NewTransactionResponse, NewSellResponse, NewFundResponse
from ..utils import lv_digest, l_digest, bytes_to_raw_str
from ..display import summary, title, item_str
from . import signature_tester as signature_tester
from . import spec_tester as spec_tester

CONFIGURATION_DER_SIGNATURE_LENGTH = 70

EXCHANGE_CLA = 0xE0


class Ins(IntEnum):
    GET_VERSION_COMMAND                  = 0x02
    START_NEW_TRANSACTION_COMMAND        = 0x03
    SET_PARTNER_KEY_COMMAND              = 0x04
    CHECK_PARTNER_COMMAND                = 0x05
    PROCESS_TRANSACTION_RESPONSE_COMMAND = 0x06
    CHECK_TRANSACTION_SIGNATURE_COMMAND  = 0x07
    CHECK_PAYOUT_ADDRESS                 = 0x08
    CHECK_ASSET_IN                       = 0x0B
    CHECK_ASSET_IN_NO_DISPLAY            = 0x0D
    CHECK_REFUND_ADDRESS_AND_DISPLAY     = 0x09
    CHECK_REFUND_ADDRESS_NO_DISPLAY      = 0x0C
    PROMPT_UI_DISPLAY                    = 0x0F
    START_SIGNING_TRANSACTION            = 0x0A


def valid_ins(ins: int) -> bool:
    try:
        Ins(ins)
    except ValueError:
        return False
    return True


INS = {
    int(Ins.GET_VERSION_COMMAND):                  'GET_VERSION',
    int(Ins.START_NEW_TRANSACTION_COMMAND):        'START_NEW_TRANSACTION',
    int(Ins.SET_PARTNER_KEY_COMMAND):              'SET_PARTNER_KEY',
    int(Ins.CHECK_PARTNER_COMMAND):                'CHECK_PARTNER',
    int(Ins.PROCESS_TRANSACTION_RESPONSE_COMMAND): 'PROCESS_TRANSACTION_RESPONSE',
    int(Ins.CHECK_TRANSACTION_SIGNATURE_COMMAND):  'CHECK_TRANSACTION_SIGNATURE',
    int(Ins.CHECK_PAYOUT_ADDRESS):                 'CHECK_PAYOUT_ADDRESS',
    int(Ins.CHECK_ASSET_IN):                       'CHECK_ASSET_IN',
    int(Ins.CHECK_ASSET_IN_NO_DISPLAY):            'CHECK_ASSET_IN_NO_DISPLAY',
    int(Ins.CHECK_REFUND_ADDRESS_AND_DISPLAY):     'CHECK_REFUND_ADDRESS_AND_DISPLAY',
    int(Ins.CHECK_REFUND_ADDRESS_NO_DISPLAY):      'CHECK_REFUND_ADDRESS_NO_DISPLAY',
    int(Ins.PROMPT_UI_DISPLAY):                    'PROMPT_UI_DISPLAY',
    int(Ins.START_SIGNING_TRANSACTION):            'START_SIGNING_TRANSACTION'
}


class Rate(IntEnum):
    FIXED = 0x00
    FLOATING = 0x01


RATE = {
    int(Rate.FIXED): 'FIXED',
    int(Rate.FLOATING): 'FLOATING'
}


class SubCommand(IntEnum):
    SWAP = 0x00
    SELL = 0x01
    FUND = 0x02
    SWAP_NG = 0x03
    SELL_NG = 0x04
    FUND_NG = 0x05


SUBCOMMAND_MASK = 0x0F

SUBCOMMAND_TO_TEXT = {
    int(SubCommand.SWAP): 'SWAP',
    int(SubCommand.SELL): 'SELL',
    int(SubCommand.FUND): 'FUND',
    int(SubCommand.SWAP_NG): 'SWAP_NG',
    int(SubCommand.SELL_NG): 'SELL_NG',
    int(SubCommand.FUND_NG): 'FUND_NG',
}


class Extension(IntEnum):
    P2_NONE = (0x00 << 4)
    P2_EXTEND = (0x01 << 4)
    P2_MORE = (0x02 << 4)


EXTENSION_MASK = 0xF0

EXTENSION_TO_TEXT = {
    int(Extension.P2_NONE): 'P2_NONE',
    int(Extension.P2_EXTEND): 'P2_EXTEND',
    int(Extension.P2_MORE): 'P2_MORE',
    int(Extension.P2_MORE | Extension.P2_EXTEND): 'P2_MORE & P2_EXTEND',
}


class CurveId(IntEnum):
    SECP256K1 = 0x00
    SECP256R1 = 0x01


class PayloadEncoding(IntEnum):
    BYTES_ARRAY = 0x00
    BASE_64_URL = 0x01


BASE_64_URL_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

# The Exchange app decodes base64url payloads with base64_decode() in app-exchange src/base64.c. DALE decodes them the
# same way, to show the bytes that the device parsed:
# - '/' gives the same value as '_' (63)
# - any other character outside the base64url alphabet, '+' and '=' included, gives the invalid value 64: the device
#   does not skip it, and it changes the decoded bytes
# - at most two '=' are removed from the end
DEVICE_BASE_64_VALUES = {**{char: value for value, char in enumerate(BASE_64_URL_ALPHABET)}, ord("/"): 63}
DEVICE_BASE_64_INVALID_VALUE = 64
# Size of the buffer that receives the decoded payload, in deserialize_protobuf_payload() of src/process_transaction.c
DEVICE_DECODED_MAX_SIZE = 512


def strip_device_padding(payload: bytes) -> bytes:
    for _ in range(2):
        if payload.endswith(b"="):
            payload = payload[:-1]
    return payload


def device_base_64_url_decode(payload: bytes) -> bytes:
    """Decodes like base64_decode() of the Exchange app. Raises ValueError where the Exchange app fails."""
    if len(payload) % 4 == 1:
        raise ValueError(f"{len(payload)} characters cannot be base64url (1 more than a multiple of 4)")
    values = [DEVICE_BASE_64_VALUES.get(char, DEVICE_BASE_64_INVALID_VALUE) for char in strip_device_padding(payload)]
    decoded = bytearray()
    # Each group of 4 characters gives 3 bytes, a shorter last group gives 1 byte less than its length
    for i in range(0, len(values), 4):
        group = values[i:i + 4]
        if len(group) > 1:
            decoded.append((group[0] << 2 | group[1] >> 4) & 0xFF)
        if len(group) > 2:
            decoded.append((group[1] << 4 | group[2] >> 2) & 0xFF)
        if len(group) > 3:
            decoded.append((group[2] << 6 | group[3]) & 0xFF)
    if not decoded:
        raise ValueError("nothing to decode")
    if len(decoded) > DEVICE_DECODED_MAX_SIZE:
        raise ValueError(f"{len(decoded)} decoded bytes, over the {DEVICE_DECODED_MAX_SIZE} bytes of the Exchange app "
                         "buffer")
    return bytes(decoded)


def lenient_base_64_url_decode(payload: bytes) -> bytes:
    """Most likely meaning of a payload that is not valid base64url: '+' is read as '-' (standard base64 uses '+' where
    base64url uses '-'), and the other invalid characters are removed. The Exchange app does not decode this way."""
    cleaned = bytes(char for char in payload.replace(b"+", b"-") if char in DEVICE_BASE_64_VALUES)
    if len(cleaned) % 4 == 1:
        raise ValueError(f"{len(cleaned)} characters cannot be base64url (1 more than a multiple of 4)")
    if not cleaned:
        raise ValueError("nothing to decode")
    return urlsafe_b64decode(cleaned + b"=" * (-len(cleaned) % 4))


def base_64_url_warnings(payload: bytes) -> List[str]:
    invalid = [f"{chr(char)!r} at offset {offset}"
               for offset, char in enumerate(strip_device_padding(payload)) if char not in DEVICE_BASE_64_VALUES]
    if not invalid:
        return []
    more = f" and {len(invalid) - 3} more" if len(invalid) > 3 else ""
    return [title(2, f"/!\\ Not base64url, the Exchange app does not skip them: {', '.join(invalid[:3])}{more}")]


class Decoding(NamedTuple):
    data: Optional[bytes]  # The decoded bytes, None when the base64url decoding failed
    message: Any  # The protobuf message, None when the decoding or the parsing failed
    error: Optional[str]


class SignatureComputation(IntEnum):
    BINARY_ENCODED_PAYLOAD = 0x00
    DOT_PREFIXED_BASE_64_URL = 0x01


class SignatureEncoding(IntEnum):
    DER = 0x00
    PLAIN_R_S = 0x01


ERRORS = {
    0x6A80: "INCORRECT_COMMAND_DATA",
    0x6A81: "DESERIALIZATION_FAILED",
    0x6A82: "WRONG_TRANSACTION_ID",
    0x6A83: "INVALID_ADDRESS",
    0x6A84: "USER_REFUSED",
    0x6A85: "INTERNAL_ERROR",
    0x6A86: "WRONG_P1",
    0x6A87: "WRONG_P2_SUBCOMMAND",
    0x6A88: "WRONG_P2_EXTENSION",
    0x6A89: "INVALID_P2_EXTENSION",
    0x6A8A: "MEMORY_CORRUPTION ",
    0x6A8B: "AMOUNT_FORMATTING_FAILED ",
    0x6A8C: "APPLICATION_NOT_INSTALLED",
    0x6A8D: "WRONG_EXTRA_ID_OR_EXTRA_DATA",
    0x6E00: "CLASS_NOT_SUPPORTED",
    0x6E01: "MALFORMED_APDU",
    0x6E02: "INVALID_DATA_LENGTH",
    0x6D00: "INVALID_INSTRUCTION",
    0x6D01: "UNEXPECTED_INSTRUCTION",
    0x9D1A: "SIGN_VERIFICATION_FAIL",
}


class ExchangeMemory:
    partner_full_credentials: Optional[bytes] = None
    partner_key: Optional[bytes] = None
    partner_curve: Optional[Curve] = None
    reconstructed_data: Optional[bytes] = None
    transaction: Optional[bytes] = None
    # The application name in the coin configuration of the FROM currency: the application that signs
    payer_appname: Optional[bytes] = None

    def reset(self):
        self.partner_full_credentials = None
        self.partner_key = None
        self.partner_curve = None
        self.reconstructed_data = None
        self.transaction = None
        self.payer_appname = None


class ExchangeFactory(Factory):
    app_names = ("Exchange",)

    def __init__(self) -> None:
        # One memory for each run, so that nothing goes from one run to the next
        self.memory = ExchangeMemory()

    def is_recognized(self, data: bytes, hint_chaining: bool) -> Tuple[bool, bool]:
        if data[0] != EXCHANGE_CLA:
            return (False, False)
        if len(data) <= 1:
            return (False, False)

        ins = data[1]
        if not valid_ins(ins):
            return (False, False)
        elif ins == Ins.GET_VERSION_COMMAND or ins == Ins.START_NEW_TRANSACTION_COMMAND:
            # If data is coherent, claim this one and hint claim for following commands
            return ((data[4] == 0x00), (data[4] == 0x00))
        elif not hint_chaining:
            return (False, False)
        else:
            # We are currently chain claiming APDUs, relinquish claim on the final one
            return (True, ins != Ins.START_SIGNING_TRANSACTION)

    def translate_command(self, data: bytes) -> Command:
        ins = data[1]
        if ins == Ins.GET_VERSION_COMMAND:
            return GetVersionCommand(data, self.memory)
        if ins == Ins.START_NEW_TRANSACTION_COMMAND:
            return StartNewTransactionCommand(data, self.memory)
        elif ins == Ins.SET_PARTNER_KEY_COMMAND:
            return SetPartnerKeyCommand(data, self.memory)
        elif ins == Ins.CHECK_PARTNER_COMMAND:
            return CheckPartnerCommand(data, self.memory)
        elif ins == Ins.PROCESS_TRANSACTION_RESPONSE_COMMAND:
            return ProcessTransactionCommand(data, self.memory)
        elif ins == Ins.CHECK_TRANSACTION_SIGNATURE_COMMAND:
            return CheckTransactionSignatureCommand(data, self.memory)
        elif ins == Ins.CHECK_PAYOUT_ADDRESS:
            return CheckPayoutAddress(data, self.memory)
        elif ins == Ins.CHECK_REFUND_ADDRESS_AND_DISPLAY:
            return CheckRefundAddressAndDisplay(data, self.memory)
        elif ins == Ins.CHECK_ASSET_IN:
            return CheckAssetIn(data, self.memory)
        elif ins == Ins.CHECK_ASSET_IN_NO_DISPLAY:
            return CheckAssetIn(data, self.memory)
        elif ins == Ins.CHECK_REFUND_ADDRESS_NO_DISPLAY:
            return CheckRefundAddressNoDisplay(data, self.memory)
        elif ins == Ins.PROMPT_UI_DISPLAY:
            return PromptUIDisplay(data, self.memory)
        elif ins == Ins.START_SIGNING_TRANSACTION:
            return StartSigningTransaction(data, self.memory)
        else:
            return ExchangeCommand(data)


class ExchangeResponse(Response):
    def __str__(self):
        if self.code == 0x9000:
            result = "SUCCESS"
        else:
            result = f"ERROR ({hex(self.code)} - '{ERRORS.get(self.code, 'UNKNOWN')}')"
        return "\n".join([
            super().__str__(),
            result
        ])


class ExchangeCommand(Command):
    def __init__(self, data: bytes, memory: Optional[ExchangeMemory] = None):
        super().__init__(data)
        self.error = False
        if self.ins in INS:
            self.ins_str = f"Instruction: 0x{self.ins:02x} ({INS[self.ins]})"
        else:
            self.ins_str = f"Instruction: 0x{self.ins:02x} (UNRECOGNIZED)"
        if self.rate in RATE:
            self.rate_str = f"Rate: 0x{self.rate:02x} ({RATE[self.rate]})"
        else:
            self.rate_str = f"Rate: 0x{self.rate:02x} (UNRECOGNIZED)"
        if self.subcommand in SUBCOMMAND_TO_TEXT:
            self.subcommand_str = f"Flow: 0x{self.subcommand:02x} ({SUBCOMMAND_TO_TEXT[self.subcommand]})"
        else:
            self.subcommand_str = f"Flow: 0x{self.subcommand:02x} (UNRECOGNIZED)"
        if self.extension in EXTENSION_TO_TEXT:
            self.extension_str = f"Extension: 0x{self.extension:02x} ({EXTENSION_TO_TEXT[self.extension]})"
        else:
            self.extension_str = f"Extension: 0x{self.extension:02x} (UNRECOGNIZED)"

    @property
    def rate(self):
        return self.p1

    @property
    def subcommand(self):
        return self.p2 & SUBCOMMAND_MASK

    @property
    def is_ng(self):
        return (self.subcommand in [SubCommand.SWAP_NG, SubCommand.SELL_NG, SubCommand.FUND_NG])

    @property
    def is_legacy(self):
        return not self.is_ng

    @property
    def is_swap(self):
        return (self.subcommand in [SubCommand.SWAP, SubCommand.SWAP_NG])

    @property
    def is_sell(self):
        return (self.subcommand in [SubCommand.SELL, SubCommand.SELL_NG])

    @property
    def is_fund(self):
        return (self.subcommand in [SubCommand.FUND, SubCommand.FUND_NG])

    @property
    def extension(self):
        return self.p2 & EXTENSION_MASK

    @property
    def next(self):
        return ExchangeResponse

    def __str__(self):
        return "\n".join([
            super().__str__(),
            f"EXCHANGE APDU | {self.ins_str} - {self.rate_str} - {self.subcommand_str} - {self.extension_str}"
        ])


class GetVersionResponse(ExchangeResponse):
    def __init__(self, data):
        super().__init__(data)
        # TODO: real fix by having the GetVersionCommand refuse to recognize
        # assert len(self.data) == 3

    @property
    def major(self) -> int:
        return self.data[0]

    @property
    def minor(self) -> int:
        return self.data[1]

    @property
    def patch(self) -> int:
        return self.data[2]

    def __str__(self):
        return "\n".join([
            super().__str__(),
            f"Version: {self.major}.{self.minor}.{self.patch}"
        ])


class GetVersionCommand(ExchangeCommand):
    @property
    def next(self):
        return GetVersionResponse


class StartNewTransactionResponse(ExchangeResponse):
    @property
    def transaction_id(self) -> str:
        return bytes_to_raw_str(self.data) if len(self.data) == 32 else str(self.data)

    def __str__(self):
        return "\n".join([
            super().__str__(),
            item_str(1, "Transaction ID", self.transaction_id),
        ])


class StartNewTransactionCommand(ExchangeCommand):
    def __init__(self, data: bytes, memory: ExchangeMemory):
        super().__init__(data)
        memory.reset()

    @property
    def next(self):
        return StartNewTransactionResponse

    def __str__(self):
        return "\n".join([
            super().__str__(),
            summary("Starting a new transaction"),
        ])


class SetPartnerKeyCommand(ExchangeCommand):
    def __init__(self, data: bytes, memory: ExchangeMemory):
        super().__init__(data)
        self.name_length = self.data[0]
        self.name = self.data[1:1 + self.name_length]
        if self.is_ng:
            self.curve_int = self.data[1 + self.name_length]
            if self.curve_int == CurveId.SECP256K1:
                self.partner_curve = curves.SECP256k1
                self.curve_str = f"0x{self.curve_int:02x} (SECP256K1)"
            elif self.curve_int == CurveId.SECP256R1:
                self.partner_curve = curves.NIST256p
                self.curve_str = f"0x{self.curve_int:02x} (SECP256R1)"
            else:
                self.partner_curve = None
                self.curve_str = f"0x{self.curve_int:02x} (UNRECOGNIZED)"
            pkey_offset = 1 + self.name_length + 1
        else:
            if self.is_swap:
                self.partner_curve = curves.SECP256k1
            else:
                self.partner_curve = curves.NIST256p
            pkey_offset = 1 + self.name_length

        self.public_key = self.data[pkey_offset:]

        memory.partner_full_credentials = self.data
        memory.partner_curve = self.partner_curve
        memory.partner_key = self.public_key

    def __str__(self):
        strings = [
            super().__str__(),
            summary("Partner credentials"),
            "",
            item_str(1, "Partner name length", self.name_length),
            item_str(1, "Partner name", self.name),
        ]
        if self.is_ng:
            strings.append(item_str(1, "Partner curve", self.curve_str))
        strings.append(item_str(1, "Partner public_key", self.public_key.hex()))
        return "\n".join(strings)


class CheckPartnerCommand(ExchangeCommand):
    def __init__(self, data: bytes, memory: ExchangeMemory):
        super().__init__(data)
        if signature_tester.check_ledger_prod_signature(memory.partner_full_credentials, self.data):
            self.sign_check_text = title(1, "(Valid signature of the partner credentials by the Ledger PROD key)")
        elif signature_tester.check_ledger_test_signature(memory.partner_full_credentials, self.data):
            self.sign_check_text = title(1, "(Valid signature of the partner credentials by the Ledger TEST key)")
        else:
            self.sign_check_text = title(1, "(/!\\ This is NOT a valid signature of the partner credentials)")

    @property
    def partner_signature(self):
        return self.data

    def __str__(self) -> str:
        strings = [
            super().__str__(),
            summary("Partner credentials signed by the Ledger key"),
            "",
            item_str(1, "Signature", self.data.hex()),
            self.sign_check_text,
        ]
        return "\n".join(strings)


class ProcessTransactionCommand(ExchangeCommand):
    def __init__(self, data: bytes, memory: ExchangeMemory):
        super().__init__(data)
        if self.extension & Extension.P2_EXTEND and memory.reconstructed_data is not None:
            memory.reconstructed_data += self.data
        else:
            memory.reconstructed_data = self.data
        self.current_raw_reception = memory.reconstructed_data

        if not self.extension & Extension.P2_MORE:
            # Finished receiving, let's parse
            self.parse_error = self.parse(memory.reconstructed_data)
            # The Exchange app rejects a truncated APDU with INCORRECT_COMMAND_DATA, before it keeps the transaction
            memory.transaction = self.payload if self.parse_error is None else None
            if self.parse_error is None:
                self.decode_pb()

    def parse(self, data: bytes) -> Optional[str]:
        """Reads the encoding, the transaction and the fees. Returns why the data is too short, if it is."""
        self.format_int: Optional[int] = None
        self.format_str: Optional[str] = None
        self.tx_len: Optional[int] = None
        self.payload = b""
        self.fees_length: Optional[int] = None
        self.fees = b""
        offset = 0
        if self.is_legacy:
            if self.is_swap:
                self.format_int = int(PayloadEncoding.BYTES_ARRAY)
            else:
                self.format_int = int(PayloadEncoding.BASE_64_URL)
        else:
            if len(data) < 1:
                return "no transaction encoding"
            self.format_int = data[0]
            if self.format_int == int(PayloadEncoding.BYTES_ARRAY):
                self.format_str = f"0x{self.format_int:02x} (BYTES_ARRAY)"
            elif self.format_int == int(PayloadEncoding.BASE_64_URL):
                self.format_str = f"0x{self.format_int:02x} (BASE_64_URL)"
            else:
                self.format_str = f"0x{self.format_int:02x} (UNRECOGNIZED)"
            offset = 1

        tx_offset = offset + self.size_of_payload_length_field
        if len(data) < tx_offset:
            return "no transaction length"
        self.tx_len = int.from_bytes(data[offset:tx_offset], "big")
        self.payload = data[tx_offset:tx_offset + self.tx_len]
        if len(self.payload) < self.tx_len:
            return f"transaction length is {self.tx_len}, but only {len(self.payload)} bytes follow"

        fees_offset = tx_offset + self.tx_len
        if len(data) <= fees_offset:
            return "no fees length"
        self.fees_length = data[fees_offset]
        self.fees = data[fees_offset + 1:fees_offset + 1 + self.fees_length]
        if len(self.fees) < self.fees_length:
            return f"fees length is {self.fees_length}, but only {len(self.fees)} bytes follow"
        return None

    @property
    def size_of_payload_length_field(self) -> int:
        return (2 if self.is_ng else 1)

    def spec_warning(self, message_name: str, field_name: str, value) -> List[str]:
        result = spec_tester.check_field_size(message_name, field_name, value)
        if result is None:
            return []
        actual_size, max_usable, is_over = result
        if not is_over:
            return []
        return [title(3, f"/!\\ {field_name} is {actual_size} bytes, over spec max of {max_usable}")]

    def decode_pb(self):
        self.payload_warnings: List[str] = []
        if self.format_int == int(PayloadEncoding.BASE_64_URL):
            self.payload_warnings = base_64_url_warnings(self.payload)
        self.decoding = self.decode(self.device_base_64_url_decode)
        # When the payload is not valid base64url, also show what the partner most likely meant
        self.lenient_decoding: Optional[Decoding] = None
        if self.payload_warnings:
            self.lenient_decoding = self.decode(lenient_base_64_url_decode)

    def device_base_64_url_decode(self, payload: bytes) -> bytes:
        # Checked by deserialize_protobuf_payload() in app-exchange src/process_transaction.c, before the decoding
        if self.is_ng and payload.startswith(b"."):
            raise ValueError("the Exchange app rejects an NG payload that starts with '.'")
        return device_base_64_url_decode(payload)

    def decode(self, base_64_url_decode: Callable[[bytes], bytes]) -> Decoding:
        """Decodes the payload with the given base64url decoder if it is encoded, then parses it"""
        data = None
        try:
            if self.format_int == int(PayloadEncoding.BYTES_ARRAY):
                data = self.payload
            elif self.format_int == int(PayloadEncoding.BASE_64_URL):
                data = base_64_url_decode(self.payload)
            else:
                raise ValueError(f"the Exchange app rejects the transaction encoding 0x{self.format_int:02x}")
            return Decoding(data, self.parse_pb(data), None)
        except ValueError as e:
            return Decoding(data, None, str(e))

    def parse_pb(self, data: bytes) -> Any:
        """Parses the message of the flow, for both encodings, as deserialize_protobuf_payload() of app-exchange"""
        message_type: Any
        if self.is_swap:
            message_type = NewTransactionResponse
        elif self.is_sell:
            message_type = NewSellResponse
        elif self.is_fund:
            message_type = NewFundResponse
        else:
            raise ValueError("unrecognized flow")
        try:
            return message_type.FromString(data)
        except Exception:
            # Not shown: the error text depends on the protobuf implementation
            raise ValueError(f"not a valid {message_type.DESCRIPTOR.name} protobuf message") from None

    @property
    def summary_str(self) -> str:
        suffix = "Transaction & fees proposed by the partner"
        if self.extension & Extension.P2_EXTEND:
            suffix += ", appending to previously received APDU"
        if self.extension & Extension.P2_MORE:
            suffix += ", expecting more APDU"
        return suffix

    def decoded_pb(self, decoded: Any) -> List[str]:
        ret: List[str] = []
        if self.is_swap:
            ret = [
                item_str(2, "payin_address", decoded.payin_address),
                *self.spec_warning("NewTransactionResponse", "payin_address", decoded.payin_address),
                item_str(2, "payin_extra_id", decoded.payin_extra_id),
                *self.spec_warning("NewTransactionResponse", "payin_extra_id", decoded.payin_extra_id),
                item_str(2, "payin_extra_data", bytes_to_raw_str(decoded.payin_extra_data)),
                *self.spec_warning("NewTransactionResponse", "payin_extra_data", decoded.payin_extra_data),
            ]
            if decoded.payin_extra_id != "" and decoded.payin_extra_data != b'':
                ret += [title(3, "warning: using both payin_extra_id and payin_extra_data is not valid")]
            if len(decoded.payin_extra_data) > 0:
                if len(decoded.payin_extra_data) != 33:
                    ret += [title(3, "warning: payin_extra_data should be empty or 33 bytes")]
                else:
                    ret += [item_str(3, "header", decoded.payin_extra_data[0])]
                    ret += [item_str(3, "signature", bytes_to_raw_str(decoded.payin_extra_data[1:]))]
            ret += [
                item_str(2, "refund_address", decoded.refund_address),
                *self.spec_warning("NewTransactionResponse", "refund_address", decoded.refund_address),
                item_str(2, "refund_extra_id", decoded.refund_extra_id),
                *self.spec_warning("NewTransactionResponse", "refund_extra_id", decoded.refund_extra_id),
                item_str(2, "payout_address", decoded.payout_address),
                *self.spec_warning("NewTransactionResponse", "payout_address", decoded.payout_address),
                item_str(2, "payout_extra_id", decoded.payout_extra_id),
                *self.spec_warning("NewTransactionResponse", "payout_extra_id", decoded.payout_extra_id),
                item_str(2, "currency_from", decoded.currency_from),
                *self.spec_warning("NewTransactionResponse", "currency_from", decoded.currency_from),
                item_str(2, "currency_to", decoded.currency_to),
                *self.spec_warning("NewTransactionResponse", "currency_to", decoded.currency_to),
                item_str(2, "amount_to_provider", bytes_to_raw_str(decoded.amount_to_provider)),
                *self.spec_warning("NewTransactionResponse", "amount_to_provider", decoded.amount_to_provider),
                item_str(3, "as int", int.from_bytes(decoded.amount_to_provider, 'big')),
                item_str(2, "amount_to_wallet", bytes_to_raw_str(decoded.amount_to_wallet)),
                *self.spec_warning("NewTransactionResponse", "amount_to_wallet", decoded.amount_to_wallet),
                item_str(3, "as int", int.from_bytes(decoded.amount_to_wallet, 'big')),
                item_str(2, "device_transaction_id", decoded.device_transaction_id),
                *self.spec_warning("NewTransactionResponse", "device_transaction_id",
                                   decoded.device_transaction_id),
                item_str(2, "device_transaction_id_ng", bytes_to_raw_str(decoded.device_transaction_id_ng)),
                *self.spec_warning("NewTransactionResponse", "device_transaction_id_ng",
                                   decoded.device_transaction_id_ng),
            ]
            if decoded.device_transaction_id != "" and decoded.device_transaction_id_ng != b'':
                ret += [title(3, "/!\\ using both device_transaction_id and device_transaction_id_ng is invalid")]
        elif self.is_sell:
            ret = [
                item_str(2, "trader_email", decoded.trader_email),
                *self.spec_warning("NewSellResponse", "trader_email", decoded.trader_email),
                item_str(2, "in_currency", decoded.in_currency),
                *self.spec_warning("NewSellResponse", "in_currency", decoded.in_currency),
                item_str(2, "in_amount", bytes_to_raw_str(decoded.in_amount)),
                *self.spec_warning("NewSellResponse", "in_amount", decoded.in_amount),
                item_str(3, "as int", int.from_bytes(decoded.in_amount, 'big')),
                item_str(2, "in_address", decoded.in_address),
                *self.spec_warning("NewSellResponse", "in_address", decoded.in_address),
                item_str(2, "out_currency", decoded.out_currency),
                *self.spec_warning("NewSellResponse", "out_currency", decoded.out_currency),
                item_str(2, "out_amount", decoded.out_amount),
                *self.spec_warning("UDecimal", "coefficient", decoded.out_amount.coefficient),
                item_str(2, "device_transaction_id", bytes_to_raw_str(decoded.device_transaction_id)),
                *self.spec_warning("NewSellResponse", "device_transaction_id", decoded.device_transaction_id),
            ]
        elif self.is_fund:
            ret = [
                item_str(2, "user_id", decoded.user_id),
                *self.spec_warning("NewFundResponse", "user_id", decoded.user_id),
                item_str(2, "account_name", decoded.account_name),
                *self.spec_warning("NewFundResponse", "account_name", decoded.account_name),
                item_str(2, "in_currency", decoded.in_currency),
                *self.spec_warning("NewFundResponse", "in_currency", decoded.in_currency),
                item_str(2, "in_amount", bytes_to_raw_str(decoded.in_amount)),
                *self.spec_warning("NewFundResponse", "in_amount", decoded.in_amount),
                item_str(3, "as int", int.from_bytes(decoded.in_amount, 'big')),
                item_str(2, "in_address", decoded.in_address),
                *self.spec_warning("NewFundResponse", "in_address", decoded.in_address),
                item_str(2, "device_transaction_id", bytes_to_raw_str(decoded.device_transaction_id)),
                *self.spec_warning("NewFundResponse", "device_transaction_id", decoded.device_transaction_id),
            ]
        return ret

    def decoding_str(self, decoding: Decoding, data_name: str, details_title: str) -> List[str]:
        strings = []
        # None when the base64url decoding failed
        if decoding.data is not None:
            strings.append(item_str(1, data_name, decoding.data.hex()))
        strings.append(title(2, details_title))
        if decoding.message is None:
            strings.append(title(3, f"FAILED to decode payload: {decoding.error}"))
        else:
            strings += self.decoded_pb(decoding.message)
        return strings

    def __str__(self) -> str:
        if self.extension & Extension.P2_MORE:
            strings = [
                super().__str__(),
                summary(self.summary_str),
                "",
                item_str(1, "Current transaction raw", self.current_raw_reception.hex()),
            ]
            return "\n".join(strings)
        else:
            # Header
            strings = [
                super().__str__(),
                summary(self.summary_str),
                "",
            ]

            # Format on NG apdus
            if self.is_ng and self.format_str is not None:
                strings.append(item_str(1, "Transaction encoding", self.format_str))

            if self.parse_error is not None:
                strings += [
                    item_str(1, "Received data", self.current_raw_reception.hex()),
                    title(2, f"FAILED to parse: {self.parse_error}"),
                ]
                return "\n".join(strings)

            # Raw TX
            strings += [
                item_str(1, "Transaction length", self.tx_len),
                item_str(1, "Transaction raw", self.payload.hex()),
                *self.payload_warnings,
                *self.decoding_str(self.decoding, "Urlsafe b64 decoded", "Transaction details:"),
            ]
            if self.lenient_decoding is not None:
                strings += self.decoding_str(self.lenient_decoding,
                                             "Lenient b64 decoded ('+' read as '-', other invalid characters removed)",
                                             "Lenient transaction details:")
            # Fees
            strings += [
                item_str(1, "Fees length", self.fees_length),
                item_str(1, "Fees", bytes_to_raw_str(self.fees)),
                item_str(2, "as int", int.from_bytes(self.fees, 'big')),
            ]
            return "\n".join(strings)


class CheckTransactionSignatureCommand(ExchangeCommand):
    def __init__(self, data: bytes, memory: ExchangeMemory):
        super().__init__(data)

        if self.is_ng:
            self.sig_computation_int = self.data[0]
            if self.sig_computation_int == SignatureComputation.BINARY_ENCODED_PAYLOAD:
                self.sig_computation_str = f"0x{self.sig_computation_int:02x} (BINARY_ENCODED_PAYLOAD)"
            elif self.sig_computation_int == SignatureComputation.DOT_PREFIXED_BASE_64_URL:
                self.sig_computation_str = f"0x{self.sig_computation_int:02x} (DOT_PREFIXED_BASE_64_URL)"
            else:
                self.sig_computation_str = f"0x{self.sig_computation_int:02x} (UNRECOGNIZED)"

            self.sig_encoding_int = self.data[1]
            if self.sig_encoding_int == SignatureEncoding.DER:
                self.sig_encoding_str = f"0x{self.sig_encoding_int:02x} (DER)"
            elif self.sig_encoding_int == SignatureEncoding.PLAIN_R_S:
                self.sig_encoding_str = f"0x{self.sig_encoding_int:02x} (PLAIN_R_S)"
            else:
                self.sig_encoding_str = f"0x{self.sig_encoding_int:02x} (UNRECOGNIZED)"

        else:
            if self.is_swap:
                self.sig_computation_int = SignatureComputation.BINARY_ENCODED_PAYLOAD
            else:
                self.sig_computation_int = SignatureComputation.DOT_PREFIXED_BASE_64_URL

            if self.is_sell:
                self.sig_encoding_int = SignatureEncoding.PLAIN_R_S
            else:
                self.sig_encoding_int = SignatureEncoding.DER

        if self.is_ng:
            self.signature = self.data[2:]
        else:
            self.signature = self.data

        if memory.transaction is not None and memory.partner_key is not None and memory.partner_curve is not None:
            if self.sig_computation_int == SignatureComputation.BINARY_ENCODED_PAYLOAD:
                message = memory.transaction
            else:
                message = b'.' + memory.transaction

            if self.sig_encoding_int == SignatureEncoding.DER:
                der_sig = self.signature
            else:
                r = int.from_bytes(self.signature[:32], 'big')
                s = int.from_bytes(self.signature[32:], 'big')
                der_sig = encode_dss_signature(r, s)

            if signature_tester.check_partner_signature(memory.partner_key, message, der_sig, memory.partner_curve):
                self.sign_check_text = "    (Valid signature of the transaction by the partner key)"
            else:
                self.sign_check_text = "    (/!\\ This is NOT a valid signature of the transaction by the partner key)"
        else:
            self.sign_check_text = "    No transaction to parse"

    def __str__(self):
        strings = [
            super().__str__(),
            summary("Signature by the partner of the proposed transaction"),
            "",
        ]
        if self.is_ng:
            strings += [
                item_str(1, "Signature computation", self.sig_computation_str),
                item_str(1, "Signature encoding", self.sig_encoding_str)
            ]
        strings += [
            item_str(1, "Signature", self.signature.hex()),
            self.sign_check_text,
        ]
        return "\n".join(strings)


class UnpackedDerivationPath:
    def __init__(self, derivation_path: bytes):
        self.valid = False
        self.bitcoin_format = None

        if len(derivation_path) % 4 <= 2:
            if len(derivation_path) % 4 == 2:
                # Bitcoin like derivation path
                self.bitcoin_format = derivation_path[0]
                derivation_path = derivation_path[1:]

            self.derivation_path_length = derivation_path[0]
            derivation_path = derivation_path[1:]
            if self.derivation_path_length == len(derivation_path) / 4:
                self.valid = True
                self.unpacked_derivation_path = "m"
                for chunk in [derivation_path[i:i + 4] for i in range(0, len(derivation_path), 4)]:
                    if chunk != b'':
                        value = int.from_bytes(chunk, byteorder='big')
                        if value & 2**31:
                            value_str = str(value & ~2**31) + "'"
                        else:
                            value_str = str(value)
                        self.unpacked_derivation_path += "/" + value_str

    def __str__(self):
        strings = []
        if not self.valid:
            strings += [
                title(2, "Failed to unpack derivation path, length does not match"),
            ]
        else:
            if self.bitcoin_format is not None:
                strings += [
                    item_str(2, "Bitcoin like format header", self.bitcoin_format),
                ]

            strings += [
                item_str(2, "Unpacked derivation path element number", self.derivation_path_length),
                item_str(2, "Unpacked derivation path", self.unpacked_derivation_path),
            ]
        return "\n".join(strings)


class CheckAddress(ExchangeCommand):
    summary: Optional[str] = None
    # True for the coin configuration of the FROM currency, the one of the application that signs
    is_payer = False

    def __init__(self, data: bytes, memory: ExchangeMemory):
        super().__init__(data)
        # gathering configuration
        if len(self.data) < 2:
            self.error = True

        self.configuration_length, self.configuration, remaining_apdu = lv_digest(self.data)

        self.ticker_length, self.ticker, remaining_conf = lv_digest(self.configuration)
        self.appname_length, self.appname, remaining_conf = lv_digest(remaining_conf)
        self.subconfiguration_length, self.subconfig, remaining_conf = lv_digest(remaining_conf)
        if self.subconfiguration_length > 0:
            self.subticker_length, self.subticker, remaining_subconf = lv_digest(self.subconfig)
            if len(remaining_subconf) > 0:
                self.subconf_has_coefficient = True
                self.coefficient, remaining_subconf = l_digest(remaining_subconf)
            else:
                self.subconf_has_coefficient = False

        self.signature_header, remaining_apdu = l_digest(remaining_apdu)
        self.signature_length, self.signature, remaining_apdu = lv_digest(remaining_apdu)
        full_signature = self.signature_header.to_bytes(length=1, byteorder='big') \
            + self.signature_length.to_bytes(length=1, byteorder='big') \
            + self.signature
        if signature_tester.check_ledger_prod_signature(self.configuration, full_signature):
            self.sign_check_text = title(1, "(Valid signature of the coin configuration by the Ledger PROD key)")
        elif signature_tester.check_ledger_test_signature(self.configuration, full_signature):
            self.sign_check_text = title(1, "(Valid signature of the coin configuration by the Ledger TEST key)")
        else:
            self.sign_check_text = title(1, "(/!\\ This is NOT a valid signature of the coin configuration)")

        self.raw_derivation_path_length, self.raw_derivation_path, remaining_apdu = lv_digest(remaining_apdu)
        self.unpacked_derivation_path = UnpackedDerivationPath(self.raw_derivation_path)

        # Exchange keeps the application name of every coin configuration except the payout one (TO currency of a
        # swap). Legacy SELL and FUND send CHECK_ASSET_IN with INS 0x08, the value of CHECK_PAYOUT_ADDRESS.
        legacy_sell_or_fund = self.subcommand in (SubCommand.SELL, SubCommand.FUND)
        legacy_asset_in = self.ins == Ins.CHECK_PAYOUT_ADDRESS and legacy_sell_or_fund
        # Kept in the memory only if the device accepts the configuration, see on_response
        self._memory = memory
        self._payer_appname: Optional[bytes] = None
        if (self.is_payer or legacy_asset_in) and not self.error:
            self._payer_appname = self.appname

    def on_response(self, response: Response) -> None:
        if response.code == 0x9000 and self._payer_appname is not None:
            self._memory.payer_appname = self._payer_appname

    def __str__(self):
        strings = [
            super().__str__(),
            summary(self.summary),
            "",
        ]
        if not self.error:
            strings += [
                item_str(1, "Coin configuration length", self.configuration_length),
                item_str(1, "Coin configuration", self.configuration.hex()),
                item_str(2, "Ticker length", self.ticker_length),
                item_str(2, "Ticker", self.ticker.decode()),
                item_str(2, "Application name length", self.appname_length),
                item_str(2, "Application name", self.appname.decode()),
                item_str(2, "Subconfiguration length", self.subconfiguration_length),
            ]
            if self.subconfiguration_length > 0:
                strings += [
                    item_str(3, "Raw subconfiguration", self.subconfig),
                    item_str(3, "Subticker length", self.subticker_length),
                    item_str(3, "Subticker", self.subticker.decode()),
                ]
                if self.subconf_has_coefficient:
                    strings += [
                        item_str(3, "Subconfiguration coefficient", self.coefficient),
                    ]
                else:
                    strings += [
                        title(3, "Subconfiguration does not have a coefficient"),
                    ]
            strings += [
                "",
                item_str(1, "Coin configuration signature header", self.signature_header),
                item_str(1, "Coin configuration signature length", self.signature_length),
                item_str(1, "Coin configuration signature", self.signature.hex()),
                self.sign_check_text,
                "",
                item_str(1, "Raw derivation path length", self.raw_derivation_path_length),
                item_str(1, "Raw derivation path", self.raw_derivation_path.hex()),
                str(self.unpacked_derivation_path),
            ]
        return "\n".join(strings)


class CheckPayoutAddress(CheckAddress):
    summary = "Configuration for TO currency"


class CheckAssetIn(CheckAddress):
    summary = "Configuration for FROM currency (sell and fund)"
    is_payer = True


class CheckRefundAddressAndDisplay(CheckAddress):
    summary = "Configuration for FROM currency. Start UI display if success."
    is_payer = True


class CheckRefundAddressNoDisplay(CheckAddress):
    summary = "Configuration for FROM currency"
    is_payer = True


class PromptUIDisplay(ExchangeCommand):
    def __str__(self):
        return "\n".join([
            super().__str__(),
            summary("Request the UI display"),
        ])


class StartSigningTransaction(ExchangeCommand):
    def __init__(self, data: bytes, memory: ExchangeMemory):
        super().__init__(data)
        self.payer_appname = memory.payer_appname

    # On success, the device starts the application of the FROM currency
    def suggested_app(self, response: Response) -> Optional[str]:
        if response.code != 0x9000 or self.payer_appname is None:
            return None
        return self.payer_appname.decode("utf-8", errors="replace")

    def __str__(self):
        return "\n".join([
            super().__str__(),
            summary("Request the start of the paying coin application"),
        ])
