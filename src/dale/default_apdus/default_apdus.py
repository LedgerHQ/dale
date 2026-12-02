from dale.base import Command, Response, Factory, DASHBOARD
from typing import Optional, Tuple

from ..utils import lv_digest, l_digest
from ..display import summary, item_str


class DefaultClaIns:
    DEFAULT_APDU_INS_GET_VERSION        = (0xB0, 0x01)
    DEFAULT_APDU_INS_GET_SEED_COOKIE    = (0xB0, 0x02)
    DEFAULT_APDU_INS_PKI_CERTIFICATE    = (0xB0, 0x06)
    DEFAULT_APDU_INS_STACK_CONSUMPTION  = (0xB0, 0x57)
    DEFAULT_APDU_INS_APPLICATION_EXIT   = (0xB0, 0xA7)
    DEFAULT_APDU_INS_APPLICATION_OPEN   = (0xE0, 0xD8)

    @classmethod
    def get_default_instructions(cls):
        return [
            cls.DEFAULT_APDU_INS_GET_VERSION,
            cls.DEFAULT_APDU_INS_GET_SEED_COOKIE,
            cls.DEFAULT_APDU_INS_PKI_CERTIFICATE,
            cls.DEFAULT_APDU_INS_STACK_CONSUMPTION,
            cls.DEFAULT_APDU_INS_APPLICATION_EXIT,
            cls.DEFAULT_APDU_INS_APPLICATION_OPEN,
        ]


def is_valid_default_ins(cla: int, ins: int) -> bool:
    for instruction in DefaultClaIns.get_default_instructions():
        if (cla, ins) == instruction:
            return True
    return False


def default_ins_to_text(cla: int, ins: int) -> str:
    instruction_map = {
        DefaultClaIns.DEFAULT_APDU_INS_GET_VERSION: "GET_VERSION",
        DefaultClaIns.DEFAULT_APDU_INS_GET_SEED_COOKIE: "GET_SEED_COOKIE",
        DefaultClaIns.DEFAULT_APDU_INS_PKI_CERTIFICATE: "PKI_CERTIFICATE",
        DefaultClaIns.DEFAULT_APDU_INS_STACK_CONSUMPTION: "STACK_CONSUMPTION",
        DefaultClaIns.DEFAULT_APDU_INS_APPLICATION_EXIT: "APPLICATION_EXIT",
        DefaultClaIns.DEFAULT_APDU_INS_APPLICATION_OPEN: "APPLICATION_OPEN",
    }

    return instruction_map.get((cla, ins), "UNKNOWN_INSTRUCTION")


# Copied by hand from CERTIFICATE_PUBLIC_KEY_USAGE_* in ledger-secure-sdk/include/os_pki.h
PKI_KEY_USAGES = {
    0x01: "GENUINE_CHECK",
    0x02: "EXCHANGE_PAYLOAD",
    0x03: "NFT_METADATA",
    0x04: "TRUSTED_NAME",
    0x05: "BACKUP_PROVIDER",
    0x06: "RECOVER_ORCHESTRATOR",
    0x07: "PLUGIN_METADATA",
    0x08: "COIN_META",
    0x09: "SEED_ID_AUTH",
    0x0A: "TX_SIMU_SIGNER",
    0x0B: "CALLDATA",
    0x0C: "NETWORK",
    0x0D: "SWAP_TEMPLATE",
    0x0E: "LES_MULTISIG",
    0x0F: "GATED_SIGNING",
    0x10: "LKRP_TOPIC",
    0x11: "PERPS_DATA",
}


def text_str(raw: bytes) -> str:
    """The text between quotes, or its hex when it is not UTF-8"""
    try:
        return f"'{raw.decode()}'"
    except UnicodeDecodeError:
        return f"{raw.hex()} (not UTF-8)"


class DefaultAPDUsFactory(Factory):

    def is_recognized(self, data: bytes, hint_chaining: bool) -> Tuple[bool, bool]:
        cla = data[0]
        ins = data[1]
        if not is_valid_default_ins(cla, ins):
            return (False, False)
        else:
            return (True, False)

    def translate_command(self, data: bytes) -> Command:
        cla = data[0]
        ins = data[1]
        if (cla, ins) == DefaultClaIns.DEFAULT_APDU_INS_GET_VERSION:
            return GetVersionCommand(data)
        if (cla, ins) == DefaultClaIns.DEFAULT_APDU_INS_GET_SEED_COOKIE:
            return GetSeedCookieCommand(data)
        if (cla, ins) == DefaultClaIns.DEFAULT_APDU_INS_PKI_CERTIFICATE:
            return PkiCertificateCommand(data)
        if (cla, ins) == DefaultClaIns.DEFAULT_APDU_INS_STACK_CONSUMPTION:
            return StackConsumptionCommand(data)
        if (cla, ins) == DefaultClaIns.DEFAULT_APDU_INS_APPLICATION_EXIT:
            return ExitApplicationCommand(data)
        if (cla, ins) == DefaultClaIns.DEFAULT_APDU_INS_APPLICATION_OPEN:
            return OpenApplicationCommand(data)
        else:
            raise NotImplementedError


class DefaultAPDUsCommand(Command):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.ins_str = f"CLA: 0x{self.cla:02x}, INS: 0x{self.ins:02x} ({default_ins_to_text(self.cla, self.ins)})"
        self.header = f"DEFAULT APDU | {self.ins_str}"

    @property
    def next(self):
        return DefaultAPDUsResponse

    def __str__(self):
        return "\n".join([
            super().__str__(),
            summary(self.header),
            summary(self.summary),
        ])


class DefaultAPDUsResponse(Response):
    def __init__(self, data: bytes):
        super().__init__(data)

    def __str__(self):
        if self.code == 0x9000:
            result = "SUCCESS"
        else:
            result = f"ERROR ({hex(self.code)} - 'UNKNOWN')"
        return "\n".join([
            super().__str__(),
            summary(self.summary),
            result
        ])


class GetVersionCommand(DefaultAPDUsCommand):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.summary = "Request application name and version"

    @property
    def next(self):
        return GetVersionResponse


class GetVersionResponse(DefaultAPDUsResponse):
    def __init__(self, data):
        super().__init__(data)
        self.summary = "Name and version of the currently started application"
        # Only a success carries the name and version, before the status word
        self.has_payload = self.code == 0x9000 and len(self.data) > 0
        if self.has_payload:
            self.format, remaining_apdu = l_digest(self.data)
            self.name_length, self.name, remaining_apdu = lv_digest(remaining_apdu)
            self.version_length, self.version, remaining_apdu = lv_digest(remaining_apdu)
            self.flags_length, self.flags, _ = lv_digest(remaining_apdu)

    def __str__(self):
        if not self.has_payload:
            return super().__str__()
        return "\n".join([
            super().__str__(),
            item_str(1, "Format", self.format),
            item_str(1, "Name length", self.name_length),
            item_str(1, "Name", text_str(self.name)),
            item_str(1, "Version length", self.version_length),
            item_str(1, "Version", text_str(self.version)),
            item_str(1, "flags length", self.flags_length),
            item_str(1, "flags", self.flags),
        ])


class GetSeedCookieCommand(DefaultAPDUsCommand):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.summary = "Request the seed cookie, a value derived from the seed"

    @property
    def next(self):
        return GetSeedCookieResponse


class GetSeedCookieResponse(DefaultAPDUsResponse):
    def __init__(self, data):
        super().__init__(data)
        self.summary = "Seed cookie, given only when the PIN is validated"


class PkiCertificateCommand(DefaultAPDUsCommand):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.summary = "Load a PKI certificate, which signs the descriptors that follow"

    @property
    def next(self):
        return PkiCertificateResponse

    def __str__(self):
        usage = PKI_KEY_USAGES.get(self.p1, "UNRECOGNIZED")
        return "\n".join([
            super().__str__(),
            item_str(1, "Key usage", f"0x{self.p1:02x} ({usage})"),
        ])


class PkiCertificateResponse(DefaultAPDUsResponse):
    def __init__(self, data):
        super().__init__(data)
        self.summary = "The device accepts or refuses the certificate"


class StackConsumptionCommand(DefaultAPDUsCommand):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.summary = "Request the stack consumption, only on debug builds"

    @property
    def next(self):
        return StackConsumptionResponse


class StackConsumptionResponse(DefaultAPDUsResponse):
    def __init__(self, data):
        super().__init__(data)
        self.summary = "Stack consumption"


class ExitApplicationCommand(DefaultAPDUsCommand):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.summary = "Request application exit"

    @property
    def next(self):
        return ExitApplicationResponse

    # The application exits on success, the device shows the dashboard
    def suggested_app(self, response: Response) -> Optional[str]:
        if response.code != 0x9000:
            return None
        return DASHBOARD

    def __str__(self):
        return "\n".join([
            super().__str__(),
        ])


class ExitApplicationResponse(DefaultAPDUsResponse):
    def __init__(self, data):
        super().__init__(data)
        self.summary = "Application acknowledges the request to exit"

    def __str__(self):
        return "\n".join([
            super().__str__(),
        ])


class OpenApplicationCommand(DefaultAPDUsCommand):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.summary = "Request application opening from Dashboard"
        self.name_length = data[4]
        self.name = data[5:5 + self.name_length]

    @property
    def next(self):
        return OpenApplicationResponse

    # The dashboard opens the application on success
    def suggested_app(self, response: Response) -> Optional[str]:
        if response.code != 0x9000:
            return None
        return self.name.decode("utf-8", errors="replace")

    def __str__(self):
        return "\n".join([
            super().__str__(),
            item_str(1, "Name length", self.name_length),
            item_str(1, "Name", text_str(self.name)),
        ])


class OpenApplicationResponse(DefaultAPDUsResponse):
    def __init__(self, data):
        super().__init__(data)
        self.summary = "Dashboard acknowledges the request to open the application"

    def __str__(self):
        return "\n".join([
            super().__str__(),
        ])
