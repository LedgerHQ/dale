from dataclasses import dataclass
from typing import NamedTuple, Optional, Tuple


@dataclass(frozen=True)
class INS:
    value: int
    name: str


class ChunkInfo(NamedTuple):
    """The state of a payload sent in several APDUs, after one of them"""
    # The number of APDUs of the payload received so far
    received: int
    # More APDUs follow
    more: bool
    # The whole payload, once the last APDU is received
    payload: Optional[bytes]
    # The bytes of the payload received so far
    assembled: bytes = b""


# Returned by Command.suggested_app when the device goes back to the dashboard: no application runs
DASHBOARD = ""


class Command:
    def __init__(self, apdu: bytes):
        self.apdu = apdu
        self.cla = apdu[0]
        self.ins = apdu[1]
        self.p1 = apdu[2]
        self.p2 = apdu[3]

        if len(apdu) == 4:
            self.len = 0
        else:
            self.len = apdu[4]

        self.data = apdu[5:]

    @property
    def next(self):
        return Response

    # Called by the parser with the response, before suggested_app. For the commands that remember something only
    # if the device accepted them.
    def on_response(self, response: "Response") -> None:
        pass

    # The name of the application that the device runs after this command, as the device names it ("Solana",
    # "Exchange", ...). The parser asks the factory of this application first for the next APDUs.
    # None: no change. DASHBOARD: no application runs.
    def suggested_app(self, response: "Response") -> Optional[str]:
        return None

    def __str__(self):
        string = "\n".join([
            "=" * 120,
            f"=> {self.apdu.hex()}"
        ])
        if len(self.data) != self.len:
            string = "\n".join([
                string,
                f"/!\\ Mismatch between advertised length {self.len} and actual length {len(self.data)}"
            ])
        return string


class Response:
    def __init__(self, data: bytes):
        self.rapdu = data
        self.code = int.from_bytes(data[-2:], 'big')
        self.data = data[:-2]

    def __str__(self):
        return "\n".join([
            "-" * 120,
            f"<= {self.rapdu.hex()}"
        ])


class Factory:
    # The names of the applications that this factory decodes, as the device names them.
    # Empty for the factories that are not for an application.
    app_names: Tuple[str, ...] = ()

    def is_recognized(self, data: bytes, hint_chaining: bool) -> Tuple[bool, bool]:
        return (True, False)

    def translate_command(self, data: bytes) -> Command:
        return Command(data)


@dataclass(frozen=True)
class APDUPair:
    command: Command
    response: Optional[Response]

    def __str__(self):
        return '\n'.join([
            str(self.command),
            str(self.response) if self.response else 'No response to this command'
        ])
