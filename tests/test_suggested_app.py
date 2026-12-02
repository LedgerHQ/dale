"""The parser tries first the decoder of the application that runs, after OPEN_APP and START_SIGNING_TRANSACTION."""

from pathlib import Path
from typing import List, Optional, Tuple

from dale.base import Command, Factory, Response
from dale.logger import build_factories, process_text
from dale.parser import DefaultAPDUParser

DECODE = Path(__file__).parent / "data" / "decode"
OPEN_SOLANA = "=> e0d8000006536f6c616e61"
OPEN_BITCOIN = "=> e0d8000007426974636f696e"
START_SIGNING = "=> e00a000300"


def feed(lines: List[str], parser: Optional[DefaultAPDUParser] = None) -> DefaultAPDUParser:
    if parser is None:
        parser = DefaultAPDUParser(build_factories(None))
    with parser:
        for line in lines:
            parser.feed(line)
    return parser


def lines_until_signed(case: str) -> List[str]:
    lines = (DECODE / case / "apdus.txt").read_text(encoding="utf8").splitlines()
    signing = next(i for i, line in enumerate(lines) if line.startswith(START_SIGNING[:7]))
    return lines[:signing + 2]


class StubCommand(Command):
    def __init__(self, data: bytes, owner: str):
        super().__init__(data)
        self.owner = owner

    # The APDU with INS 0x99 makes the device run application B
    def suggested_app(self, response: Response) -> Optional[str]:
        return "B" if self.ins == 0x99 else None


class StubFactory(Factory):
    def __init__(self, name: str):
        self.app_names = (name,)

    def is_recognized(self, data: bytes, hint_chaining: bool) -> Tuple[bool, bool]:
        return (True, False)

    def translate_command(self, data: bytes) -> Command:
        return StubCommand(data, self.app_names[0])


def test_suggested_factory_is_asked_first():
    parser = feed(["=> e001000000", "<= 9000", "=> e099000000", "<= 9000", "=> e001000000", "<= 9000"],
                  DefaultAPDUParser([StubFactory("A"), StubFactory("B")]))
    owners = [pair.command.owner for pair in parser.conversation]
    assert owners == ["A", "A", "B"]
    assert parser.suggested_app == "B"


def test_open_app():
    assert feed([OPEN_SOLANA, "<= 9000"]).suggested_app == "Solana"
    # Application not installed
    assert feed([OPEN_SOLANA, "<= 6807"]).suggested_app is None


def test_swap_suggests_the_refund_application():
    assert feed(lines_until_signed("swap_ng")).suggested_app == "Ethereum"


def test_sell_suggests_the_asset_in_application():
    assert feed(lines_until_signed("sell_ng")).suggested_app == "Ethereum"


def test_failed_signing_does_not_change_the_suggestion():
    lines = lines_until_signed("swap_ng")
    lines[-1] = "<= 6a84"
    assert feed([OPEN_SOLANA, "<= 9000"] + lines).suggested_app == "Solana"


def test_no_payer_from_a_previous_run():
    process_text((DECODE / "swap_ng" / "apdus.txt").read_text(encoding="utf8"))
    assert feed([START_SIGNING, "<= 9000"]).suggested_app is None


def test_application_without_decoder_changes_nothing():
    text = (DECODE / "solana_transfer" / "apdus.txt").read_text(encoding="utf8")
    opened = process_text(f"{OPEN_BITCOIN}\n<= 9000\n" + text)
    assert opened.endswith(process_text(text))


def test_legacy_sell_suggests_the_asset_in_application():
    # Legacy SELL sends CHECK_ASSET_IN with INS 0x08, the value of CHECK_PAYOUT_ADDRESS
    lines = (DECODE / "sell_legacy_check_asset_in" / "apdus.txt").read_text(encoding="utf8").splitlines()
    assert feed(lines + [START_SIGNING.replace("0300", "0100"), "<= 9000"]).suggested_app == "Ethereum"


EXIT_APP = "=> b0a7000000"


def test_exit_app_clears_the_suggestion():
    assert feed([OPEN_SOLANA, "<= 9000", EXIT_APP, "<= 9000"]).suggested_app is None
    # The exit failed: the application still runs
    assert feed([OPEN_SOLANA, "<= 9000", EXIT_APP, "<= 6e00"]).suggested_app == "Solana"


def test_rejected_payer_configuration_is_not_kept():
    lines = lines_until_signed("swap_ng")
    # CHECK_REFUND_ADDRESS, the FROM currency of a swap
    refund = next(i for i, line in enumerate(lines) if line.startswith("=> e00c"))
    lines[refund + 1] = "<= 6a80"
    assert feed(lines).suggested_app is None
