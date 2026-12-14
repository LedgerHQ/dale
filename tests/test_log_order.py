"""Detection of the logs recorded newest first, and the user choice that overrides it."""

import json
from pathlib import Path

import pytest

from dale.log_order import is_newest_first_apdu_text, is_newest_first_ledger_live_logs
from dale.logger import REVERSE_CHOICES, extract_apdus_web, init_parser, process_text

LOGS = Path(__file__).parent / "data" / "ledger_live_logs"

# The same exchanges, in order and newest first
IN_ORDER = "=> b001000000\n<= 0105424f4c4f5305312e362e319000\n=> e003000000\n<= 4142434445464748494a9000\n"
NEWEST_FIRST = "<= 4142434445464748494a9000\n=> e003000000\n<= 0105424f4c4f5305312e362e319000\n=> b001000000\n"


def read(name: str) -> str:
    return (LOGS / name).read_text(encoding="utf8")


def entries(*times, key="timestamp"):
    return [{"type": "apdu", key: time, "message": "=> b001000000"} for time in times]


def seconds(*numbers):
    return [f"2026-01-01T10:00:{number:02d}.000Z" for number in numbers]


@pytest.mark.parametrize("text, expected", [
    (NEWEST_FIRST, True),
    (IN_ORDER, False),
    ("# comment\n\n" + NEWEST_FIRST + "\n# end\n\n", True),
    ("", False),
    ("# only a comment\n", False),
    ("<= 9000\n", False),  # one line: it is not a response first and a command last
    ("=> b001000000\n", False),
    ("<= 9000\n=> b001000000\n<= 9000\n", False),  # ends with a response
    ("=> b001000000\n<= 9000\n=> b001000000\n", False),  # starts with a command
])
def test_apdu_text(text, expected):
    assert is_newest_first_apdu_text(text.splitlines(keepends=True)) is expected


@pytest.mark.parametrize("name, expected", [
    ("ledger_live_mobile_2025_04.json", True),
    ("ledger_live_desktop_2024_11.json", False),
    ("ledger_live_desktop_2025_06.json", False),
    ("ledger_live_desktop_2025_10.json", False),
    ("ledger_wallet_desktop_2026_04.json", False),
    ("ledger_wallet_desktop_2026_09.json", False),
])
def test_ledger_live_logs(name, expected):
    assert is_newest_first_ledger_live_logs(json.loads(read(name))) is expected


@pytest.mark.parametrize("logs, expected", [
    (entries(*seconds(9, 8, 7, 6, 5)), True),
    (entries(*seconds(5, 6, 7, 8, 9)), False),
    (entries(*seconds(9, 8, 7, 6, 5), key="date"), True),
    (entries(*seconds(9, 8, 7, 6, 5)) + entries(*seconds(5, 4, 3, 2, 1)), True),
    (entries(*seconds(9, 9, 9, 9, 9)), False),  # no clear order
    (entries(*seconds(9, 9, 8, 8, 7, 7, 6)), True),  # same times are not counted
    (entries(*seconds(9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1)), True),  # one entry out of order
    (entries(*seconds(9, 8, 9, 8, 9, 8)), False),  # mixed
    (entries(*seconds(9, 8)), False),  # too few entries to be sure
    ([], False),
    ([{"type": "apdu", "message": "=> b001000000"}] * 5, False),  # no time
    (entries("not a time", "9", "", "now", "2026"), False),
    ([None, 3, "text", []], False),
    # Times without "Z", and with a time zone
    (entries("2026-01-01T10:00:09", "2026-01-01T10:00:08", "2026-01-01T10:00:07", "2026-01-01T10:00:06"), True),
    (entries("2026-01-01T12:00:09+02:00", "2026-01-01T12:00:08+02:00", "2026-01-01T12:00:07+02:00",
             "2026-01-01T12:00:06+02:00"), True),
])
def test_ledger_live_logs_times(logs, expected):
    assert is_newest_first_ledger_live_logs(logs) is expected


# The order of the user wins over the detection, in both directions

IN_ORDER_APDUS = [
    "=> b001000000",
    "<= 0105424f4c4f5305312e362e319000",
    "=> e0d800000845786368616e6765",
    "<= 9000",
    "=> e003000000",
    "<= 4142434445464748494a9000",
]


def test_plain_text_is_read_by_the_detection():
    assert process_text(NEWEST_FIRST) == process_text(IN_ORDER)
    assert process_text(NEWEST_FIRST, reverse=None) == process_text(IN_ORDER)


def test_plain_text_user_choice_wins():
    # Forced reverse of a log that is already detected: one reversal, not two
    assert process_text(NEWEST_FIRST, reverse=True) == process_text(IN_ORDER)
    # Forced file order of a log that would be detected: the log is read as it is
    assert process_text(NEWEST_FIRST, reverse=False) != process_text(IN_ORDER)
    assert process_text(NEWEST_FIRST, reverse=False) == process_text(NEWEST_FIRST, reverse=False)
    # Forced reverse of a log that is not detected
    assert process_text(IN_ORDER, reverse=True) != process_text(IN_ORDER)
    assert process_text(IN_ORDER, reverse=False) == process_text(IN_ORDER)


def test_ledger_live_logs_are_read_by_the_detection():
    mobile = read("ledger_live_mobile_2025_04.json")
    assert extract_apdus_web(mobile).splitlines() == IN_ORDER_APDUS
    assert extract_apdus_web(mobile, reverse=None).splitlines() == IN_ORDER_APDUS
    assert process_text(mobile) == process_text("\n".join(IN_ORDER_APDUS))
    for name in ("ledger_live_desktop_2024_11.json", "ledger_wallet_desktop_2026_09.json"):
        assert extract_apdus_web(read(name)).splitlines() == IN_ORDER_APDUS


def test_ledger_live_logs_user_choice_wins():
    mobile = read("ledger_live_mobile_2025_04.json")
    desktop = read("ledger_wallet_desktop_2026_09.json")
    assert extract_apdus_web(mobile, reverse=True).splitlines() == IN_ORDER_APDUS  # one reversal, not two
    assert extract_apdus_web(mobile, reverse=False).splitlines() == IN_ORDER_APDUS[::-1]
    assert extract_apdus_web(desktop, reverse=True).splitlines() == IN_ORDER_APDUS[::-1]
    assert extract_apdus_web(desktop, reverse=False).splitlines() == IN_ORDER_APDUS


def test_decoding_does_not_run_the_detection_when_the_order_is_forced(monkeypatch):
    def fail(_):
        raise AssertionError("the detection must not run")

    monkeypatch.setattr("dale.logger.is_newest_first_apdu_text", fail)
    monkeypatch.setattr("dale.logger.is_newest_first_ledger_live_logs", fail)
    for reverse in (True, False):
        process_text(NEWEST_FIRST, reverse=reverse)
        process_text(read("ledger_live_mobile_2025_04.json"), reverse=reverse)


def test_cli_order_option():
    parser = init_parser()
    assert parser.parse_args(["file"]).reverse == "auto"
    for value in ("auto", "on", "off"):
        assert parser.parse_args(["--reverse", value, "file"]).reverse == value
    for invalid in (["--reverse", "file"], ["--reverse", "maybe", "file"], ["--no-reverse", "file"]):
        with pytest.raises(SystemExit):
            parser.parse_args(invalid)
    assert REVERSE_CHOICES == {"auto": None, "on": True, "off": False}
