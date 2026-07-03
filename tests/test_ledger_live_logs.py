"""APDU extraction from Ledger Live logs.

The logs in data/ledger_live_logs/ are made up: each one copies the shape of the real logs of its period, with fake
values. Do not add real logs to this repository: they contain user data, such as xpubs, account IDs and the analytics
user ID.
"""

import json
from pathlib import Path

import pytest

from dale.legacy_ledger_live_logs import extract_legacy_apdus
from dale.ledger_live_logs import parse_logs
from dale.logger import _extract_apdus_from_ledger_live_logs as extract, extract_apdus_web

LOGS = Path(__file__).parent / "data" / "ledger_live_logs"

# The APDUs that every made-up log contains, oldest first
APDUS = [
    "=> b001000000",
    "<= 0105424f4c4f5305312e362e319000",
    "=> e0d800000845786368616e6765",
    "<= 9000",
    "=> e003000000",
    "<= 4142434445464748494a9000",
]


def read(name: str) -> str:
    return (LOGS / name).read_text(encoding="utf8")


@pytest.mark.parametrize("name", [
    "ledger_live_desktop_2024_11.json",    # "apdu" type: read by the LogsViewer code
    "ledger_live_desktop_2025_06.json",    # "Sending APDU" with a payload: read by the legacy code
    "ledger_live_desktop_2025_10.json",    # "[sendApdu]" with a payload: read by the legacy code
    "ledger_wallet_desktop_2026_04.json",  # "live-dmk-logger" type, "[exchange]" messages: read by the LogsViewer code
    "ledger_wallet_desktop_2026_09.json",  # "DMK[<tag>]" type, "[exchange]" messages: read by the LogsViewer code
])
def test_desktop_logs(name):
    assert extract(read(name)) == APDUS


def test_mobile_logs_are_newest_first():
    text = read("ledger_live_mobile_2025_04.json")
    assert extract(text) == APDUS[::-1]
    assert extract_apdus_web(text, reverse=True).splitlines() == APDUS


def test_legacy_code_is_not_used_when_the_logsviewer_code_finds_apdus():
    old_entry = {"type": "live-dmk-logger", "message": "[sendApdu]",
                 "data": {"data": {"apdu": {"hex": "0xe0ff000000"}}}}
    mixed = json.dumps([old_entry] + json.loads(read("ledger_wallet_desktop_2026_09.json")))
    assert extract_legacy_apdus(parse_logs(mixed)) == ["=> e0ff000000"]  # the legacy code alone would find it
    assert extract(mixed) == APDUS  # but only the APDUs found by the LogsViewer code are used


def test_wrapped_and_newline_delimited_logs():
    entries = json.loads(read("ledger_wallet_desktop_2026_09.json"))
    assert extract(json.dumps({"logs": entries})) == APDUS
    assert extract("\n".join(json.dumps(entry) for entry in entries)) == APDUS


def test_log_without_apdus():
    assert extract(json.dumps([{"type": "action", "message": "FETCH_SETTINGS"}])) == []


def test_apdu_file_is_not_a_log():
    assert extract("# comment\n=> b001000000\n<= 9000\n") is None
