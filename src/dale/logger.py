#!/usr/bin/env python3

import logging
from argparse import ArgumentParser, RawTextHelpFormatter
from pathlib import Path
from typing import Optional

from dale.base import Factory
from dale.exchange import ExchangeFactory
from dale.default_apdus import DefaultAPDUsFactory
from dale.solana import SolanaFactory
from dale.ledger_live_logs import extract_apdus, parse_logs
from dale.legacy_ledger_live_logs import extract_legacy_apdus
from dale.parser import DefaultAPDUParser


def init_parser() -> ArgumentParser:
    parser = ArgumentParser(description="Explicit logging of a list of APDUs",
                            formatter_class=RawTextHelpFormatter)
    parser.add_argument("apdu_file", metavar="APDU_FILE",
                        help="The file containing the list of APDUs",
                        type=Path)
    parser.add_argument("--reverse", action="store_true",
                        help="Read APDU file in reverse order (bottom to top)")
    return parser


# Return the APDU lines of a Ledger Live log, or None if the input is not a Ledger Live log.
# The parsing is a copy of the Ledger Live LogsViewer, see ledger_live_logs.py.
def _extract_apdus_from_ledger_live_logs(text: str) -> Optional[list[str]]:
    try:
        logs = parse_logs(text)
    except ValueError:
        return None
    apdus = extract_apdus(logs).splitlines()
    if not apdus:
        # Mid-2025 logs, which the LogsViewer no longer reads. Only tried when the LogsViewer code finds no APDU, so it
        # cannot change the output for recent logs.
        apdus = extract_legacy_apdus(logs)
    return apdus


# Core processing: takes raw file content as text, returns the decoded APDU output as a string
def process_text(text: str, reverse: bool = False) -> str:
    apdus = _extract_apdus_from_ledger_live_logs(text)
    if apdus is None:
        apdus = text.splitlines(keepends=True)

    if reverse:
        apdus.reverse()

    with DefaultAPDUParser([ExchangeFactory(), SolanaFactory(), DefaultAPDUsFactory(), Factory()]) as apdu_parser:
        for apdu in apdus:
            apdu_parser.feed(apdu)

    lines = [str(exchange) for exchange in apdu_parser.conversation]
    lines.append('=' * 45)
    lines.append('Finished.')
    return '\n'.join(lines)


# Entry point for the local python cli version
def main():
    logging.root.setLevel(logging.INFO)

    parser = init_parser()
    args = parser.parse_args()
    apdu_file = args.apdu_file.resolve()
    if not apdu_file.is_file():
        raise AssertionError(f"'{apdu_file}' does not exist or is not a file! Aborting")
    logging.info("Reading from %s", apdu_file)

    with apdu_file.open("r", encoding="utf8") as f:
        text = f.read()

    print(process_text(text, reverse=args.reverse))


# Return extracted APDU lines if input is a Ledger Live log, empty string otherwise (for web intermediate display)
def extract_apdus_web(text: str, reverse: bool = False) -> str:
    apdus = _extract_apdus_from_ledger_live_logs(text)
    if apdus is None:
        return ''
    if reverse:
        apdus.reverse()
    return '\n'.join(apdus)


# Entry point for the web version (called from Pyodide in index.html)
def main_web(text: str, reverse: bool = False) -> str:
    return process_text(text, reverse=reverse)


if __name__ == '__main__':
    main()
