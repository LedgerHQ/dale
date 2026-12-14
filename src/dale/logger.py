#!/usr/bin/env python3

import logging
from argparse import ArgumentParser, RawTextHelpFormatter
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

from dale.base import Factory
from dale.ethereum import EthereumFactory
from dale.exchange import ExchangeFactory
from dale.default_apdus import DefaultAPDUsFactory
from dale.solana import SolanaFactory
from dale.ledger_live_logs import extract_apdus, parse_logs
from dale.legacy_ledger_live_logs import extract_legacy_apdus
from dale.log_order import is_newest_first_apdu_text, is_newest_first_ledger_live_logs
from dale.parser import DefaultAPDUParser


# The applications the user can select. The factories are loaded in this order.
APPS = ("exchange", "solana", "ethereum")
# The applications that use the Exchange library mode. Only one of them can be selected.
COIN_APPS = ("solana", "ethereum")
# The CLI value that loads all the applications, without the limit of one coin application. It is the CLI default.
ALL = "all"
# The values of --reverse and the reverse argument of the processing functions: auto detects the order of the APDUs
# (None), on reads them bottom to top (True), off top to bottom (False)
REVERSE_CHOICES: Dict[str, Optional[bool]] = {"auto": None, "on": True, "off": False}
APP_FACTORIES: Dict[str, Callable[[], Factory]] = {
    "exchange": ExchangeFactory,
    "solana": SolanaFactory,
    "ethereum": EthereumFactory,
}


# Raise ValueError if the selection has an unknown application or more than one coin application
def check_apps(apps: Iterable[str]) -> None:
    apps = list(apps)
    unknown = [app for app in apps if app not in APPS]
    if unknown:
        raise ValueError(f"Unknown application(s): {', '.join(unknown)}. Choose from: {', '.join(APPS)}")
    coin_apps = sorted({app for app in apps if app in COIN_APPS})
    if len(coin_apps) > 1:
        raise ValueError(f"Select at most one of {', '.join(COIN_APPS)}, not {' and '.join(coin_apps)}")


# The factories of the selected applications, then the ones that are always loaded.
# apps None: all the applications, without the limit of one coin application.
def build_factories(apps: Optional[Iterable[str]]) -> List[Factory]:
    if apps is None:
        apps = APPS
    else:
        apps = list(apps)
        check_apps(apps)
    factories: List[Factory] = []
    for app in APPS:
        factory = APP_FACTORIES[app]
        if app in apps:
            factories.append(factory())
    # The default APDUs do not overlap with the applications, and the last factory takes any APDU as raw
    factories.extend([DefaultAPDUsFactory(), Factory()])
    return factories


def init_parser() -> ArgumentParser:
    parser = ArgumentParser(description="Explicit logging of a list of APDUs",
                            formatter_class=RawTextHelpFormatter)
    parser.add_argument("apdu_file", metavar="APDU_FILE",
                        help="The file containing the list of APDUs",
                        type=Path)
    parser.add_argument("--reverse", choices=tuple(REVERSE_CHOICES), default="auto",
                        help="Order of the APDUs of the file.\n"
                             "on: read it in reverse order (bottom to top).\n"
                             "off: read it in file order (top to bottom).\n"
                             "auto: detect logs recorded newest first, and read them bottom to top.\n"
                             "Default: auto. With on or off the detection does not run")
    parser.add_argument("--app", action="append", choices=APPS + (ALL,),
                        help="Application to decode. Repeat it to select several, with at most one of "
                             f"{', '.join(COIN_APPS)}.\n"
                             f"Default: {ALL}, every application")
    return parser


# Return the parsed Ledger Live log, or None if the input is not a Ledger Live log.
def _parse_ledger_live_logs(text: str) -> Optional[list[dict[str, Any]]]:
    try:
        return parse_logs(text)
    except ValueError:
        return None


# Return the APDU lines of a Ledger Live log, in the order of the log.
# The parsing is a copy of the Ledger Live LogsViewer, see ledger_live_logs.py.
def _extract_apdus(logs: list[dict[str, Any]]) -> list[str]:
    apdus = extract_apdus(logs).splitlines()
    if not apdus:
        # Mid-2025 logs, which the LogsViewer no longer reads. Only tried when the LogsViewer code finds no APDU, so it
        # cannot change the output for recent logs.
        apdus = extract_legacy_apdus(logs)
    return apdus


# Return the APDU lines of a Ledger Live log, or None if the input is not a Ledger Live log. The order is the one of the
# log, newest first for the logs recorded that way.
def _extract_apdus_from_ledger_live_logs(text: str) -> Optional[list[str]]:
    logs = _parse_ledger_live_logs(text)
    return None if logs is None else _extract_apdus(logs)


# The user choice wins: reverse True or False is used as it is, and the detection does not run.
# reverse None: the detection decides.
def _resolve_reverse(reverse: Optional[bool], is_newest_first: Callable[[], bool]) -> bool:
    if reverse is not None:
        return reverse
    detected = is_newest_first()
    if detected:
        logging.info("The APDUs are recorded newest first: reading them bottom to top (use --reverse off to disable)")
    return detected


# Return the APDU lines of a Ledger Live log in the order to read them, or None if the input is not a Ledger Live log.
def _read_ledger_live_apdus(text: str, reverse: Optional[bool]) -> Optional[list[str]]:
    logs = _parse_ledger_live_logs(text)
    if logs is None:
        return None
    apdus = _extract_apdus(logs)
    if _resolve_reverse(reverse, lambda: is_newest_first_ledger_live_logs(logs)):
        apdus.reverse()
    return apdus


# Core processing: takes raw file content as text, returns the decoded APDU output as a string
# apps: the selected applications. None: all the applications.
# reverse: True reads the APDUs bottom to top, False top to bottom. None: detected from the input (--reverse auto).
def process_text(text: str, reverse: Optional[bool] = None, apps: Optional[Iterable[str]] = None) -> str:
    factories = build_factories(apps)
    apdus = _read_ledger_live_apdus(text, reverse)
    if apdus is None:
        apdus = text.splitlines(keepends=True)
        if _resolve_reverse(reverse, lambda: is_newest_first_apdu_text(apdus)):
            apdus.reverse()

    with DefaultAPDUParser(factories) as apdu_parser:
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
    apps: Optional[List[str]] = None
    # No --app, or only --app all: all the applications
    if args.app and set(args.app) != {ALL}:
        if ALL in args.app:
            parser.error(f"--app {ALL} cannot be combined with another application")
        apps = args.app
        try:
            check_apps(apps)
        except ValueError as e:
            parser.error(str(e))
    apdu_file = args.apdu_file.resolve()
    if not apdu_file.is_file():
        raise AssertionError(f"'{apdu_file}' does not exist or is not a file! Aborting")
    logging.info("Reading from %s", apdu_file)

    with apdu_file.open("r", encoding="utf8") as f:
        text = f.read()

    print(process_text(text, reverse=REVERSE_CHOICES[args.reverse], apps=apps))


# Return extracted APDU lines if input is a Ledger Live log, empty string otherwise (for web intermediate display)
# reverse: True, False or None (detected), as in process_text
def extract_apdus_web(text: str, reverse: Optional[bool] = None) -> str:
    apdus = _read_ledger_live_apdus(text, reverse)
    if apdus is None:
        return ''
    return '\n'.join(apdus)


# Entry point for the web version (called from Pyodide in index.html)
# apps: the selected applications, comma separated. "all", the default, is every application, as --app all.
# Empty means none.
def main_web(text: str, reverse: Optional[bool] = None, apps: str = ALL) -> str:
    selected = [app.strip() for app in apps.split(",") if app.strip()]
    if ALL in selected:
        if len(selected) > 1:
            raise ValueError(f"{ALL} cannot be combined with another application")
        return process_text(text, reverse=reverse, apps=None)
    return process_text(text, reverse=reverse, apps=selected)


if __name__ == '__main__':
    main()
