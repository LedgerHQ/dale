"""Selection of the applications that decode the APDUs, from the command line and the web version."""

from pathlib import Path

import pytest

from dale.logger import APPS, check_apps, init_parser, main, main_web, process_text

DECODE = Path(__file__).parent / "data" / "decode"
SOLANA_TEXT = (DECODE / "solana_transfer" / "apdus.txt").read_text(encoding="utf8")
SWAP_TEXT = (DECODE / "swap_ng" / "apdus.txt").read_text(encoding="utf8")


def test_default_is_all():
    assert "SOLANA APDU" in process_text(SOLANA_TEXT)
    assert "EXCHANGE APDU" in process_text(SWAP_TEXT)
    # All: both coin applications at the same time, which an explicit selection cannot do
    assert process_text(SWAP_TEXT, apps=None) == process_text(SWAP_TEXT)
    assert process_text(SWAP_TEXT) == process_text(SWAP_TEXT, apps=("exchange", "ethereum"))
    assert "ETHEREUM APDU" in process_text(SWAP_TEXT)
    with pytest.raises(ValueError):
        process_text(SWAP_TEXT, apps=APPS)


def test_exchange_only_does_not_decode_solana():
    output = process_text(SOLANA_TEXT, apps=("exchange",))
    assert "SOLANA APDU" not in output
    # The APDUs are still printed raw
    assert "=> e00500000d038000002c800001f580003039" in output


def test_solana_only_does_not_decode_exchange():
    output = process_text(SWAP_TEXT, apps=("solana",))
    assert "EXCHANGE APDU" not in output
    assert "START_NEW_TRANSACTION" not in output


def test_ethereum_decodes_the_coin_application_apdus_of_a_swap():
    output = process_text(SWAP_TEXT, apps=("exchange", "ethereum"))
    assert "ETHEREUM APDU | Instruction: 0x04 (SIGN)" in output
    assert "ETHEREUM APDU" not in process_text(SWAP_TEXT, apps=("exchange", "solana"))


def test_ethereum_does_not_decode_solana_apdus():
    assert process_text(SOLANA_TEXT, apps=("exchange", "ethereum")) == process_text(SOLANA_TEXT, apps=("exchange",))


def test_no_application_still_decodes_default_apdus():
    output = process_text("=> b001000000\n<= 9000\n", apps=())
    assert "GET_VERSION" in output


@pytest.mark.parametrize("apps", [("solana", "ethereum"), ("exchange", "bitcoin")])
def test_check_apps_rejects(apps):
    with pytest.raises(ValueError):
        check_apps(apps)
    with pytest.raises(ValueError):
        process_text(SOLANA_TEXT, apps=apps)


def test_check_apps_accepts_duplicates():
    check_apps(("solana", "solana", "exchange"))


def test_main_web_apps():
    assert main_web(SWAP_TEXT, apps="exchange,solana") == process_text(SWAP_TEXT, apps=("exchange", "solana"))
    # The web default is all the applications, as the CLI one
    assert main_web(SWAP_TEXT) == process_text(SWAP_TEXT, apps=None)
    assert main_web(SOLANA_TEXT, apps="all") == process_text(SOLANA_TEXT, apps=None)
    assert main_web(SOLANA_TEXT, apps="") == process_text(SOLANA_TEXT, apps=())
    with pytest.raises(ValueError):
        main_web(SOLANA_TEXT, apps="all,solana")


def test_cli_app_option():
    parser = init_parser()
    assert parser.parse_args(["file"]).app is None
    assert parser.parse_args(["--app", "exchange", "--app", "solana", "file"]).app == ["exchange", "solana"]
    assert parser.parse_args(["--app", "all", "file"]).app == ["all"]
    with pytest.raises(SystemExit):
        parser.parse_args(["--app", "bitcoin", "file"])


def run_cli(monkeypatch, capsys, *args):
    monkeypatch.setattr("sys.argv", ["dale", *args, str(DECODE / "swap_ng" / "apdus.txt")])
    main()
    return capsys.readouterr().out


@pytest.mark.parametrize("args", [(), ("--app", "all")])
def test_cli_default_is_all(monkeypatch, capsys, args):
    assert run_cli(monkeypatch, capsys, *args) == process_text(SWAP_TEXT) + "\n"


def test_cli_selection(monkeypatch, capsys):
    assert "EXCHANGE APDU" not in run_cli(monkeypatch, capsys, "--app", "solana")


@pytest.mark.parametrize("args", [("--app", "all", "--app", "solana"), ("--app", "solana", "--app", "ethereum")])
def test_cli_rejects(monkeypatch, capsys, args):
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, capsys, *args)
