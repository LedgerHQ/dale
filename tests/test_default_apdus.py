"""Decoding of the default APDUs (GET_VERSION, OPEN_APP), which the recordings of test_decode.py do not cover."""

import pytest

from dale.default_apdus.default_apdus import PKI_KEY_USAGES
from dale.logger import process_text

# GET_VERSION answer of the dashboard: format, name "BOLOS", version "1.6.1", no flags, status word
BOLOS_VERSION = "0105424f4c4f5305312e362e319000"
OPEN_EXCHANGE = "e0d800000845786368616e6765"  # OPEN_APP "Exchange" (8 bytes)


def test_get_version_without_flags():
    output = process_text(f"=> b001000000\n<= {BOLOS_VERSION}\n")
    assert "Name: 'BOLOS'" in output
    assert "Version: '1.6.1'" in output
    assert "flags length: 0" in output  # the status word is not read as flags


def test_get_version_error():
    output = process_text("=> b001000000\n<= 5515\n")
    assert "ERROR (0x5515 - 'UNKNOWN')" in output
    assert "Format:" not in output  # the status word is not read as a name and version


def test_get_version_success_without_data():
    output = process_text("=> b001000000\n<= 9000\n")
    assert "SUCCESS" in output
    assert "Format:" not in output


def test_open_app():
    output = process_text(f"=> {OPEN_EXCHANGE}\n<= 9000\n")
    assert "Name length: 8" in output
    assert "Name: 'Exchange'" in output  # the length byte is not part of the name


def test_open_app_error():
    output = process_text(f"=> {OPEN_EXCHANGE}\n<= 6807\n")
    assert "ERROR (0x6807 - 'UNKNOWN')" in output


def test_get_seed_cookie():
    output = process_text("=> b002000000\n<= 01009000\n")
    assert "(GET_SEED_COOKIE)" in output
    assert "Seed cookie, given only when the PIN is validated" in output


def test_stack_consumption():
    output = process_text("=> b057000000\n<= 000001009000\n")
    assert "(STACK_CONSUMPTION)" in output
    assert "Stack consumption" in output


def test_names_that_are_not_utf8():
    assert "Name: ffff (not UTF-8)" in process_text("=> b001000000\n<= 0102ffff05312e362e319000\n")
    assert "Name: ffff (not UTF-8)" in process_text("=> e0d8000002ffff\n<= 9000\n")


def test_pki_certificate():
    output = process_text("=> b0060400020102\n<= 9000\n")
    assert "(PKI_CERTIFICATE)" in output
    assert "Key usage: 0x04 (TRUSTED_NAME)" in output
    assert "SUCCESS" in output


@pytest.mark.parametrize("usage, name", sorted(PKI_KEY_USAGES.items()) + [(0x7F, "UNRECOGNIZED")])
def test_pki_certificate_key_usage_names(usage, name):
    output = process_text(f"=> b006{usage:02x}00020102\n<= 9000\n")
    assert f"Key usage: 0x{usage:02x} ({name})" in output


def test_pki_certificate_error():
    output = process_text("=> b0060400020102\n<= 5103\n")
    assert "ERROR (0x5103 - 'UNKNOWN')" in output
