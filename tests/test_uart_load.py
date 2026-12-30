# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for sim2softsim.uart_load (synthetic dummy TLV only)."""

import pytest

from sim2softsim.uart_load import format_uart_command, redact_line, validate_tlv

DUMMY_TLV = (
    "0112" + "080910101000000010"
    + "0214" + "98000000000000000001"
    + "0320" + "11" * 16
    + "0420" + "22" * 16
    + "0504" + "00000000"
)


def test_validate_tlv_accepts_130_hex_uppercase() -> None:
    norm = validate_tlv("  " + DUMMY_TLV.upper() + "\n")
    assert len(norm) == 130
    assert norm == DUMMY_TLV


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "0112" + "00" * 60,
        "9912" + DUMMY_TLV[4:],
        DUMMY_TLV[:-1] + "z",
    ],
)
def test_validate_tlv_rejects_malformed(bad: str) -> None:
    with pytest.raises(ValueError):
        validate_tlv(bad)


def test_format_and_redact() -> None:
    cmd = format_uart_command(DUMMY_TLV, "sim ")
    assert cmd == f"sim {DUMMY_TLV}\n".encode("ascii")
    assert redact_line(f"echo {DUMMY_TLV[50:82]}", DUMMY_TLV) == "<SOFTSIM_REDACTED>"
    assert redact_line("WATCHER_TX_SOFTSIM_OK len=130", DUMMY_TLV) == "WATCHER_TX_SOFTSIM_OK len=130"
