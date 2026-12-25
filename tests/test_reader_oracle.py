# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for APDU chaining, EF reader, and strictly bounded key verification oracle."""

from __future__ import annotations

import pytest

from sim2softsim.apdu import MockSimState, MockSimTransport
from sim2softsim.ef_reader import decode_plmn_bytes, read_card_snapshot
from sim2softsim.oracle import (
    ChallengeBudget,
    OracleLimitError,
    verify_gsm_key,
    verify_usim_milenage,
)
from sim2softsim.tlv_profile import encode_iccid_ef, encode_imsi_ef

KI = bytes.fromhex("EB215756028D60E3275E613320AEC880")
OPC = bytes.fromhex("FB2A3D1B360F599ABAB99DB8669F8308")
USIM_AID = bytes.fromhex("a0000000871002ffffffff8901010000")
RAND_0 = bytes.fromhex("39fa2f4e3d523d8619a73b4f65c3e14d")


def _build_usim_mock(
    sqn: int = 0,
    chunk_response: bool = False,
    use_wrong_le: bool = False,
    max_auth_calls: int = 16,
) -> MockSimTransport:
    dir_rec = bytes([0x61, 2 + len(USIM_AID), 0x4F, len(USIM_AID)]) + USIM_AID
    state = MockSimState(
        usim_aid=USIM_AID,
        auth_mode="milenage",
        ki=KI,
        opc=OPC,
        sqn=sqn,
        chunk_response=chunk_response,
        use_wrong_le=use_wrong_le,
        max_auth_calls=max_auth_calls,
        files={
            ("3F00", "2FE2"): encode_iccid_ef("89001010123456789012"),
            ("3F00", "7FF0", "6F07"): encode_imsi_ef("001010123456789"),
            ("3F00", "7FF0", "6FAD"): bytes.fromhex("00000002"),
            ("3F00", "7FF0", "6F46"): b"\x00TestNet" + b"\xff" * 9,
            ("3F00", "7FF0", "6F7B"): bytes.fromhex("00f11031f220ffffff"),
            ("3F00", "7FF0", "6F60"): bytes.fromhex("00f110800003f2704000"),
            ("3F00", "7FF0", "6F78"): bytes.fromhex("0001"),
            ("3F00", "7FF0", "6F38"): bytes.fromhex("9e7f"),
        },
        records={
            ("3F00", "2F00"): [dir_rec],
            ("3F00", "7FF0", "6F42"): [b"\xff" * 52],
        },
    )
    return MockSimTransport(state)


def _build_gsm_mock() -> MockSimTransport:
    state = MockSimState(
        auth_mode="comp128v1",
        ki=KI,
        chunk_response=True,
        files={
            ("3F00", "2FE2"): encode_iccid_ef("8930272000000000001"),
            ("3F00", "7F20", "6F07"): encode_imsi_ef("302720123456789"),
            ("3F00", "7F20", "6F46"): b"\x00GSM2G" + b"\xff" * 11,
        },
    )
    return MockSimTransport(state)


def test_usim_snapshot_with_chaining_and_wrong_le() -> None:
    transport = _build_usim_mock(chunk_response=True, use_wrong_le=True)
    snap = read_card_snapshot(transport)
    assert snap.card_profile == "usim"
    assert snap.iccid == "89001010123456789012"
    assert snap.imsi == "001010123456789"
    assert snap.mnc_digits == 2
    assert snap.spn == "TestNet"
    assert snap.fplmn_list == ["001-01", "132-02"]
    assert snap.plmn_wact == [{"plmn": "001-01", "act_hex": "8000"}, {"plmn": "302-07", "act_hex": "4000"}]
    assert snap.ki_readable is False
    assert snap.capability == "public_efs_only"
    assert snap.usim_aid_hex == USIM_AID.hex()


def test_gsm_fallback_snapshot() -> None:
    snap = read_card_snapshot(_build_gsm_mock())
    assert snap.card_profile == "gsm"
    assert snap.iccid == "8930272000000000001"
    assert snap.imsi == "302720123456789"
    assert snap.spn == "GSM2G"
    assert snap.ki_readable is False


def test_decode_plmn_three_digit_mnc() -> None:
    assert decode_plmn_bytes(bytes.fromhex("032270")) == "302-072"
    assert decode_plmn_bytes(b"\xff\xff\xff") is None


def test_usim_oracle_match_auts_mismatch_and_blocked() -> None:
    transport = _build_usim_mock(sqn=5, chunk_response=True)
    budget = ChallengeBudget(limit=3)
    res_ok = verify_usim_milenage(transport, KI, OPC, budget, usim_aid=USIM_AID, rand=RAND_0, sqn=32)
    assert res_ok.verified is True
    assert res_ok.status == "match"
    res_auts = verify_usim_milenage(transport, KI, OPC, budget, usim_aid=USIM_AID, rand=RAND_0, sqn=10)
    assert res_auts.verified is True
    assert res_auts.status == "match_via_auts"
    assert res_auts.sqn_ms == 32
    wrong_ki = bytes(b ^ 0x01 for b in KI)
    res_bad = verify_usim_milenage(transport, wrong_ki, OPC, budget, usim_aid=USIM_AID, rand=RAND_0, sqn=33)
    assert res_bad.verified is False
    assert res_bad.status == "mismatch"
    with pytest.raises(OracleLimitError):
        verify_usim_milenage(transport, KI, OPC, budget, usim_aid=USIM_AID, rand=RAND_0, sqn=34)
    blocked = _build_usim_mock(max_auth_calls=0)
    res_blk = verify_usim_milenage(blocked, KI, OPC, ChallengeBudget(limit=1), usim_aid=USIM_AID, rand=RAND_0)
    assert res_blk.verified is False
    assert res_blk.status == "auth_blocked"


def test_gsm_oracle_comp128v1_and_budget_bounds() -> None:
    transport = _build_gsm_mock()
    budget = ChallengeBudget(limit=2)
    ok = verify_gsm_key(transport, KI, budget, algo="comp128v1", rand=RAND_0)
    assert ok.verified is True
    assert ok.status == "match"
    bad = verify_gsm_key(transport, bytes(b ^ 0xFF for b in KI), budget, algo="comp128v1", rand=RAND_0)
    assert bad.verified is False
    assert bad.status == "mismatch"
    with pytest.raises(ValueError):
        ChallengeBudget(limit=4)
