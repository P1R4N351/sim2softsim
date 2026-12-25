# SPDX-License-Identifier: GPL-3.0-or-later
"""Known-answer crypto tests from Osmocom osmo-hlr tests/auc/auc_test.c."""

from __future__ import annotations

import pytest

from sim2softsim.crypto_sim import (
    comp128v1,
    comp128v2,
    comp128v3,
    derive_opc,
    milenage_build_autn,
    milenage_f1_f1star,
    milenage_f2345,
    milenage_f5star,
    milenage_gsm_c2_c3,
    milenage_verify_auts,
)

# Osmocom osmo-hlr tests/auc/auc_test.c (sysmoUSIM-SJS1 / sysmoISIM-SJA2 vectors).
KI = bytes.fromhex("EB215756028D60E3275E613320AEC880")
OPC = bytes.fromhex("FB2A3D1B360F599ABAB99DB8669F8308")
RAND_0 = bytes.fromhex("39fa2f4e3d523d8619a73b4f65c3e14d")


def test_comp128v1_osmocom_vector() -> None:
    sres, kc = comp128v1(KI, RAND_0)
    assert sres.hex() == "429d5b27"
    assert kc.hex() == "241a5b16aeb8e400"


@pytest.mark.parametrize(
    ("rand_hex", "expected_hex"),
    [
        ("00000000000000000000000000000000", "34b4225bf16b96e118a85800"),
        ("00102030405060708090A0B0C0D0E0F0", "a892a8efd6d33e3650372c00"),
        ("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "f699f0baba87114f0350bc00"),
    ],
)
def test_comp128v2_osmocom_vectors(rand_hex: str, expected_hex: str) -> None:
    sres, kc = comp128v2(bytes.fromhex("AA" * 16), bytes.fromhex(rand_hex))
    assert (sres + kc).hex() == expected_hex


@pytest.mark.parametrize(
    ("rand_hex", "expected_hex"),
    [
        ("C2746977B2BDFC92BFBD7B108E31888F", "13349e628f46c2871403e8bd"),
        ("EEC4692F450CC83E13E2B71D59B3A3A6", "8373f07a23aa5a770f09475e"),
        ("C6016D020BC4C0FFB135065862E023E1", "c65dd883032f002242741716"),
    ],
)
def test_comp128v3_osmocom_vectors(rand_hex: str, expected_hex: str) -> None:
    sres, kc = comp128v3(bytes.fromhex("AA" * 16), bytes.fromhex(rand_hex))
    assert (sres + kc).hex() == expected_hex


def test_milenage_osmocom_sqn32_vector() -> None:
    res, ck, ik, ak = milenage_f2345(KI, OPC, RAND_0)
    assert res.hex() == "e229c19e791f2e41"
    assert ck.hex() == "f64735036e5871319c679f4742a75ea1"
    assert ik.hex() == "27497388b6cb044648f396aa155b95ef"
    assert ak.hex() == "8704f5ba55f3"
    autn = milenage_build_autn(KI, OPC, RAND_0, sqn=32, amf=b"\x00\x00")
    assert autn.hex() == "8704f5ba55d30000541dde77ea5b1d8c"
    sres, kc = milenage_gsm_c2_c3(res, ck, ik)
    assert sres.hex() == "9b36efdf"
    assert kc.hex() == "059a4f668f6fbe39"


@pytest.mark.parametrize(
    ("sqn", "rand_hex", "autn_hex", "ck_hex", "ik_hex", "res_hex", "kc_hex", "sres_hex"),
    [
        (
            24,
            "897210a0f7de278f0b8213098e098a3f",
            "c6b9790dad4b00000cf322869ea6a481",
            "e9922bd036718ed9e40bd1d02c3b81a5",
            "f19c20ca863137f8892326d959ec5e01",
            "9af5a557902d2db8",
            "7526fc13c5976685",
            "0ad888ef",
        ),
        (
            25,
            "9a8321b108ef38a01c93241a9f1a9b50",
            "79a5113eb0910000be6020540503ffc5",
            "3686f05df057d1899c66ae4eb18cf941",
            "79f21ed53bcb47787de57d136ff803a5",
            "43023475cb29292c",
            "aef73dd515e86c15",
            "882b1d59",
        ),
        (
            26,
            "ab9432c2190049b12da4352bb02bac61",
            "24b018d46c3b00009c7e1b47f3a19b2b",
            "d86c3191a36fc0602e48202ef2080964",
            "648dab72016181406243420649e63dc9",
            "010cab11cc63a6e4",
            "f0eaf8cb19e0758d",
            "cd6f0df5",
        ),
    ],
)
def test_milenage_three_step_sequence(
    sqn: int,
    rand_hex: str,
    autn_hex: str,
    ck_hex: str,
    ik_hex: str,
    res_hex: str,
    kc_hex: str,
    sres_hex: str,
) -> None:
    rand = bytes.fromhex(rand_hex)
    res, ck, ik, _ = milenage_f2345(KI, OPC, rand)
    assert res.hex() == res_hex
    assert ck.hex() == ck_hex
    assert ik.hex() == ik_hex
    assert milenage_build_autn(KI, OPC, rand, sqn=sqn, amf=b"\x00\x00").hex() == autn_hex
    sres, kc = milenage_gsm_c2_c3(res, ck, ik)
    assert sres.hex() == sres_hex
    assert kc.hex() == kc_hex


def test_milenage_auts_resync_vector() -> None:
    ak_star = milenage_f5star(KI, OPC, RAND_0)
    assert ak_star.hex() == "979498b1f73a"
    _, mac_s = milenage_f1_f1star(KI, OPC, RAND_0, (23).to_bytes(6, "big"), b"\x00\x00")
    assert mac_s.hex() == "3e28c59fa2e72f9c"
    auts = bytes.fromhex("979498b1f72d3e28c59fa2e72f9c")
    ok, sqn_ms = milenage_verify_auts(KI, OPC, RAND_0, auts)
    assert ok is True
    assert sqn_ms == 23
    bad_auts = auts[:-1] + bytes([auts[-1] ^ 0x01])
    ok_bad, _ = milenage_verify_auts(KI, OPC, RAND_0, bad_auts)
    assert ok_bad is False


def test_derive_opc_changes_with_ki_and_op() -> None:
    op = bytes.fromhex("00112233445566778899aabbccddeeff")
    opc1 = derive_opc(KI, op)
    opc2 = derive_opc(KI, bytes(b ^ 0xFF for b in op))
    assert len(opc1) == 16
    assert opc1 != op
    assert opc1 != opc2


def test_length_validation() -> None:
    with pytest.raises(ValueError):
        comp128v1(b"\x00" * 15, RAND_0)
    with pytest.raises(ValueError):
        milenage_f2345(KI, OPC, b"\x00" * 8)
    with pytest.raises(ValueError):
        milenage_build_autn(KI, OPC, RAND_0, sqn=-1)
