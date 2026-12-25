# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for Onomondo / NoModem SoftSIM TLV codec parity."""

from __future__ import annotations

import pytest

from sim2softsim.tlv_profile import (
    CRC32_TAG,
    END_TAG,
    ProfileError,
    SoftSimFields,
    decode_iccid_ef,
    decode_imsi_ef,
    decode_profile,
    encode_iccid_ef,
    encode_imsi_ef,
    encode_profile,
    profile_crc32,
)

KI = bytes.fromhex("EB215756028D60E3275E613320AEC880")
OPC = bytes.fromhex("FB2A3D1B360F599ABAB99DB8669F8308")


@pytest.mark.parametrize("imsi", ["001010123456789", "00101012345678", "302720"])
def test_imsi_bcd_roundtrip(imsi: str) -> None:
    raw = encode_imsi_ef(imsi)
    assert len(raw) == 9
    assert decode_imsi_ef(raw) == imsi


@pytest.mark.parametrize("iccid", ["89001010123456789012", "8930272000000000001"])
def test_iccid_bcd_roundtrip(iccid: str) -> None:
    raw = encode_iccid_ef(iccid)
    assert len(raw) == 10
    assert decode_iccid_ef(raw) == iccid


def test_profile_roundtrip_with_crc_and_case_folding() -> None:
    fields = SoftSimFields(
        imsi_ef=encode_imsi_ef("001010123456789"),
        iccid_ef=encode_iccid_ef("89001010123456789012"),
        ki=KI,
        opc=OPC,
        smsc=bytes.fromhex("0791448720003023ffffffff"),
        pin1_hex="31323334",
    )
    tlv = encode_profile(fields, include_crc=True)
    dec_lower = decode_profile(tlv)
    dec_upper = decode_profile(tlv.upper())
    assert dec_lower == dec_upper
    assert dec_lower.imsi == "001010123456789"
    assert dec_lower.iccid == "89001010123456789012"
    assert dec_lower.ki == KI
    assert dec_lower.opc == OPC
    assert dec_lower.has_crc32 is True
    assert dec_lower.pin_present is True
    assert dec_lower.optional_tags == (0x0C, 0x08)


def test_profile_roundtrip_with_end_tag() -> None:
    fields = SoftSimFields(
        imsi_ef=encode_imsi_ef("001010123456789"),
        iccid_ef=encode_iccid_ef("8900101012345678901"),
        ki=KI,
        opc=OPC,
    )
    tlv = encode_profile(fields, include_crc=False, include_end=True)
    assert tlv.endswith(f"{END_TAG:02x}00")
    dec = decode_profile(tlv)
    assert dec.has_crc32 is False
    assert dec.iccid == "8900101012345678901"


@pytest.mark.parametrize(
    "mutator",
    [
        lambda s: s[:-1] + ("0" if s[-1] != "0" else "1"),  # bad CRC
        lambda s: s + "ff00",  # trailing record after CRC
        lambda s: f"{CRC32_TAG:02x}0800000000",  # lone CRC record
        lambda s: s.replace("0420", "041e", 1),  # bad KI length
        lambda s: "0112" + encode_imsi_ef("001010123456789").hex(),  # missing tags
        lambda s: "zz" + s[2:],  # non-hex
    ],
)
def test_decode_rejects_malformed_profiles(mutator: object) -> None:
    base = encode_profile(
        SoftSimFields(
            imsi_ef=encode_imsi_ef("001010123456789"),
            iccid_ef=encode_iccid_ef("89001010123456789012"),
            ki=KI,
            opc=OPC,
        ),
        include_crc=True,
    )
    with pytest.raises(ProfileError):
        decode_profile(mutator(base))  # type: ignore[operator]


def test_duplicate_required_tag_rejected() -> None:
    imsi = encode_imsi_ef("001010123456789").hex()
    iccid = encode_iccid_ef("89001010123456789012").hex()
    dup = f"0112{imsi}0112{imsi}0214{iccid}0320{OPC.hex()}0420{KI.hex()}"
    with pytest.raises(ProfileError, match="duplicate"):
        decode_profile(dup)


def test_crc32_is_case_insensitive() -> None:
    assert profile_crc32("0112ABcd") == profile_crc32("0112abcd")


def test_invalid_pin_rejected() -> None:
    fields = SoftSimFields(
        imsi_ef=encode_imsi_ef("001010123456789"),
        iccid_ef=encode_iccid_ef("89001010123456789012"),
        ki=KI,
        opc=OPC,
        pin1_hex="1234",  # too short (< 8 hex chars)
    )
    with pytest.raises(ProfileError):
        encode_profile(fields)
