# SPDX-License-Identifier: GPL-3.0-or-later
"""Onomondo / NoModem SoftSIM TLV encoder, decoder, validator, and CRC32.

Matches third_party/onomondo-uicc/utils/ss_profile.c and
components/modem/lte_ue/s3_softsim.c in jonathanmuller/NoModem byte-for-byte.
"""

from __future__ import annotations

from dataclasses import dataclass
import zlib

IMSI_TAG = 0x01
ICCID_TAG = 0x02
OPC_TAG = 0x03
KI_TAG = 0x04
KIC_TAG = 0x05
KID_TAG = 0x06
SMSP_TAG = 0x07
PIN_1_TAG = 0x08
PIN_2_TAG = 0x09
PIN_ADM_TAG = 0x0A
PUK_TAG = 0x0B
SMSC_TAG = 0x0C
CRC32_TAG = 0xFE
END_TAG = 0xFF

IMSI_HEX_LEN = 18
ICCID_HEX_LEN = 20
KEY_HEX_LEN = 32
SMSP_HEX_LEN = 104
SMSC_HEX_LEN = 24
CRC32_HEX_LEN = 8
MAX_TLV_HEX_LEN = 65535
MAX_TLV_RECORDS = 64

_FIXED_LENGTHS: dict[int, int] = {
    IMSI_TAG: IMSI_HEX_LEN,
    ICCID_TAG: ICCID_HEX_LEN,
    OPC_TAG: KEY_HEX_LEN,
    KI_TAG: KEY_HEX_LEN,
    KIC_TAG: KEY_HEX_LEN,
    KID_TAG: KEY_HEX_LEN,
    SMSP_TAG: SMSP_HEX_LEN,
    SMSC_TAG: SMSC_HEX_LEN,
    CRC32_TAG: CRC32_HEX_LEN,
    END_TAG: 0,
}

_PIN_TAGS: frozenset[int] = frozenset({PIN_1_TAG, PIN_2_TAG, PIN_ADM_TAG, PUK_TAG})


class ProfileError(ValueError):
    """Raised when a softSIM TLV profile violates format or integrity rules."""


@dataclass(frozen=True)
class SoftSimFields:
    """Inputs required to emit an Onomondo / NoModem SoftSIM TLV string."""

    imsi_ef: bytes
    iccid_ef: bytes
    ki: bytes
    opc: bytes
    kic: bytes | None = None
    kid: bytes | None = None
    smsp: bytes | None = None
    smsc: bytes | None = None
    pin1_hex: str | None = None
    pin2_hex: str | None = None
    adm1_hex: str | None = None
    puk_hex: str | None = None


@dataclass(frozen=True)
class DecodedProfile:
    """Decoded and validated Onomondo / NoModem SoftSIM profile."""

    imsi: str
    iccid: str
    imsi_ef: bytes
    iccid_ef: bytes
    ki: bytes
    opc: bytes
    has_crc32: bool
    crc32_value: int | None
    optional_tags: tuple[int, ...]
    pin_present: bool


def profile_crc32(hex_prefix: str) -> int:
    """Compute CRC-32/ISO-HDLC over ASCII-lowercased profile hex characters."""
    folded = hex_prefix.lower().encode("ascii")
    return zlib.crc32(folded) & 0xFFFFFFFF


def _is_hex_string(value: str) -> bool:
    for ch in value:
        if ch not in "0123456789abcdefABCDEF":
            return False
    return True


def _validate_pin_hex(tag: int, value: str) -> str:
    n = len(value)
    if n < 8 or n % 2 != 0 or not _is_hex_string(value):
        raise ProfileError(f"tag 0x{tag:02x} PIN/PUK/ADM value invalid length or non-hex")
    if n <= 16:
        return value.lower()
    if n == 32:
        unwrapped = bytes.fromhex(value)
        if not all(chr(b) in "0123456789abcdefABCDEF" for b in unwrapped):
            raise ProfileError(f"tag 0x{tag:02x} double-encoded PIN does not unwrap to hex chars")
        return value.lower()
    raise ProfileError(f"tag 0x{tag:02x} length {n} cannot fit in an 8-byte PIN record")


def _tlv_record(tag: int, data_hex: str) -> str:
    assert len(data_hex) % 2 == 0 and len(data_hex) <= 255
    return f"{tag:02x}{len(data_hex):02x}{data_hex.lower()}"


def _decode_bcd_digits(data: bytes, first_nibble: int, count: int) -> str:
    digits: list[str] = []
    for i in range(count):
        nibble_idx = first_nibble + i
        digit = (data[nibble_idx // 2] >> ((nibble_idx % 2) * 4)) & 0x0F
        if digit > 9:
            raise ProfileError(f"invalid BCD digit 0x{digit:x} at nibble {nibble_idx}")
        digits.append(str(digit))
    return "".join(digits)


def decode_imsi_ef(imsi_ef: bytes) -> str:
    """Decode raw 9-byte EF_IMSI (matches s3_softsim.c decode_identity)."""
    if len(imsi_ef) != 9:
        raise ProfileError(f"EF_IMSI must be 9 bytes, got {len(imsi_ef)}")
    length_byte = imsi_ef[0]
    if length_byte < 4 or length_byte >= len(imsi_ef) or (imsi_ef[1] & 0x07) != 1:
        raise ProfileError("EF_IMSI header violates TS 31.102 / s3_softsim_decode rules")
    digit_count = length_byte * 2 - (1 if (imsi_ef[1] & 0x08) else 2)
    return _decode_bcd_digits(imsi_ef, 3, digit_count)


def decode_iccid_ef(iccid_ef: bytes) -> str:
    """Decode raw 10-byte EF_ICCID (matches s3_softsim.c decode_identity)."""
    if len(iccid_ef) != 10:
        raise ProfileError(f"EF_ICCID must be 10 bytes, got {len(iccid_ef)}")
    iccid_len = 20 - (1 if ((iccid_ef[9] >> 4) == 0x0F) else 0)
    return _decode_bcd_digits(iccid_ef, 0, iccid_len)


def encode_imsi_ef(imsi_digits: str) -> bytes:
    """Encode a 6..15 digit decimal IMSI into raw 9-byte EF_IMSI."""
    if not imsi_digits.isdigit() or not (6 <= len(imsi_digits) <= 15):
        raise ProfileError("IMSI must be 6..15 ASCII decimal digits")
    odd = (len(imsi_digits) % 2) == 1
    nibbles: list[int] = [0x01 | (0x08 if odd else 0x00)]
    for ch in imsi_digits:
        nibbles.append(int(ch))
    if len(nibbles) % 2 == 1:
        nibbles.append(0x0F)
    body = bytes((nibbles[i] | (nibbles[i + 1] << 4)) for i in range(0, len(nibbles), 2))
    out = bytes([len(body)]) + body
    return out + (b"\xff" * (9 - len(out)))


def encode_iccid_ef(iccid_digits: str) -> bytes:
    """Encode a 19 or 20 digit ICCID into raw 10-byte swapped-nibble EF_ICCID."""
    if not iccid_digits.isdigit() or len(iccid_digits) not in (19, 20):
        raise ProfileError("ICCID must be 19 or 20 ASCII decimal digits")
    nibbles = [int(ch) for ch in iccid_digits]
    if len(nibbles) == 19:
        nibbles.append(0x0F)
    return bytes((nibbles[i] | (nibbles[i + 1] << 4)) for i in range(0, 20, 2))


def _append_optional_fields(fields: SoftSimFields, parts: list[str]) -> None:
    byte_opts = (
        (KIC_TAG, fields.kic, 16),
        (KID_TAG, fields.kid, 16),
        (SMSP_TAG, fields.smsp, 52),
        (SMSC_TAG, fields.smsc, 12),
    )
    for tag, value, expected_len in byte_opts:
        if value is None:
            continue
        if len(value) != expected_len:
            raise ProfileError(f"tag 0x{tag:02x} expects {expected_len} bytes, got {len(value)}")
        parts.append(_tlv_record(tag, value.hex()))
    pin_opts = (
        (PIN_1_TAG, fields.pin1_hex),
        (PIN_2_TAG, fields.pin2_hex),
        (PIN_ADM_TAG, fields.adm1_hex),
        (PUK_TAG, fields.puk_hex),
    )
    for tag, value in pin_opts:
        if value is None:
            continue
        parts.append(_tlv_record(tag, _validate_pin_hex(tag, value)))


def encode_profile(
    fields: SoftSimFields, include_crc: bool = True, include_end: bool = False
) -> str:
    """Encode a complete authenticating Onomondo / NoModem SoftSIM TLV hex string."""
    decode_imsi_ef(fields.imsi_ef)
    decode_iccid_ef(fields.iccid_ef)
    if len(fields.ki) != 16:
        raise ProfileError(f"Ki must be 16 bytes, got {len(fields.ki)}")
    if len(fields.opc) != 16:
        raise ProfileError(f"OPc must be 16 bytes, got {len(fields.opc)}")
    parts = [
        _tlv_record(IMSI_TAG, fields.imsi_ef.hex()),
        _tlv_record(ICCID_TAG, fields.iccid_ef.hex()),
        _tlv_record(OPC_TAG, fields.opc.hex()),
        _tlv_record(KI_TAG, fields.ki.hex()),
    ]
    _append_optional_fields(fields, parts)
    if include_crc and include_end:
        raise ProfileError("cannot emit both CRC32_TAG and END_TAG as trailing records")
    body = "".join(parts)
    if include_crc:
        crc_hex = f"{profile_crc32(body):08x}"
        return body + _tlv_record(CRC32_TAG, crc_hex)
    if include_end:
        return body + _tlv_record(END_TAG, "")
    return body


def _parse_tlv_records(hex_str: str) -> list[tuple[int, str, int]]:
    total = len(hex_str)
    if total < 4 or total > MAX_TLV_HEX_LEN or total % 2 != 0 or not _is_hex_string(hex_str):
        raise ProfileError("profile must be even-length ASCII hex (4..65535 chars)")
    records: list[tuple[int, str, int]] = []
    offset = 0
    for _ in range(MAX_TLV_RECORDS):
        if offset >= total:
            return records
        if total - offset < 4:
            raise ProfileError(f"truncated TLV header at offset {offset}")
        tag = int(hex_str[offset : offset + 2], 16)
        count = int(hex_str[offset + 2 : offset + 4], 16)
        data_start = offset + 4
        data_end = data_start + count
        if data_end > total or count % 2 != 0:
            raise ProfileError(f"invalid TLV length {count} for tag 0x{tag:02x} at offset {offset}")
        records.append((tag, hex_str[data_start:data_end], offset))
        offset = data_end
    raise ProfileError(f"profile exceeded {MAX_TLV_RECORDS} TLV records")


def _validate_and_collect_tags(
    hex_str: str, records: list[tuple[int, str, int]]
) -> tuple[dict[int, str], list[int], bool, int | None, bool]:
    required_tags = {IMSI_TAG, ICCID_TAG, OPC_TAG, KI_TAG}
    seen_required: dict[int, str] = {}
    optional_tags: list[int] = []
    has_crc = False
    crc_val: int | None = None
    pin_present = False
    for idx, (tag, data_hex, offset) in enumerate(records):
        if tag in _FIXED_LENGTHS and len(data_hex) != _FIXED_LENGTHS[tag]:
            raise ProfileError(f"tag 0x{tag:02x} requires {_FIXED_LENGTHS[tag]} hex chars, got {len(data_hex)}")
        if tag in (CRC32_TAG, END_TAG) and idx != len(records) - 1:
            raise ProfileError(f"terminal tag 0x{tag:02x} must be the last record")
        if tag == CRC32_TAG:
            if offset == 0:
                raise ProfileError("CRC32_TAG cannot be the sole record")
            crc_val = int(data_hex, 16)
            expected = profile_crc32(hex_str[:offset])
            if crc_val != expected:
                raise ProfileError(f"CRC32 mismatch: got 0x{crc_val:08x}, expected 0x{expected:08x}")
            has_crc = True
        elif tag in required_tags:
            if tag in seen_required:
                raise ProfileError(f"duplicate required tag 0x{tag:02x}")
            seen_required[tag] = data_hex
        elif tag != END_TAG:
            if tag in _PIN_TAGS:
                _validate_pin_hex(tag, data_hex)
                pin_present = True
            optional_tags.append(tag)
    return seen_required, optional_tags, has_crc, crc_val, pin_present


def decode_profile(hex_str: str) -> DecodedProfile:
    """Decode and strictly validate an Onomondo / NoModem SoftSIM TLV string."""
    records = _parse_tlv_records(hex_str)
    seen_required, optional_tags, has_crc, crc_val, pin_present = _validate_and_collect_tags(
        hex_str, records
    )
    missing = {IMSI_TAG, ICCID_TAG, OPC_TAG, KI_TAG} - set(seen_required)
    if missing:
        names = ", ".join(f"0x{t:02x}" for t in sorted(missing))
        raise ProfileError(f"missing required LTE tag(s): {names}")
    imsi_ef = bytes.fromhex(seen_required[IMSI_TAG])
    iccid_ef = bytes.fromhex(seen_required[ICCID_TAG])
    return DecodedProfile(
        imsi=decode_imsi_ef(imsi_ef),
        iccid=decode_iccid_ef(iccid_ef),
        imsi_ef=imsi_ef,
        iccid_ef=iccid_ef,
        ki=bytes.fromhex(seen_required[KI_TAG]),
        opc=bytes.fromhex(seen_required[OPC_TAG]),
        has_crc32=has_crc,
        crc32_value=crc_val,
        optional_tags=tuple(optional_tags),
        pin_present=pin_present,
    )
