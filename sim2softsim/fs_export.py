# SPDX-License-Identifier: GPL-3.0-or-later
"""Export Onomondo / NoModem SoftSIM virtual UICC filesystem directory."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .tlv_profile import ProfileError, SoftSimFields, decode_iccid_ef, decode_imsi_ef

_A004_HEADER = "b00011060101"
_A004_TOTAL_LEN = 228
_A003_DEFAULT = (
    "0003000a000131323334ffffffff3132333435363738"
    "0003000a008131323334ffffffff3132333435363738"
    "01030000000a31323334ffffffffffffffffffffffff"
)
_A003_REC_SIZE = 44
_PIN_OFFSET = 12
_PUK_OFFSET = 28
_PIN_FIELD_LEN = 16


def _write_private(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def _format_pin_slot(value: str) -> str:
    low = value.lower()
    if len(low) == 32:
        unwrapped = bytes.fromhex(low).decode("ascii").lower()
        return unwrapped
    if 8 <= len(low) <= _PIN_FIELD_LEN and len(low) % 2 == 0:
        return low + ("f" * (_PIN_FIELD_LEN - len(low)))
    raise ProfileError(f"invalid PIN/PUK/ADM length {len(value)} for A003 export")


def _splice_slot(buf: list[str], rec_index: int, offset: int, slot: str) -> None:
    start = rec_index * _A003_REC_SIZE + offset
    buf[start : start + _PIN_FIELD_LEN] = list(slot)


def build_a003_hex(fields: SoftSimFields) -> tuple[str, bool]:
    """Build 132-char _3F00_A003 content matching ss_profile.c."""
    buf = list(_A003_DEFAULT)
    pin_present = False
    if fields.pin1_hex is not None:
        _splice_slot(buf, 0, _PIN_OFFSET, _format_pin_slot(fields.pin1_hex))
        pin_present = True
    if fields.pin2_hex is not None:
        _splice_slot(buf, 1, _PIN_OFFSET, _format_pin_slot(fields.pin2_hex))
        pin_present = True
    if fields.adm1_hex is not None:
        _splice_slot(buf, 2, _PIN_OFFSET, _format_pin_slot(fields.adm1_hex))
        pin_present = True
    if fields.puk_hex is not None:
        puk_slot = _format_pin_slot(fields.puk_hex)
        _splice_slot(buf, 0, _PUK_OFFSET, puk_slot)
        _splice_slot(buf, 1, _PUK_OFFSET, puk_slot)
        pin_present = True
    return "".join(buf), pin_present


def build_a004_hex(fields: SoftSimFields) -> str:
    """Build 228-char _3F00_A004 content matching ss_profile.c."""
    kic_hex = fields.kic.hex() if fields.kic is not None else ("0" * 32)
    kid_hex = fields.kid.hex() if fields.kid is not None else ("0" * 32)
    prefix = _A004_HEADER + kic_hex + kid_hex
    return prefix + ("f" * (_A004_TOTAL_LEN - len(prefix)))


def export_onomondo_fs(
    out_dir: Path,
    fields: SoftSimFields,
    tlv: str,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Write Onomondo/NoModem softSIM virtual FS files (dir 0700, files 0600)."""
    imsi = decode_imsi_ef(fields.imsi_ef)
    iccid = decode_iccid_ef(fields.iccid_ef)
    if len(fields.ki) != 16 or len(fields.opc) != 16:
        raise ProfileError("Ki and OPc must each be 16 bytes for FS export")
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    a001_hex = fields.ki.hex() + fields.opc.hex() + "00"
    a003_hex, pin_present = build_a003_hex(fields)
    a004_hex = build_a004_hex(fields)
    files: dict[str, str] = {
        "3F00/2FE2": fields.iccid_ef.hex(),
        "3F00/7FF0/6F07": fields.imsi_ef.hex(),
        "3F00/A001": a001_hex,
        "3F00/A004": a004_hex,
        "profile.tlv": tlv + "\n",
    }
    if pin_present:
        files["3F00/A003"] = a003_hex
    if fields.smsp is not None:
        files["3F00/7FF0/6F42"] = fields.smsp.hex()
    if fields.smsc is not None:
        files["SMSC"] = fields.smsc.hex()
    for rel_path, content in files.items():
        _write_private(out_dir / rel_path, content)
    manifest = {
        "format": "onomondo-softsim-fs-v1",
        "imsi": imsi,
        "iccid": iccid,
        "pin_present": pin_present,
        "files": sorted(files.keys()),
        "metadata": metadata or {},
    }
    _write_private(out_dir / "manifest.json", json.dumps(manifest, indent=2) + "\n")
    return manifest
