# SPDX-License-Identifier: GPL-3.0-or-later
"""Provisioning file importers (JSON/CSV), secret-file readers, and SMSP->SMSC extraction."""

from __future__ import annotations

import csv
from dataclasses import dataclass
import json
from pathlib import Path

_MAX_CSV_ROWS = 4096
_SMSP_MANDATORY_TAIL = 28  # TS 31.102 4.2.25


@dataclass(frozen=True)
class ProvisionRecord:
    """Normalized subscriber provisioning record loaded from JSON or CSV."""

    imsi: str | None = None
    iccid: str | None = None
    ki_hex: str | None = None
    opc_hex: str | None = None
    op_hex: str | None = None
    kic_hex: str | None = None
    kid_hex: str | None = None
    pin1_hex: str | None = None
    pin2_hex: str | None = None
    adm1_hex: str | None = None
    puk_hex: str | None = None
    smsp_hex: str | None = None
    smsc_hex: str | None = None


def read_hex_secret_file(path: Path, expected_bytes: int, label: str) -> bytes:
    """Read a hex key from a file without putting secret material in argv."""
    text = path.read_text(encoding="utf-8").strip()
    cleaned = text.replace(" ", "").replace(":", "")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"{label} file {path} does not contain valid hex") from exc
    if len(raw) != expected_bytes:
        raise ValueError(f"{label} file {path} must hold {expected_bytes} bytes, got {len(raw)}")
    return raw


def _first_present(row: dict[str, str], keys: tuple[str, ...]) -> str | None:
    lowered = {k.strip().lower(): (v.strip() if v is not None else "") for k, v in row.items()}
    for key in keys:
        val = lowered.get(key, "")
        if val:
            return val
    return None


def _row_to_record(row: dict[str, str]) -> ProvisionRecord:
    return ProvisionRecord(
        imsi=_first_present(row, ("imsi",)),
        iccid=_first_present(row, ("iccid",)),
        ki_hex=_first_present(row, ("ki", "k", "ki_hex")),
        opc_hex=_first_present(row, ("opc", "opc_hex")),
        op_hex=_first_present(row, ("op", "op_hex")),
        kic_hex=_first_present(row, ("kic", "ota_kic", "kic_hex")),
        kid_hex=_first_present(row, ("kid", "ota_kid", "kid_hex")),
        pin1_hex=_first_present(row, ("pin1", "pin_1", "pin1_hex")),
        pin2_hex=_first_present(row, ("pin2", "pin_2", "pin2_hex")),
        adm1_hex=_first_present(row, ("adm1", "adm", "adm_hex", "adm1_hex")),
        puk_hex=_first_present(row, ("puk", "puk1", "puk_hex")),
        smsp_hex=_first_present(row, ("smsp", "smsp_hex")),
        smsc_hex=_first_present(row, ("smsc", "smsc_hex")),
    )


def _select_record(
    records: list[ProvisionRecord],
    match_iccid: str | None,
    match_imsi: str | None,
    row_index: int,
) -> ProvisionRecord:
    if not records:
        raise ValueError("provisioning file contains no records")
    if match_iccid:
        for rec in records:
            if rec.iccid == match_iccid:
                return rec
        raise ValueError(f"no provisioning record matching ICCID {match_iccid}")
    if match_imsi:
        for rec in records:
            if rec.imsi == match_imsi:
                return rec
        raise ValueError(f"no provisioning record matching IMSI {match_imsi}")
    if row_index < 0 or row_index >= len(records):
        raise ValueError(f"provisioning row index {row_index} out of range (0..{len(records) - 1})")
    return records[row_index]


def _load_json_records(path: Path) -> list[ProvisionRecord]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        items = raw["subscribers"] if isinstance(raw.get("subscribers"), list) else [raw]
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError(f"unsupported JSON structure in {path}")
    records: list[ProvisionRecord] = []
    for item in items[:_MAX_CSV_ROWS]:
        if not isinstance(item, dict):
            raise ValueError(f"provisioning entry in {path} must be a JSON object")
        records.append(_row_to_record({str(k): str(v) for k, v in item.items() if v is not None}))
    return records


def _load_csv_records(path: Path) -> list[ProvisionRecord]:
    records: list[ProvisionRecord] = []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError(f"CSV provisioning file {path} has no header row")
        for idx, row in enumerate(reader):
            if idx >= _MAX_CSV_ROWS:
                raise ValueError(f"CSV provisioning file {path} exceeded {_MAX_CSV_ROWS} rows")
            records.append(_row_to_record(row))
    return records


def load_provision_record(
    path: Path,
    match_iccid: str | None = None,
    match_imsi: str | None = None,
    row_index: int = 0,
) -> ProvisionRecord:
    """Load one ProvisionRecord from a JSON or CSV provisioning file."""
    suffix = path.suffix.lower()
    if suffix == ".json":
        records = _load_json_records(path)
    elif suffix in (".csv", ".tsv"):
        records = _load_csv_records(path)
    else:
        raise ValueError(f"unsupported provisioning file extension {suffix!r} (expected .json or .csv)")
    return _select_record(records, match_iccid, match_imsi, row_index)


def extract_smsc_from_smsp(smsp_record: bytes) -> bytes | None:
    """Extract 12-byte TS-Service Centre Address from EF_SMSP record per TS 31.102 4.2.25."""
    if len(smsp_record) < _SMSP_MANDATORY_TAIL:
        return None
    tail = smsp_record[-_SMSP_MANDATORY_TAIL:]
    param_ind = tail[0]
    if (param_ind & 0x02) != 0:
        return None
    sc_addr = tail[13:25]
    if len(sc_addr) != 12 or sc_addr == b"\xff" * 12:
        return None
    return sc_addr
