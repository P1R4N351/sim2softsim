# SPDX-License-Identifier: GPL-3.0-or-later
"""Read and decode accessible GSM/USIM/ISIM elementary files without accessing keys."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
from typing import Any

from .apdu import ApduResponse, CardTransport, MockSimState, MockSimTransport, send_apdu
from .provision_io import extract_smsc_from_smsp
from .tlv_profile import ProfileError, decode_iccid_ef, decode_imsi_ef

FID_MF = 0x3F00
FID_EF_DIR = 0x2F00
FID_EF_LI = 0x2F05
FID_EF_ICCID = 0x2FE2
FID_DF_GSM = 0x7F20
FID_EF_IMPI = 0x6F02
FID_EF_DOMAIN = 0x6F03
FID_EF_IMPU = 0x6F04
FID_EF_IMSI = 0x6F07
FID_EF_IST = 0x6F07
FID_EF_HPPLMN = 0x6F31
FID_EF_UST = 0x6F38
FID_EF_MSISDN = 0x6F40
FID_EF_SMSP = 0x6F42
FID_EF_SPN = 0x6F46
FID_EF_PLMNWACT = 0x6F60
FID_EF_OPLMNWACT = 0x6F61
FID_EF_HPLMNWACT = 0x6F62
FID_EF_EST = 0x6F75
FID_EF_ACC = 0x6F78
FID_EF_FPLMN = 0x6F7B
FID_EF_LOCI = 0x6F7E
FID_EF_AD = 0x6FAD
FID_EF_EPSLOCI = 0x6FE3

USIM_AID_PREFIX = bytes.fromhex("a0000000871002")
ISIM_AID_PREFIX = bytes.fromhex("a0000000871004")

MAX_DIR_RECORDS = 16
MAX_BINARY_READ = 256
MAX_TLV_DEPTH = 4
MAX_PLMNS = 32


@dataclass(frozen=True)
class FileMeta:
    """Minimal selected EF metadata from FCP or GSM header."""

    size: int
    record_len: int | None
    is_linear_fixed: bool


@dataclass
class SimSnapshot:
    """Publicly readable snapshot from a physical or mocked SIM/USIM."""

    atr_hex: str
    card_profile: str  # "usim" | "gsm" | "unknown"
    usim_aid_hex: str | None = None
    isim_aid_hex: str | None = None
    aids_hex: list[str] = field(default_factory=list)
    iccid: str | None = None
    iccid_ef_hex: str | None = None
    imsi: str | None = None
    imsi_ef_hex: str | None = None
    mnc_digits: int | None = None
    spn: str | None = None
    hplmn_list: list[str] = field(default_factory=list)
    plmn_wact: list[dict[str, str]] = field(default_factory=list)
    oplmn_wact: list[dict[str, str]] = field(default_factory=list)
    fplmn_list: list[str] = field(default_factory=list)
    acc_hex: str | None = None
    hpplmn_raw_hex: str | None = None
    ust_hex: str | None = None
    est_hex: str | None = None
    li_hex: str | None = None
    msisdn_record1_hex: str | None = None
    smsp_record1_hex: str | None = None
    smsc_hex: str | None = None
    loci_hex: str | None = None
    epsloci_hex: str | None = None
    isim_efs_hex: dict[str, str] = field(default_factory=dict)
    efs_raw_hex: dict[str, str] = field(default_factory=dict)
    read_errors: dict[str, str] = field(default_factory=dict)
    ki_readable: bool = False
    capability: str = "public_efs_only"
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iter_ber_tlv(data: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = 0
    for _ in range(32):
        if pos >= len(data):
            break
        tag = data[pos]
        if tag in (0x00, 0xFF):
            pos += 1
            continue
        pos += 1
        if pos >= len(data):
            break
        length = data[pos]
        pos += 1
        if length == 0x81 and pos < len(data):
            length = data[pos]
            pos += 1
        elif length >= 0x80:
            break
        if pos + length > len(data):
            break
        out.append((tag, data[pos : pos + length]))
        pos += length
    return out


def parse_file_meta(resp_data: bytes, gsm_mode: bool) -> FileMeta:
    """Parse EF size and record structure from UICC FCP (0x62) or GSM header."""
    if gsm_mode:
        if len(resp_data) < 4:
            return FileMeta(size=0, record_len=None, is_linear_fixed=False)
        size = (resp_data[2] << 8) | resp_data[3]
        is_lf = len(resp_data) >= 15 and resp_data[13] == 0x01
        rec_len = resp_data[14] if is_lf else None
        return FileMeta(size=size, record_len=rec_len, is_linear_fixed=is_lf)
    size = 0
    rec_len = None
    is_lf = False
    for tag, value in _iter_ber_tlv(resp_data):
        if tag != 0x62:
            continue
        for inner_tag, inner_val in _iter_ber_tlv(value):
            if inner_tag == 0x80 and len(inner_val) >= 2:
                size = int.from_bytes(inner_val[:2], "big")
            elif inner_tag == 0x82 and len(inner_val) >= 1:
                fd_byte = inner_val[0]
                is_lf = (fd_byte & 0x07) in (0x02, 0x06)
                if len(inner_val) >= 4:
                    rec_len = int.from_bytes(inner_val[2:4], "big")
    return FileMeta(size=size, record_len=rec_len, is_linear_fixed=is_lf)


def _select_fid(transport: CardTransport, fid: int, gsm_mode: bool) -> ApduResponse:
    cla = 0xA0 if gsm_mode else 0x00
    p2 = 0x00 if gsm_mode else 0x04
    apdu = bytes([cla, 0xA4, 0x00, p2, 0x02, (fid >> 8) & 0xFF, fid & 0xFF])
    return send_apdu(transport, apdu, cla_get_response=cla)


def select_aid(transport: CardTransport, aid: bytes) -> ApduResponse:
    """Select a UICC application DF by AID (CLA=00 INS=A4 P1=04 P2=04)."""
    assert 5 <= len(aid) <= 16, "AID length must be 5..16 bytes"
    apdu = bytes([0x00, 0xA4, 0x04, 0x04, len(aid)]) + aid
    return send_apdu(transport, apdu, cla_get_response=0x00)


def _read_selected_binary(transport: CardTransport, meta: FileMeta, gsm_mode: bool) -> ApduResponse:
    cla = 0xA0 if gsm_mode else 0x00
    length = min(meta.size, MAX_BINARY_READ) if meta.size > 0 else 0
    return send_apdu(transport, bytes([cla, 0xB0, 0x00, 0x00, length]), cla_get_response=cla)


def _read_selected_record(
    transport: CardTransport, rec_num: int, meta: FileMeta, gsm_mode: bool
) -> ApduResponse:
    cla = 0xA0 if gsm_mode else 0x00
    le = min(meta.record_len, 255) if meta.record_len else 0
    return send_apdu(transport, bytes([cla, 0xB2, rec_num, 0x04, le]), cla_get_response=cla)


def _extract_aids_from_dir(record: bytes) -> list[bytes]:
    aids: list[bytes] = []
    for tag, value in _iter_ber_tlv(record):
        if tag != 0x61:
            continue
        for inner_tag, inner_val in _iter_ber_tlv(value):
            if inner_tag == 0x4F and 5 <= len(inner_val) <= 16:
                aids.append(inner_val)
    return aids


def _read_ef_dir_aids(transport: CardTransport) -> list[bytes]:
    resp = _select_fid(transport, FID_EF_DIR, gsm_mode=False)
    if not resp.ok:
        return []
    meta = parse_file_meta(resp.data, gsm_mode=False)
    aids: list[bytes] = []
    for rec_num in range(1, MAX_DIR_RECORDS + 1):
        rec = _read_selected_record(transport, rec_num, meta, gsm_mode=False)
        if not rec.ok:
            break
        if all(b == 0xFF for b in rec.data):
            continue
        aids.extend(_extract_aids_from_dir(rec.data))
    return aids


def decode_plmn_bytes(raw3: bytes) -> str | None:
    """Decode 3-byte 3GPP PLMN BCD encoding into MCC-MNC string."""
    if len(raw3) != 3 or raw3 == b"\xff\xff\xff":
        return None
    d1, d2 = raw3[0] & 0x0F, (raw3[0] >> 4) & 0x0F
    d3, m3 = raw3[1] & 0x0F, (raw3[1] >> 4) & 0x0F
    m1, m2 = raw3[2] & 0x0F, (raw3[2] >> 4) & 0x0F
    if any(d > 9 for d in (d1, d2, d3, m1, m2)):
        return None
    mcc = f"{d1}{d2}{d3}"
    mnc = f"{m1}{m2}" if m3 == 0x0F else (f"{m1}{m2}{m3}" if m3 <= 9 else "")
    return f"{mcc}-{mnc}" if mnc else None


def decode_plmn_list(raw: bytes, entry_size: int) -> list[str]:
    """Decode sequential PLMN entries (entry_size 3 for FPLMN, 5 for PLMNwAcT)."""
    out: list[str] = []
    count = min(len(raw) // entry_size, MAX_PLMNS)
    for i in range(count):
        base = i * entry_size
        plmn = decode_plmn_bytes(raw[base : base + 3])
        if plmn:
            out.append(plmn)
    return out


def decode_plmn_wact(raw: bytes) -> list[dict[str, str]]:
    """Decode 5-byte EF_PLMNwAcT / EF_HPLMNwAcT entries."""
    out: list[dict[str, str]] = []
    count = min(len(raw) // 5, MAX_PLMNS)
    for i in range(count):
        base = i * 5
        plmn = decode_plmn_bytes(raw[base : base + 3])
        if plmn:
            out.append({"plmn": plmn, "act_hex": raw[base + 3 : base + 5].hex()})
    return out


def decode_spn(raw: bytes) -> str | None:
    """Decode EF_SPN display name (strip display condition byte and 0xFF padding)."""
    if len(raw) < 2:
        return None
    trimmed = raw[1:].rstrip(b"\xff\x00")
    if not trimmed:
        return None
    return trimmed.decode("ascii", errors="replace")


def _try_read_ef(
    transport: CardTransport, fid: int, label: str, gsm_mode: bool, snap: SimSnapshot
) -> bytes | None:
    sel = _select_fid(transport, fid, gsm_mode=gsm_mode)
    if not sel.ok:
        snap.read_errors[label] = f"SELECT SW={sel.sw:04X}"
        return None
    meta = parse_file_meta(sel.data, gsm_mode=gsm_mode)
    data_resp = (
        _read_selected_record(transport, 1, meta, gsm_mode=gsm_mode)
        if meta.is_linear_fixed
        else _read_selected_binary(transport, meta, gsm_mode=gsm_mode)
    )
    if not data_resp.ok:
        snap.read_errors[label] = f"READ SW={data_resp.sw:04X}"
        return None
    snap.efs_raw_hex[label] = data_resp.data.hex()
    return data_resp.data


def _populate_extra_efs(
    transport: CardTransport, gsm_mode: bool, snap: SimSnapshot
) -> None:
    owact_raw = _try_read_ef(transport, FID_EF_OPLMNWACT, "EF_OPLMNwAcT", gsm_mode, snap)
    if owact_raw is not None:
        snap.oplmn_wact = decode_plmn_wact(owact_raw)
    est_raw = _try_read_ef(transport, FID_EF_EST, "EF_EST", gsm_mode, snap)
    if est_raw is not None:
        snap.est_hex = est_raw.hex()
    msisdn_raw = _try_read_ef(transport, FID_EF_MSISDN, "EF_MSISDN", gsm_mode, snap)
    if msisdn_raw is not None:
        snap.msisdn_record1_hex = msisdn_raw.hex()
    smsp_raw = _try_read_ef(transport, FID_EF_SMSP, "EF_SMSP", gsm_mode, snap)
    if smsp_raw is not None:
        snap.smsp_record1_hex = smsp_raw.hex()
        smsc = extract_smsc_from_smsp(smsp_raw)
        if smsc is not None:
            snap.smsc_hex = smsc.hex()
    loci_raw = _try_read_ef(transport, FID_EF_LOCI, "EF_LOCI", gsm_mode, snap)
    if loci_raw is not None:
        snap.loci_hex = loci_raw.hex()
    if not gsm_mode:
        eps_raw = _try_read_ef(transport, FID_EF_EPSLOCI, "EF_EPSLOCI", False, snap)
        if eps_raw is not None:
            snap.epsloci_hex = eps_raw.hex()


def _populate_isim_efs(transport: CardTransport, isim_aid: bytes, snap: SimSnapshot) -> None:
    if not select_aid(transport, isim_aid).ok:
        snap.read_errors["ADF_ISIM"] = "SELECT failed"
        return
    for fid, label in (
        (FID_EF_IMPI, "EF_IMPI"),
        (FID_EF_DOMAIN, "EF_DOMAIN"),
        (FID_EF_IMPU, "EF_IMPU"),
        (FID_EF_IST, "EF_IST"),
    ):
        raw = _try_read_ef(transport, fid, f"ISIM_{label}", False, snap)
        if raw is not None:
            snap.isim_efs_hex[label] = raw.hex()


def _populate_decoded_efs(
    transport: CardTransport, gsm_mode: bool, snap: SimSnapshot
) -> None:
    imsi_raw = _try_read_ef(transport, FID_EF_IMSI, "EF_IMSI", gsm_mode, snap)
    if imsi_raw is not None:
        snap.imsi_ef_hex = imsi_raw.hex()
        try:
            snap.imsi = decode_imsi_ef(imsi_raw)
        except ProfileError as exc:
            snap.read_errors["EF_IMSI_decode"] = str(exc)
    ad_raw = _try_read_ef(transport, FID_EF_AD, "EF_AD", gsm_mode, snap)
    if ad_raw is not None and len(ad_raw) >= 4 and (ad_raw[3] & 0x0F) in (2, 3):
        snap.mnc_digits = ad_raw[3] & 0x0F
    spn_raw = _try_read_ef(transport, FID_EF_SPN, "EF_SPN", gsm_mode, snap)
    if spn_raw is not None:
        snap.spn = decode_spn(spn_raw)
    acc_raw = _try_read_ef(transport, FID_EF_ACC, "EF_ACC", gsm_mode, snap)
    if acc_raw is not None:
        snap.acc_hex = acc_raw.hex()
    fplmn_raw = _try_read_ef(transport, FID_EF_FPLMN, "EF_FPLMN", gsm_mode, snap)
    if fplmn_raw is not None:
        snap.fplmn_list = decode_plmn_list(fplmn_raw, 3)
    wact_raw = _try_read_ef(transport, FID_EF_PLMNWACT, "EF_PLMNwAcT", gsm_mode, snap)
    if wact_raw is not None:
        snap.plmn_wact = decode_plmn_wact(wact_raw)
    hwact_raw = _try_read_ef(transport, FID_EF_HPLMNWACT, "EF_HPLMNwAcT", gsm_mode, snap)
    if hwact_raw is not None:
        snap.hplmn_list = decode_plmn_list(hwact_raw, 5)
    hp_raw = _try_read_ef(transport, FID_EF_HPPLMN, "EF_HPPLMN", gsm_mode, snap)
    if hp_raw is not None:
        snap.hpplmn_raw_hex = hp_raw.hex()
    ust_raw = _try_read_ef(transport, FID_EF_UST, "EF_UST", gsm_mode, snap)
    if ust_raw is not None:
        snap.ust_hex = ust_raw.hex()
    _populate_extra_efs(transport, gsm_mode, snap)


def read_card_snapshot(transport: CardTransport) -> SimSnapshot:
    """Read accessible public EFs from a USIM or legacy GSM SIM."""
    snap = SimSnapshot(atr_hex=transport.atr().hex(), card_profile="unknown")
    snap.notes.append("Ki and OP/OPc are never readable over standard APDU on production SIMs/USIMs.")
    snap.notes.append("Active Ki extraction / collision attacks are intentionally not implemented.")
    _select_fid(transport, FID_MF, gsm_mode=False)
    iccid_raw = _try_read_ef(transport, FID_EF_ICCID, "EF_ICCID", gsm_mode=False, snap=snap)
    if iccid_raw is None:
        _select_fid(transport, FID_MF, gsm_mode=True)
        iccid_raw = _try_read_ef(transport, FID_EF_ICCID, "EF_ICCID_gsm", gsm_mode=True, snap=snap)
    if iccid_raw is not None:
        snap.iccid_ef_hex = iccid_raw.hex()
        try:
            snap.iccid = decode_iccid_ef(iccid_raw)
        except ProfileError as exc:
            snap.read_errors["EF_ICCID_decode"] = str(exc)
    li_raw = _try_read_ef(transport, FID_EF_LI, "EF_LI", gsm_mode=False, snap=snap)
    if li_raw is not None:
        snap.li_hex = li_raw.hex()
    aids = _read_ef_dir_aids(transport)
    snap.aids_hex = [a.hex() for a in aids]
    usim_aid = next((a for a in aids if a.startswith(USIM_AID_PREFIX)), None)
    isim_aid = next((a for a in aids if a.startswith(ISIM_AID_PREFIX)), None)
    if isim_aid is not None:
        snap.isim_aid_hex = isim_aid.hex()
    if usim_aid is not None and select_aid(transport, usim_aid).ok:
        snap.card_profile = "usim"
        snap.usim_aid_hex = usim_aid.hex()
        _populate_decoded_efs(transport, gsm_mode=False, snap=snap)
        if isim_aid is not None:
            _populate_isim_efs(transport, isim_aid, snap)
        return snap
    if _select_fid(transport, FID_DF_GSM, gsm_mode=True).ok:
        snap.card_profile = "gsm"
        _populate_decoded_efs(transport, gsm_mode=True, snap=snap)
        return snap
    snap.notes.append("Neither ADF_USIM nor DF_GSM could be selected.")
    return snap


def load_mock_transport(fixture_path: Path) -> MockSimTransport:
    """Build a MockSimTransport from a JSON fixture file (for offline demos/tests)."""
    data = json.loads(fixture_path.read_text(encoding="utf-8"))
    files: dict[tuple[str, ...], bytes] = {}
    for key, val in data.get("files", {}).items():
        files[tuple(key.split("/"))] = bytes.fromhex(val)
    records: dict[tuple[str, ...], list[bytes]] = {}
    for key, vals in data.get("records", {}).items():
        records[tuple(key.split("/"))] = [bytes.fromhex(v) for v in vals]
    state = MockSimState(
        atr_bytes=bytes.fromhex(data["atr_hex"]) if "atr_hex" in data else MockSimState().atr_bytes,
        files=files,
        records=records,
        usim_aid=bytes.fromhex(data["usim_aid_hex"]) if data.get("usim_aid_hex") else None,
        isim_aid=bytes.fromhex(data["isim_aid_hex"]) if data.get("isim_aid_hex") else None,
        auth_mode=str(data.get("auth_mode", "none")),
        ki=bytes.fromhex(data["ki_hex"]) if data.get("ki_hex") else None,
        opc=bytes.fromhex(data["opc_hex"]) if data.get("opc_hex") else None,
        sqn=int(data.get("sqn", 0)),
        max_auth_calls=int(data.get("max_auth_calls", 16)),
        chunk_response=bool(data.get("chunk_response", False)),
        use_wrong_le=bool(data.get("use_wrong_le", False)),
    )
    return MockSimTransport(state)
