# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for provisioning file importers, SMSP->SMSC extraction, FS export, and convert CLI."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest

from sim2softsim.apdu import MockSimState, MockSimTransport
from sim2softsim.crypto_sim import derive_opc
from sim2softsim.ef_reader import read_card_snapshot
from sim2softsim.fs_export import build_a003_hex, build_a004_hex, export_onomondo_fs
from sim2softsim.oracle import ChallengeBudget, verify_gsm_key
from sim2softsim.provision_io import (
    extract_smsc_from_smsp,
    load_provision_record,
    read_hex_secret_file,
)
from sim2softsim.tlv_profile import (
    SoftSimFields,
    encode_iccid_ef,
    encode_imsi_ef,
    encode_profile,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
KI_HEX = "EB215756028D60E3275E613320AEC880"
OP_HEX = "00112233445566778899AABBCCDDEEFF"
OPC_HEX = derive_opc(bytes.fromhex(KI_HEX), bytes.fromhex(OP_HEX)).hex()
USIM_AID_HEX = "a0000000871002ffffffff8901010000"
ISIM_AID_HEX = "a0000000871004ffffffff8901040000"
SMSC_HEX = "0791448720003023ffffffff"


def _make_smsp_record(param_ind: int, sc_addr_hex: str) -> bytes:
    alpha = b"\xff" * 24
    tp_dest = b"\xff" * 12
    tail_misc = b"\x00\x00\x01"
    return alpha + bytes([param_ind]) + tp_dest + bytes.fromhex(sc_addr_hex) + tail_misc


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "sim2softsim", *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_extract_smsc_from_smsp() -> None:
    rec_present = _make_smsp_record(0xFD, SMSC_HEX)  # bit 1 = 0 -> SC present
    assert len(rec_present) == 52
    assert extract_smsc_from_smsp(rec_present) == bytes.fromhex(SMSC_HEX)
    rec_absent = _make_smsp_record(0xFF, SMSC_HEX)  # bit 1 = 1 -> SC absent
    assert extract_smsc_from_smsp(rec_absent) is None
    assert extract_smsc_from_smsp(b"\xff" * 10) is None


def test_csv_json_provision_and_secret_files(tmp_path: Path) -> None:
    csv_path = tmp_path / "cards.csv"
    csv_path.write_text(
        "ICCID,IMSI,Ki,OP,PIN1\n"
        "89001010123456789011,001010123456781,00" * 16 + ",00,30303030\n"
        if False
        else (
            "ICCID,IMSI,Ki,OP,PIN1\n"
            f"89001010123456789011,001010123456781,{'11'*16},{'22'*16},30303030\n"
            f"89001010123456789012,001010123456789,{KI_HEX},{OP_HEX},31323334\n"
        ),
        encoding="utf-8",
    )
    rec = load_provision_record(csv_path, match_iccid="89001010123456789012")
    assert rec.imsi == "001010123456789"
    assert rec.ki_hex == KI_HEX
    assert rec.op_hex == OP_HEX
    assert rec.pin1_hex == "31323334"

    json_path = tmp_path / "cards.json"
    json_path.write_text(
        json.dumps({"subscribers": [{"iccid": "89001010123456789012", "ki": KI_HEX, "opc": OPC_HEX}]}),
        encoding="utf-8",
    )
    rec_j = load_provision_record(json_path, match_iccid="89001010123456789012")
    assert rec_j.opc_hex == OPC_HEX

    ki_file = tmp_path / "ki.hex"
    ki_file.write_text(KI_HEX + "\n", encoding="utf-8")
    assert read_hex_secret_file(ki_file, 16, "Ki") == bytes.fromhex(KI_HEX)
    with pytest.raises(ValueError):
        load_provision_record(csv_path, match_iccid="99999999999999999999")


def test_usim_isim_and_smsp_snapshot() -> None:
    u_aid = bytes.fromhex(USIM_AID_HEX)
    i_aid = bytes.fromhex(ISIM_AID_HEX)
    smsp = _make_smsp_record(0xFD, SMSC_HEX)
    state = MockSimState(
        usim_aid=u_aid,
        isim_aid=i_aid,
        files={
            ("3F00", "2FE2"): encode_iccid_ef("89001010123456789012"),
            ("3F00", "2F05"): b"en",
            ("3F00", "7FF0", "6F07"): encode_imsi_ef("001010123456789"),
            ("3F00", "7FF0", "6F61"): bytes.fromhex("00f1108000"),
            ("3F00", "7FF0", "6F75"): b"\x01",
            ("3F00", "7FF2", "6F02"): b"\x80\x05u@lab",
            ("3F00", "7FF2", "6F03"): b"\x80\x03lab",
            ("3F00", "7FF2", "6F07"): b"\x01",
        },
        records={
            ("3F00", "2F00"): [
                bytes([0x61, 2 + len(u_aid), 0x4F, len(u_aid)]) + u_aid,
                bytes([0x61, 2 + len(i_aid), 0x4F, len(i_aid)]) + i_aid,
            ],
            ("3F00", "7FF0", "6F42"): [smsp],
            ("3F00", "7FF0", "6F40"): [b"\xff" * 28],
        },
    )
    snap = read_card_snapshot(MockSimTransport(state))
    assert snap.li_hex == b"en".hex()
    assert snap.smsc_hex == SMSC_HEX
    assert snap.oplmn_wact == [{"plmn": "001-01", "act_hex": "8000"}]
    assert snap.est_hex == "01"
    assert snap.isim_aid_hex == ISIM_AID_HEX
    assert snap.isim_efs_hex["EF_DOMAIN"] == b"\x80\x03lab".hex()
    assert snap.isim_efs_hex["EF_IMPI"] == b"\x80\x05u@lab".hex()


def test_gsm_oracle_comp128v2_and_v3() -> None:
    ki = bytes.fromhex("AA" * 16)
    r2 = bytes.fromhex("00102030405060708090A0B0C0D0E0F0")
    t2 = MockSimTransport(MockSimState(auth_mode="comp128v2", ki=ki, files={("3F00", "7F20", "6F07"): encode_imsi_ef("001010123456789")}))
    assert verify_gsm_key(t2, ki, ChallengeBudget(limit=1), algo="comp128v2", rand=r2).verified is True
    r3 = bytes.fromhex("C2746977B2BDFC92BFBD7B108E31888F")
    t3 = MockSimTransport(MockSimState(auth_mode="comp128v3", ki=ki, files={("3F00", "7F20", "6F07"): encode_imsi_ef("001010123456789")}))
    assert verify_gsm_key(t3, ki, ChallengeBudget(limit=1), algo="comp128v3", rand=r3).verified is True


def test_fs_export_layout_and_permissions(tmp_path: Path) -> None:
    fields = SoftSimFields(
        imsi_ef=encode_imsi_ef("001010123456789"),
        iccid_ef=encode_iccid_ef("89001010123456789012"),
        ki=bytes.fromhex(KI_HEX),
        opc=bytes.fromhex(OPC_HEX),
        pin1_hex="31323334",
        smsc=bytes.fromhex(SMSC_HEX),
    )
    tlv = encode_profile(fields)
    fs_dir = tmp_path / "softsim_fs"
    manifest = export_onomondo_fs(fs_dir, fields, tlv)
    assert manifest["pin_present"] is True
    assert stat.S_IMODE(fs_dir.stat().st_mode) == 0o700
    a001 = (fs_dir / "3F00/A001").read_text(encoding="utf-8")
    assert a001 == (KI_HEX + OPC_HEX + "00").lower()
    assert len(a001) == 66
    a003, pin_present = build_a003_hex(fields)
    assert pin_present and len(a003) == 132
    assert len(build_a004_hex(fields)) == 228
    assert stat.S_IMODE((fs_dir / "3F00/A001").stat().st_mode) == 0o600
    assert (fs_dir / "SMSC").read_text(encoding="utf-8") == SMSC_HEX


def test_cli_readers_and_convert_end_to_end(tmp_path: Path) -> None:
    proc_r = _run_cli("readers")
    if sys.platform == "darwin":
        assert proc_r.returncode == 0, proc_r.stderr
        info = json.loads(proc_r.stdout)
        assert info["backend"] in ("pyscard", "pcsc.framework")
        assert isinstance(info["readers"], list)
    elif proc_r.returncode == 0:
        info = json.loads(proc_r.stdout)
        assert isinstance(info["readers"], list)
    else:
        assert proc_r.returncode == 1
        assert json.loads(proc_r.stderr)["error"] == "ReaderUnavailableError"

    u_aid = bytes.fromhex(USIM_AID_HEX)
    fixture = {
        "usim_aid_hex": USIM_AID_HEX,
        "auth_mode": "milenage",
        "ki_hex": KI_HEX,
        "opc_hex": OPC_HEX,
        "sqn": 5,
        "files": {
            "3F00/2FE2": encode_iccid_ef("89001010123456789012").hex(),
            "3F00/7FF0/6F07": encode_imsi_ef("001010123456789").hex(),
        },
        "records": {
            "3F00/2F00": [(bytes([0x61, 2 + len(u_aid), 0x4F, len(u_aid)]) + u_aid).hex()],
            "3F00/7FF0/6F42": [_make_smsp_record(0xFD, SMSC_HEX).hex()],
        },
    }
    fix_path = tmp_path / "fix.json"
    fix_path.write_text(json.dumps(fixture), encoding="utf-8")
    csv_path = tmp_path / "prov.csv"
    csv_path.write_text(f"ICCID,Ki,OP\n89001010123456789012,{KI_HEX},{OP_HEX}\n", encoding="utf-8")
    fs_dir = tmp_path / "out_fs"
    tlv_out = tmp_path / "out.tlv"
    proc_c = _run_cli(
        "convert",
        "--mock-fixture", str(fix_path),
        "--provision-file", str(csv_path),
        "--verify-card",
        "--sqn", "12",
        "--out", str(tlv_out),
        "--fs-dir", str(fs_dir),
    )
    assert proc_c.returncode == 0, proc_c.stderr
    res = json.loads(proc_c.stdout)
    assert res["status"] == "complete"
    assert res["card_verified"] is True
    assert "0x07" in res["optional_tags"] and "0x0c" in res["optional_tags"]
    assert (fs_dir / "3F00/A001").exists() and (fs_dir / "SMSC").exists()
