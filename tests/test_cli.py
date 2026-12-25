# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end subprocess CLI tests for sim2softsim."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from sim2softsim.crypto_sim import derive_opc
from sim2softsim.tlv_profile import encode_iccid_ef, encode_imsi_ef

REPO_ROOT = Path(__file__).resolve().parent.parent
KI_HEX = "EB215756028D60E3275E613320AEC880"
OP_HEX = "00112233445566778899AABBCCDDEEFF"
OPC_HEX = derive_opc(bytes.fromhex(KI_HEX), bytes.fromhex(OP_HEX)).hex()
USIM_AID_HEX = "a0000000871002ffffffff8901010000"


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


def _write_fixture(tmp_path: Path) -> Path:
    aid = bytes.fromhex(USIM_AID_HEX)
    dir_rec = bytes([0x61, 2 + len(aid), 0x4F, len(aid)]) + aid
    fixture = {
        "usim_aid_hex": USIM_AID_HEX,
        "auth_mode": "milenage",
        "ki_hex": KI_HEX,
        "opc_hex": OPC_HEX,
        "sqn": 10,
        "files": {
            "3F00/2FE2": encode_iccid_ef("89001010123456789012").hex(),
            "3F00/7FF0/6F07": encode_imsi_ef("001010123456789").hex(),
            "3F00/7FF0/6FAD": "00000002",
            "3F00/7FF0/6F46": (b"\x00TestLab" + b"\xff" * 9).hex(),
        },
        "records": {
            "3F00/2F00": [dir_rec.hex()],
        },
    }
    path = tmp_path / "fixture.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    return path


def test_cli_self_test() -> None:
    proc = _run_cli("self-test")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["self_test"] == "ok"


def test_cli_inspect_and_gated_build(tmp_path: Path) -> None:
    fixture = _write_fixture(tmp_path)
    snap_path = tmp_path / "snap.json"
    proc_ins = _run_cli("inspect", "--mock-fixture", str(fixture), "--out", str(snap_path))
    assert proc_ins.returncode == 0, proc_ins.stderr
    snap = json.loads(snap_path.read_text(encoding="utf-8"))
    assert snap["imsi"] == "001010123456789"
    assert snap["ki_readable"] is False

    pub_path = tmp_path / "pub.json"
    proc_pub = _run_cli("build", "--from-snapshot", str(snap_path), "--public-only-out", str(pub_path))
    assert proc_pub.returncode == 3
    assert json.loads(pub_path.read_text(encoding="utf-8"))["status"] == "public_efs_only"


def test_cli_build_verify_and_mismatch_failure(tmp_path: Path) -> None:
    fixture = _write_fixture(tmp_path)
    out_path = tmp_path / "profile.tlv"
    proc_bld = _run_cli(
        "build",
        "--mock-fixture", str(fixture),
        "--ki", KI_HEX,
        "--op", OP_HEX,
        "--verify-card",
        "--sqn", "32",
        "--out", str(out_path),
    )
    assert proc_bld.returncode == 0, proc_bld.stderr
    summary = json.loads(proc_bld.stdout)
    assert summary["status"] == "complete"
    assert summary["card_verified"] is True
    assert summary["tlv"] is None
    mode = stat.S_IMODE(out_path.stat().st_mode)
    assert mode == 0o600

    proc_ver = _run_cli("verify", "--tlv-file", str(out_path))
    assert proc_ver.returncode == 0, proc_ver.stderr
    assert json.loads(proc_ver.stdout)["valid"] is True

    bad_tlv = out_path.read_text(encoding="utf-8").strip()[:-1] + "0"
    if bad_tlv == out_path.read_text(encoding="utf-8").strip():
        bad_tlv = bad_tlv[:-1] + "1"
    proc_bad_ver = _run_cli("verify", "--tlv", bad_tlv)
    assert proc_bad_ver.returncode == 1

    wrong_ki = "00" * 16
    proc_bad_key = _run_cli(
        "build",
        "--mock-fixture", str(fixture),
        "--ki", wrong_ki,
        "--opc", OPC_HEX,
        "--verify-card",
    )
    assert proc_bad_key.returncode == 4
