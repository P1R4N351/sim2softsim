# SPDX-License-Identifier: GPL-3.0-or-later
"""CLI for reading physical/mock SIM EFs and emitting NoModem/Onomondo softSIM profiles."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
from typing import Any

from .apdu import CardError, CardTransport, PcscTransport, list_pcsc_readers
from .crypto_sim import (
    comp128v1,
    comp128v2,
    comp128v3,
    derive_opc,
    milenage_f1_f1star,
    milenage_f2345,
    milenage_gsm_c2_c3,
    milenage_verify_auts,
)
from .ef_reader import load_mock_transport, read_card_snapshot
from .fs_export import export_onomondo_fs
from .oracle import ChallengeBudget, verify_gsm_key, verify_usim_milenage
from .provision_io import ProvisionRecord, load_provision_record, read_hex_secret_file
from .tlv_profile import (
    ProfileError,
    SoftSimFields,
    decode_iccid_ef,
    decode_imsi_ef,
    decode_profile,
    encode_iccid_ef,
    encode_imsi_ef,
    encode_profile,
)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_MISSING_KEYS = 3
EXIT_VERIFY_FAILED = 4


def _open_transport(args: argparse.Namespace) -> CardTransport:
    if args.mock_fixture:
        return load_mock_transport(Path(args.mock_fixture))
    idx = 0 if args.reader_index is None else args.reader_index
    return PcscTransport(reader_index=idx, reader_match=args.reader_match)


def _write_private_text(path: Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def _parse_hex_bytes(value: str, expected_len: int, label: str) -> bytes:
    cleaned = value.replace(" ", "").replace(":", "")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"{label} is not valid hex") from exc
    if len(raw) != expected_len:
        raise ValueError(f"{label} must be {expected_len} bytes ({expected_len * 2} hex chars), got {len(raw)}")
    return raw


def _load_snapshot_if_requested(args: argparse.Namespace) -> dict[str, Any] | None:
    if args.from_snapshot:
        return json.loads(Path(args.from_snapshot).read_text(encoding="utf-8"))
    if args.mock_fixture or args.reader_match is not None or args.reader_index is not None:
        transport = _open_transport(args)
        try:
            return read_card_snapshot(transport).to_dict()
        finally:
            transport.close()
    return None


def _load_provision_if_requested(
    args: argparse.Namespace, snap_dict: dict[str, Any] | None
) -> ProvisionRecord | None:
    if not args.provision_file:
        return None
    snap_iccid = snap_dict.get("iccid") if snap_dict else None
    snap_imsi = snap_dict.get("imsi") if snap_dict else None
    use_iccid = None if args.match_imsi else (args.match_iccid or snap_iccid)
    use_imsi = None if use_iccid else (args.match_imsi or snap_imsi)
    return load_provision_record(
        Path(args.provision_file),
        match_iccid=use_iccid,
        match_imsi=use_imsi,
        row_index=args.provision_row,
    )


def _resolve_identity(
    args: argparse.Namespace, snap_dict: dict[str, Any] | None, prov: ProvisionRecord | None
) -> tuple[bytes, bytes]:
    imsi_val = args.imsi or (prov.imsi if prov else None)
    if imsi_val:
        imsi_ef = encode_imsi_ef(imsi_val)
    elif snap_dict and snap_dict.get("imsi_ef_hex"):
        imsi_ef = bytes.fromhex(snap_dict["imsi_ef_hex"])
    else:
        raise ValueError("IMSI not available; pass --imsi, --provision-file, --from-snapshot, or reader")
    iccid_val = args.iccid or (prov.iccid if prov else None)
    if iccid_val:
        iccid_ef = encode_iccid_ef(iccid_val)
    elif snap_dict and snap_dict.get("iccid_ef_hex"):
        iccid_ef = bytes.fromhex(snap_dict["iccid_ef_hex"])
    else:
        raise ValueError("ICCID not available; pass --iccid, --provision-file, --from-snapshot, or reader")
    return imsi_ef, iccid_ef


def _pick_key_bytes(
    cli_hex: str | None, file_path: str | None, prov_hex: str | None, label: str
) -> bytes | None:
    if cli_hex and file_path:
        raise ValueError(f"pass either --{label.lower()} or --{label.lower()}-file, not both")
    if file_path:
        return read_hex_secret_file(Path(file_path), 16, label)
    if cli_hex:
        return _parse_hex_bytes(cli_hex, 16, label)
    if prov_hex:
        return _parse_hex_bytes(prov_hex, 16, label)
    return None


def _resolve_keys(args: argparse.Namespace, prov: ProvisionRecord | None) -> tuple[bytes, bytes] | None:
    ki = _pick_key_bytes(args.ki, args.ki_file, prov.ki_hex if prov else None, "Ki")
    opc = _pick_key_bytes(args.opc, args.opc_file, prov.opc_hex if prov else None, "OPc")
    op = _pick_key_bytes(args.op, args.op_file, prov.op_hex if prov else None, "OP")
    if ki is None and opc is None and op is None:
        return None
    if ki is None:
        raise ValueError("Ki is required whenever OPc or OP is supplied")
    if opc is not None and op is not None:
        raise ValueError("pass either OPc or OP, not both")
    if opc is not None:
        return ki, opc
    if op is not None:
        return ki, derive_opc(ki, op)
    raise ValueError("OPc or OP is required alongside Ki")


def _cmd_readers(args: argparse.Namespace) -> int:
    del args
    backend, names = list_pcsc_readers()
    sys.stdout.write(json.dumps({"backend": backend, "readers": names}, indent=2) + "\n")
    return EXIT_OK


def _cmd_inspect(args: argparse.Namespace) -> int:
    transport = _open_transport(args)
    try:
        snap = read_card_snapshot(transport)
    finally:
        transport.close()
    payload = json.dumps(snap.to_dict(), indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    return EXIT_OK


def _run_card_verification(
    args: argparse.Namespace, ki: bytes, opc: bytes, snap_dict: dict[str, Any] | None
) -> dict[str, Any]:
    transport = _open_transport(args)
    budget = ChallengeBudget(limit=1)
    try:
        aid_hex = snap_dict.get("usim_aid_hex") if snap_dict else None
        usim_aid = bytes.fromhex(aid_hex) if aid_hex else None
        if args.verify_algo in ("comp128v1", "comp128v2", "comp128v3"):
            result = verify_gsm_key(transport, ki, budget, algo=args.verify_algo, usim_aid=None)
        else:
            result = verify_usim_milenage(transport, ki, opc, budget, usim_aid=usim_aid, sqn=args.sqn)
    finally:
        transport.close()
    return asdict(result)


def _opt_hex(
    cli_val: str | None, prov_val: str | None, snap_val: str | None, size: int, label: str
) -> bytes | None:
    raw = cli_val or prov_val or snap_val
    return _parse_hex_bytes(raw, size, label) if raw else None


def _build_fields(
    args: argparse.Namespace,
    imsi_ef: bytes,
    iccid_ef: bytes,
    ki: bytes,
    opc: bytes,
    snap_dict: dict[str, Any] | None,
    prov: ProvisionRecord | None,
) -> SoftSimFields:
    snap_smsp = snap_dict.get("smsp_record1_hex") if snap_dict else None
    snap_smsc = snap_dict.get("smsc_hex") if snap_dict else None
    if snap_smsp and len(snap_smsp) != 104:
        snap_smsp = None
    return SoftSimFields(
        imsi_ef=imsi_ef,
        iccid_ef=iccid_ef,
        ki=ki,
        opc=opc,
        kic=_opt_hex(args.kic, prov.kic_hex if prov else None, None, 16, "KIC"),
        kid=_opt_hex(args.kid, prov.kid_hex if prov else None, None, 16, "KID"),
        smsp=_opt_hex(args.smsp, prov.smsp_hex if prov else None, snap_smsp, 52, "SMSP"),
        smsc=_opt_hex(args.smsc, prov.smsc_hex if prov else None, snap_smsc, 12, "SMSC"),
        pin1_hex=args.pin1 or (prov.pin1_hex if prov else None),
        pin2_hex=args.pin2 or (prov.pin2_hex if prov else None),
        adm1_hex=args.adm1 or (prov.adm1_hex if prov else None),
        puk_hex=args.puk or (prov.puk_hex if prov else None),
    )


def _emit_public_only(args: argparse.Namespace, snap_dict: dict[str, Any] | None) -> int:
    msg = {
        "status": "public_efs_only",
        "reason": "Ki and OP/OPc are not extractable from modern SIMs/USIMs over APDU and were not supplied.",
        "snapshot": snap_dict,
    }
    if args.public_only_out:
        Path(args.public_only_out).write_text(json.dumps(msg, indent=2) + "\n", encoding="utf-8")
    sys.stderr.write(json.dumps(msg, indent=2) + "\n")
    return EXIT_MISSING_KEYS


def _write_outputs(
    args: argparse.Namespace,
    fields: SoftSimFields,
    tlv: str,
    verify_info: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if args.out:
        _write_private_text(Path(args.out), tlv + "\n")
    if not args.fs_dir:
        return None
    meta = {"card_verified": bool(verify_info and verify_info["verified"]), "verification": verify_info}
    return export_onomondo_fs(Path(args.fs_dir), fields, tlv, metadata=meta)


def _cmd_build(args: argparse.Namespace) -> int:
    snap_dict = _load_snapshot_if_requested(args)
    prov = _load_provision_if_requested(args, snap_dict)
    imsi_ef, iccid_ef = _resolve_identity(args, snap_dict, prov)
    keys = _resolve_keys(args, prov)
    if keys is None:
        return _emit_public_only(args, snap_dict)
    ki, opc = keys
    verify_info: dict[str, Any] | None = None
    if args.verify_card:
        verify_info = _run_card_verification(args, ki, opc, snap_dict)
        if not verify_info["verified"]:
            sys.stderr.write(json.dumps({"status": "verify_failed", "verification": verify_info}, indent=2) + "\n")
            return EXIT_VERIFY_FAILED
    fields = _build_fields(args, imsi_ef, iccid_ef, ki, opc, snap_dict, prov)
    tlv = encode_profile(fields, include_crc=not args.no_crc, include_end=args.end_tag)
    decoded = decode_profile(tlv)
    fs_manifest = _write_outputs(args, fields, tlv, verify_info)
    summary = {
        "status": "complete",
        "format": "onomondo-softsim-tlv",
        "imsi": decoded.imsi,
        "iccid": decoded.iccid,
        "has_crc32": decoded.has_crc32,
        "crc32_hex": f"{decoded.crc32_value:08x}" if decoded.crc32_value is not None else None,
        "optional_tags": [f"0x{t:02x}" for t in decoded.optional_tags],
        "card_verified": bool(verify_info and verify_info["verified"]),
        "verification": verify_info,
        "tlv_len": len(tlv),
        "nomodem_compatible": len(tlv) <= 512,
        "tlv": None if (args.out or args.fs_dir) else tlv,
        "out_path": str(args.out) if args.out else None,
        "fs_dir": str(args.fs_dir) if args.fs_dir else None,
        "fs_files": fs_manifest["files"] if fs_manifest else None,
    }
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    raw = Path(args.tlv_file).read_text(encoding="utf-8").strip() if args.tlv_file else (args.tlv or "").strip()
    decoded = decode_profile(raw)
    result = {
        "valid": True,
        "format": "onomondo-softsim-tlv",
        "imsi": decoded.imsi,
        "iccid": decoded.iccid,
        "has_crc32": decoded.has_crc32,
        "crc32_hex": f"{decoded.crc32_value:08x}" if decoded.crc32_value is not None else None,
        "optional_tags": [f"0x{t:02x}" for t in decoded.optional_tags],
        "pin_present": decoded.pin_present,
        "tlv_len": len(raw),
        "nomodem_compatible": len(raw) <= 512,
    }
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return EXIT_OK


def _cmd_self_test(args: argparse.Namespace) -> int:
    del args
    ki = bytes.fromhex("EB215756028D60E3275E613320AEC880")
    opc = bytes.fromhex("FB2A3D1B360F599ABAB99DB8669F8308")
    rand = bytes.fromhex("39fa2f4e3d523d8619a73b4f65c3e14d")
    s1, k1 = comp128v1(ki, rand)
    assert s1.hex() == "429d5b27" and k1.hex() == "241a5b16aeb8e400"
    s2, k2 = comp128v2(bytes.fromhex("aa" * 16), bytes.fromhex("00" * 16))
    s3, k3 = comp128v3(bytes.fromhex("aa" * 16), bytes.fromhex("00102030405060708090a0b0c0d0e0f0"))
    assert (s2 + k2).hex() == "34b4225bf16b96e118a85800"
    assert len(s3) == 4 and len(k3) == 8
    res, ck, ik, _ = milenage_f2345(ki, opc, rand)
    g_sres, g_kc = milenage_gsm_c2_c3(res, ck, ik)
    assert res.hex() == "e229c19e791f2e41" and g_sres.hex() == "9b36efdf" and g_kc.hex() == "059a4f668f6fbe39"
    mac_ok, sqn_ms = milenage_verify_auts(ki, opc, rand, bytes.fromhex("979498b1f72d3e28c59fa2e72f9c"))
    assert mac_ok and sqn_ms == 23
    milenage_f1_f1star(ki, opc, rand, (32).to_bytes(6, "big"), b"\x00\x00")
    imsi_ef = encode_imsi_ef("001010123456789")
    iccid_ef = encode_iccid_ef("89001010123456789012")
    tlv = encode_profile(SoftSimFields(imsi_ef=imsi_ef, iccid_ef=iccid_ef, ki=ki, opc=opc))
    dec = decode_profile(tlv)
    assert decode_imsi_ef(dec.imsi_ef) == "001010123456789" and decode_iccid_ef(dec.iccid_ef) == "89001010123456789012"
    sys.stdout.write(json.dumps({"self_test": "ok", "checks": 6}, indent=2) + "\n")
    return EXIT_OK


def _add_reader_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--mock-fixture", help="JSON fixture path for offline mock SIM")
    parser.add_argument("--reader-index", type=int, default=None, help="PC/SC reader index")
    parser.add_argument("--reader-match", default=None, help="Case-insensitive PC/SC reader name substring")


def _add_build_args(parser: argparse.ArgumentParser) -> None:
    _add_reader_args(parser)
    parser.add_argument("--from-snapshot", help="Load EFs from an inspect JSON snapshot")
    parser.add_argument("--provision-file", help="JSON or CSV provisioning file with subscriber keys")
    parser.add_argument("--match-iccid", help="Select provisioning record matching ICCID")
    parser.add_argument("--match-imsi", help="Select provisioning record matching IMSI")
    parser.add_argument("--provision-row", type=int, default=0, help="Provisioning row index fallback")
    parser.add_argument("--imsi", help="Decimal IMSI override (6..15 digits)")
    parser.add_argument("--iccid", help="Decimal ICCID override (19 or 20 digits)")
    parser.add_argument("--ki", help="16-byte Ki in hex")
    parser.add_argument("--ki-file", help="Read 16-byte Ki hex from file")
    parser.add_argument("--opc", help="16-byte OPc in hex")
    parser.add_argument("--opc-file", help="Read 16-byte OPc hex from file")
    parser.add_argument("--op", help="16-byte OP in hex (derives OPc = AES_Ki(OP) XOR OP)")
    parser.add_argument("--op-file", help="Read 16-byte OP hex from file")
    parser.add_argument("--kic", help="Optional 16-byte OTA KIC in hex")
    parser.add_argument("--kid", help="Optional 16-byte OTA KID in hex")
    parser.add_argument("--smsp", help="Optional 52-byte EF_SMSP record in hex")
    parser.add_argument("--smsc", help="Optional 12-byte SMSC address in hex")
    parser.add_argument("--pin1", help="Optional PIN1 hex")
    parser.add_argument("--pin2", help="Optional PIN2 hex")
    parser.add_argument("--adm1", help="Optional ADM1 hex")
    parser.add_argument("--puk", help="Optional PUK hex")
    parser.add_argument("--no-crc", action="store_true", help="Omit trailing CRC32_TAG (0xFE)")
    parser.add_argument("--end-tag", action="store_true", help="Append END_TAG (0xFF) instead of CRC32")
    parser.add_argument("--verify-card", action="store_true", help="Run 1 bounded AUTHENTICATE check against card")
    parser.add_argument("--verify-algo", choices=("milenage", "comp128v1", "comp128v2", "comp128v3"), default="milenage")
    parser.add_argument("--sqn", type=int, default=1, help="SQN value for Milenage card check")
    parser.add_argument("--public-only-out", help="Write public EF snapshot JSON if keys are omitted")
    parser.add_argument("--out", help="Write TLV profile to file with mode 0600")
    parser.add_argument("--fs-dir", help="Export Onomondo/NoModem virtual FS directory (0700/0600)")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sim2softsim",
        description="Read accessible SIM/USIM EFs and emit NoModem/Onomondo softSIM TLV/FS profiles.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("readers", help="List PC/SC smartcard readers (pyscard or macOS PCSC.framework)")
    p_ins = sub.add_parser("inspect", help="Read public EFs from a physical or mocked SIM/USIM")
    _add_reader_args(p_ins)
    p_ins.add_argument("--out", help="Write JSON snapshot to path")
    p_bld = sub.add_parser("build", help="Build a NoModem/Onomondo softSIM TLV/FS profile")
    _add_build_args(p_bld)
    p_cvt = sub.add_parser("convert", help="One-shot inspect + merge provisioning + verify + emit TLV/FS")
    _add_build_args(p_cvt)
    p_ver = sub.add_parser("verify", help="Validate an Onomondo/NoModem softSIM TLV profile")
    grp = p_ver.add_mutually_exclusive_group(required=True)
    grp.add_argument("--tlv", help="SoftSIM TLV hex string")
    grp.add_argument("--tlv-file", help="Path to file containing TLV hex string")
    sub.add_parser("self-test", help="Run offline Osmocom/3GPP vector and TLV roundtrip checks")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "inspect" and not args.mock_fixture and args.reader_index is None and args.reader_match is None:
        args.reader_index = 0
    try:
        if args.command == "readers":
            return _cmd_readers(args)
        if args.command == "inspect":
            return _cmd_inspect(args)
        if args.command in ("build", "convert"):
            return _cmd_build(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "self-test":
            return _cmd_self_test(args)
        return EXIT_ERROR
    except (CardError, ProfileError, ValueError, OSError) as exc:
        sys.stderr.write(json.dumps({"error": type(exc).__name__, "message": str(exc)}) + "\n")
        return EXIT_ERROR
