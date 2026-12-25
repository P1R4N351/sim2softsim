# SPDX-License-Identifier: GPL-3.0-or-later
"""Strictly bounded single-challenge verification of caller-supplied Ki / OPc."""

from __future__ import annotations

from dataclasses import dataclass
import secrets

from .apdu import CardTransport, send_apdu
from .crypto_sim import (
    comp128v1,
    comp128v2,
    comp128v3,
    milenage_build_autn,
    milenage_f2345,
    milenage_gsm_c2_c3,
    milenage_verify_auts,
)
from .ef_reader import FID_DF_GSM, select_aid

MAX_ORACLE_CHALLENGES = 3


class OracleLimitError(RuntimeError):
    """Raised when a caller attempts to exceed the bounded verification budget."""


@dataclass(frozen=True)
class OracleResult:
    """Outcome of a single bounded card authentication check."""

    verified: bool
    method: str
    status: str  # "match" | "match_via_auts" | "mismatch" | "auth_blocked" | "card_error"
    sw: int
    detail: str
    sqn_ms: int | None = None


class ChallengeBudget:
    """Hard upper bound on live card AUTHENTICATE calls per run."""

    def __init__(self, limit: int = MAX_ORACLE_CHALLENGES) -> None:
        if limit < 1 or limit > MAX_ORACLE_CHALLENGES:
            raise ValueError(f"oracle budget must be 1..{MAX_ORACLE_CHALLENGES}")
        self._limit = limit
        self._used = 0

    def consume(self) -> None:
        if self._used >= self._limit:
            raise OracleLimitError(
                f"refusing further AUTHENTICATE calls (limit={self._limit} reached)"
            )
        self._used += 1

    @property
    def used(self) -> int:
        return self._used


def _parse_usim_db_response(data: bytes) -> tuple[bytes, bytes, bytes] | None:
    if len(data) < 4 or data[0] != 0xDB:
        return None
    pos = 1
    parts: list[bytes] = []
    for _ in range(3):
        if pos >= len(data):
            return None
        length = data[pos]
        pos += 1
        if pos + length > len(data):
            return None
        parts.append(data[pos : pos + length])
        pos += length
    return parts[0], parts[1], parts[2]


def verify_usim_milenage(
    transport: CardTransport,
    ki: bytes,
    opc: bytes,
    budget: ChallengeBudget,
    usim_aid: bytes | None = None,
    rand: bytes | None = None,
    sqn: int = 1,
    amf: bytes = b"\x80\x00",
) -> OracleResult:
    """Verify caller-supplied (Ki, OPc) against a USIM using one 3G AUTHENTICATE."""
    budget.consume()
    if usim_aid is not None:
        sel = select_aid(transport, usim_aid)
        if not sel.ok:
            return OracleResult(False, "usim_milenage", "card_error", sel.sw, "failed to select ADF_USIM")
    challenge = rand if rand is not None else secrets.token_bytes(16)
    autn = milenage_build_autn(ki, opc, challenge, sqn, amf)
    exp_res, exp_ck, exp_ik, _ = milenage_f2345(ki, opc, challenge)
    body = bytes([len(challenge)]) + challenge + bytes([len(autn)]) + autn
    apdu = bytes([0x00, 0x88, 0x00, 0x81, len(body)]) + body
    resp = send_apdu(transport, apdu, cla_get_response=0x00)
    if resp.sw == 0x9862:
        return OracleResult(False, "usim_milenage", "mismatch", resp.sw, "card returned MAC failure (9862)")
    if resp.sw == 0x6983:
        return OracleResult(False, "usim_milenage", "auth_blocked", resp.sw, "authentication blocked on card")
    if not resp.ok:
        return OracleResult(False, "usim_milenage", "card_error", resp.sw, f"unexpected SW={resp.sw:04X}")
    if resp.data and resp.data[0] == 0xDB:
        parsed = _parse_usim_db_response(resp.data)
        if parsed is None:
            return OracleResult(False, "usim_milenage", "card_error", resp.sw, "malformed 0xDB response")
        matched = parsed == (exp_res, exp_ck, exp_ik)
        status = "match" if matched else "mismatch"
        detail = "RES/CK/IK matched" if matched else "RES/CK/IK differed from local Milenage"
        return OracleResult(matched, "usim_milenage", status, resp.sw, detail)
    if len(resp.data) >= 16 and resp.data[0] == 0xDC and resp.data[1] == 14:
        ok_mac, sqn_ms = milenage_verify_auts(ki, opc, challenge, resp.data[2:16])
        status = "match_via_auts" if ok_mac else "mismatch"
        detail = f"AUTS MAC-S verified (card SQN={sqn_ms})" if ok_mac else "AUTS MAC-S mismatch"
        return OracleResult(ok_mac, "usim_milenage", status, resp.sw, detail, sqn_ms=sqn_ms if ok_mac else None)
    return OracleResult(False, "usim_milenage", "card_error", resp.sw, "unrecognized AUTHENTICATE tag")


def verify_gsm_key(
    transport: CardTransport,
    ki: bytes,
    budget: ChallengeBudget,
    algo: str = "comp128v1",
    opc: bytes | None = None,
    rand: bytes | None = None,
    usim_aid: bytes | None = None,
) -> OracleResult:
    """Verify caller-supplied Ki using one RUN GSM ALGORITHM / USIM GSM auth call."""
    budget.consume()
    challenge = rand if rand is not None else secrets.token_bytes(16)
    if algo == "comp128v1":
        exp_sres, exp_kc = comp128v1(ki, challenge)
    elif algo == "comp128v2":
        exp_sres, exp_kc = comp128v2(ki, challenge)
    elif algo == "comp128v3":
        exp_sres, exp_kc = comp128v3(ki, challenge)
    elif algo == "milenage" and opc is not None:
        res, ck, ik, _ = milenage_f2345(ki, opc, challenge)
        exp_sres, exp_kc = milenage_gsm_c2_c3(res, ck, ik)
    else:
        raise ValueError(f"unsupported GSM verification algo={algo!r} (opc required for milenage)")
    if usim_aid is not None:
        sel = select_aid(transport, usim_aid)
        if not sel.ok:
            return OracleResult(False, "usim_gsm", "card_error", sel.sw, "failed to select ADF_USIM")
        apdu = bytes([0x00, 0x88, 0x00, 0x80, 17, 16]) + challenge
        resp = send_apdu(transport, apdu, cla_get_response=0x00)
        expected = bytes([4]) + exp_sres + bytes([8]) + exp_kc
        method = "usim_gsm"
    else:
        sel = send_apdu(
            transport,
            bytes([0xA0, 0xA4, 0x00, 0x00, 0x02, (FID_DF_GSM >> 8) & 0xFF, FID_DF_GSM & 0xFF]),
            cla_get_response=0xA0,
        )
        if not sel.ok:
            return OracleResult(False, "gsm_2g", "card_error", sel.sw, "failed to select DF_GSM")
        apdu = bytes([0xA0, 0x88, 0x00, 0x00, 16]) + challenge
        resp = send_apdu(transport, apdu, cla_get_response=0xA0)
        expected = exp_sres + exp_kc
        method = "gsm_2g"
    if resp.sw == 0x6983:
        return OracleResult(False, method, "auth_blocked", resp.sw, "authentication blocked on card")
    if not resp.ok:
        return OracleResult(False, method, "card_error", resp.sw, f"unexpected SW={resp.sw:04X}")
    matched = resp.data == expected
    return OracleResult(
        matched,
        method,
        "match" if matched else "mismatch",
        resp.sw,
        "SRES/Kc matched" if matched else "SRES/Kc differed from card response",
    )
