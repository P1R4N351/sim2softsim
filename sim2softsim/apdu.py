# SPDX-License-Identifier: GPL-3.0-or-later
"""ISO 7816-4 APDU transport abstraction, optional PC/SC wrapper, and mock SIM."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from .crypto_sim import (
    comp128v1,
    comp128v2,
    comp128v3,
    milenage_f1_f1star,
    milenage_f2345,
    milenage_f5star,
    milenage_gsm_c2_c3,
)
from .pcsc_darwin import DarwinPcscTransport, PcscNativeError, list_darwin_readers
import sys

MAX_APDU_CHAIN = 8
MAX_MOCK_AUTH_CALLS = 16


class CardError(RuntimeError):
    """Raised on transport or smartcard protocol errors."""


class ReaderUnavailableError(CardError):
    """Raised when pyscard is absent or no PC/SC reader/card is available."""


@dataclass(frozen=True)
class ApduResponse:
    """ISO 7816-4 response payload and status words."""

    data: bytes
    sw1: int
    sw2: int

    @property
    def sw(self) -> int:
        return (self.sw1 << 8) | self.sw2

    @property
    def ok(self) -> bool:
        return self.sw == 0x9000

    @property
    def has_more(self) -> bool:
        return self.sw1 in (0x61, 0x9F)

    @property
    def wrong_length(self) -> bool:
        return self.sw1 == 0x6C


class CardTransport(Protocol):
    """Minimal smartcard APDU transport interface."""

    def atr(self) -> bytes: ...

    def transmit(self, apdu: bytes) -> ApduResponse: ...

    def close(self) -> None: ...


def send_apdu(transport: CardTransport, apdu: bytes, cla_get_response: int = 0x00) -> ApduResponse:
    """Send an APDU with bounded handling of 0x6C Le retry and 0x61/0x9F chaining."""
    assert len(apdu) >= 4, "APDU must contain CLA INS P1 P2"
    resp = transport.transmit(apdu)
    if resp.wrong_length:
        retry = bytes(apdu[:-1]) + bytes([resp.sw2]) if len(apdu) >= 5 else bytes(apdu) + bytes([resp.sw2])
        resp = transport.transmit(retry)
    chunks: list[bytes] = [resp.data] if resp.data else []
    for _ in range(MAX_APDU_CHAIN):
        if not resp.has_more:
            return ApduResponse(b"".join(chunks), resp.sw1, resp.sw2)
        get_cla = 0xA0 if resp.sw1 == 0x9F else cla_get_response
        resp = transport.transmit(bytes([get_cla, 0xC0, 0x00, 0x00, resp.sw2]))
        if resp.data:
            chunks.append(resp.data)
    raise CardError(f"GET RESPONSE chain exceeded {MAX_APDU_CHAIN} rounds (SW={resp.sw:04X})")


def list_pcsc_readers() -> tuple[str, list[str]]:
    """List connected PC/SC readers via pyscard or native macOS PCSC.framework."""
    try:
        from smartcard.System import readers as pcsc_readers
        return "pyscard", [str(r) for r in pcsc_readers()]
    except ImportError:
        pass
    if sys.platform == "darwin":
        try:
            return "pcsc.framework", list_darwin_readers()
        except PcscNativeError as exc:
            raise ReaderUnavailableError(str(exc)) from exc
    raise ReaderUnavailableError(
        "pyscard is not installed and native PCSC.framework fallback is macOS-only"
    )


class PcscTransport:
    """PC/SC smartcard transport (pyscard if installed, else macOS PCSC.framework)."""

    def __init__(self, reader_index: int = 0, reader_match: str | None = None) -> None:
        self._pyscard_conn: object | None = None
        self._darwin: DarwinPcscTransport | None = None
        self.backend = ""
        try:
            self._pyscard_conn = _open_pcsc_connection(reader_index, reader_match)
            self.backend = "pyscard"
        except ReaderUnavailableError as exc:
            if sys.platform != "darwin" or "not installed" not in str(exc):
                raise
            try:
                self._darwin = DarwinPcscTransport(reader_index=reader_index, reader_match=reader_match)
                self.backend = "pcsc.framework"
            except PcscNativeError as native_exc:
                raise ReaderUnavailableError(str(native_exc)) from native_exc

    def atr(self) -> bytes:
        if self._darwin is not None:
            return self._darwin.atr()
        assert self._pyscard_conn is not None
        return bytes(self._pyscard_conn.getATR())  # type: ignore[attr-defined]

    def transmit(self, apdu: bytes) -> ApduResponse:
        if not apdu or len(apdu) > 261:
            raise CardError(f"invalid APDU length: {len(apdu)}")
        if self._darwin is not None:
            try:
                data, sw1, sw2 = self._darwin.transmit_raw(apdu)
                return ApduResponse(data, sw1, sw2)
            except PcscNativeError as exc:
                raise CardError(str(exc)) from exc
        assert self._pyscard_conn is not None
        data, sw1, sw2 = self._pyscard_conn.transmit(list(apdu))  # type: ignore[attr-defined]
        return ApduResponse(bytes(data), int(sw1) & 0xFF, int(sw2) & 0xFF)

    def close(self) -> None:
        if self._darwin is not None:
            self._darwin.close()
            self._darwin = None
        elif self._pyscard_conn is not None:
            self._pyscard_conn.disconnect()  # type: ignore[attr-defined]
            self._pyscard_conn = None


def _open_pcsc_connection(reader_index: int, reader_match: str | None) -> object:
    try:
        from smartcard.System import readers as pcsc_readers
    except ImportError as exc:
        raise ReaderUnavailableError(
            "pyscard is not installed; install optional dependency 'pyscard' to read physical PC/SC readers"
        ) from exc
    available = list(pcsc_readers())
    if not available:
        raise ReaderUnavailableError("no PC/SC smartcard readers detected")
    chosen = _select_pcsc_reader(available, reader_index, reader_match)
    try:
        conn = chosen.createConnection()
        conn.connect()
    except Exception as exc:
        raise CardError(f"failed to connect to reader {chosen}: {exc}") from exc
    return conn


def _select_pcsc_reader(available: list[object], reader_index: int, reader_match: str | None) -> object:
    if reader_match:
        needle = reader_match.lower()
        for reader in available:
            if needle in str(reader).lower():
                return reader
        raise ReaderUnavailableError(f"no PC/SC reader matching {reader_match!r} in {[str(r) for r in available]}")
    if reader_index < 0 or reader_index >= len(available):
        raise ReaderUnavailableError(f"reader index {reader_index} out of range (0..{len(available) - 1})")
    return available[reader_index]


def _encode_fcp_size(size: int) -> bytes:
    """Build minimal TS 102 221 FCP TLV carrying file size tag 0x80."""
    body = bytes([0x80, 0x02, (size >> 8) & 0xFF, size & 0xFF])
    return bytes([0x62, len(body)]) + body


def _encode_fcp_linear_fixed(rec_len: int, rec_count: int) -> bytes:
    """Build minimal TS 102 221 FCP TLV for a linear-fixed EF (tag 0x82 + 0x80)."""
    total = rec_len * rec_count
    body = bytes([
        0x82, 0x05, 0x02, 0x21, (rec_len >> 8) & 0xFF, rec_len & 0xFF, rec_count & 0xFF,
        0x80, 0x02, (total >> 8) & 0xFF, total & 0xFF,
    ])
    return bytes([0x62, len(body)]) + body


def _encode_gsm_header(size: int, rec_len: int | None = None) -> bytes:
    """Build minimal GSM 11.11 GET RESPONSE EF header."""
    tail = bytes([0x01, rec_len & 0xFF]) if rec_len is not None else bytes(2)
    return bytes([0x00, 0x00, (size >> 8) & 0xFF, size & 0xFF, 0x00, 0x00, 0x04]) + bytes(6) + tail


@dataclass
class MockSimState:
    """Configuration for deterministic in-memory USIM/GSM test card."""

    atr_bytes: bytes = b"\x3b\x9f\x96\x80\x1f\xc7\x80\x31\xe0\x73\xfe\x21\x1b\x63"
    files: dict[tuple[str, ...], bytes] = field(default_factory=dict)
    records: dict[tuple[str, ...], list[bytes]] = field(default_factory=dict)
    usim_aid: bytes | None = None
    isim_aid: bytes | None = None
    auth_mode: str = "milenage"  # "milenage" | "comp128v1" | "comp128v2" | "comp128v3" | "none"
    ki: bytes | None = None
    opc: bytes | None = None
    sqn: int = 0
    max_auth_calls: int = MAX_MOCK_AUTH_CALLS
    chunk_response: bool = False
    use_wrong_le: bool = False


class MockSimTransport:
    """In-memory ISO 7816-4 smartcard simulator for offline tests and demos."""

    def __init__(self, state: MockSimState) -> None:
        self._state = state
        self._df: tuple[str, ...] = ("3F00",)
        self._ef: tuple[str, ...] | None = None
        self._pending: bytes = b""
        self._auth_calls = 0
        self._closed = False

    def atr(self) -> bytes:
        return self._state.atr_bytes

    def close(self) -> None:
        self._closed = True

    @property
    def auth_calls(self) -> int:
        return self._auth_calls

    def transmit(self, apdu: bytes) -> ApduResponse:
        if self._closed:
            raise CardError("transport is closed")
        if len(apdu) < 4:
            return ApduResponse(b"", 0x67, 0x00)
        cla, ins, p1, p2 = apdu[0], apdu[1], apdu[2], apdu[3]
        if ins == 0xC0:
            return self._handle_get_response(apdu)
        if ins == 0xA4:
            return self._handle_select(cla, p1, apdu)
        if ins == 0xB0:
            return self._handle_read_binary(p1, p2, apdu)
        if ins == 0xB2:
            return self._handle_read_record(p1, p2, apdu)
        if ins == 0x88:
            return self._handle_authenticate(cla, p2, apdu)
        return ApduResponse(b"", 0x6D, 0x00)

    def _finish(self, payload: bytes, cla: int) -> ApduResponse:
        if self._state.chunk_response and payload:
            self._pending = payload
            sw1 = 0x9F if cla == 0xA0 else 0x61
            return ApduResponse(b"", sw1, len(payload) & 0xFF)
        return ApduResponse(payload, 0x90, 0x00)

    def _handle_get_response(self, apdu: bytes) -> ApduResponse:
        le = apdu[4] if len(apdu) >= 5 and apdu[4] > 0 else len(self._pending)
        chunk = self._pending[:le]
        self._pending = self._pending[le:]
        if self._pending:
            return ApduResponse(chunk, 0x61, min(len(self._pending), 0xFF))
        return ApduResponse(chunk, 0x90, 0x00)

    def _handle_select(self, cla: int, p1: int, apdu: bytes) -> ApduResponse:
        lc = apdu[4] if len(apdu) >= 5 else 0
        data = apdu[5 : 5 + lc]
        if p1 == 0x04:
            if self._state.usim_aid and data == self._state.usim_aid:
                self._df = ("3F00", "7FF0")
                self._ef = None
                return self._finish(_encode_fcp_size(0), cla)
            if self._state.isim_aid and data == self._state.isim_aid:
                self._df = ("3F00", "7FF2")
                self._ef = None
                return self._finish(_encode_fcp_size(0), cla)
            return ApduResponse(b"", 0x6A, 0x82)
        fid = data.hex().upper()
        if fid == "3F00":
            self._df = ("3F00",)
            self._ef = None
            return self._finish(_encode_fcp_size(0) if cla == 0x00 else _encode_gsm_header(0), cla)
        if fid in ("7F20", "7F10", "7FF0"):
            return self._select_df(fid, cla)
        return self._select_ef(fid, cla)

    def _select_df(self, fid: str, cla: int) -> ApduResponse:
        has_df = any(len(p) >= 2 and p[1] == fid for p in self._state.files) or any(
            len(p) >= 2 and p[1] == fid for p in self._state.records
        )
        if not has_df:
            return ApduResponse(b"", 0x6A, 0x82)
        self._df = ("3F00", fid)
        self._ef = None
        hdr = _encode_fcp_size(0) if cla == 0x00 else _encode_gsm_header(0)
        return self._finish(hdr, cla)

    def _select_ef(self, fid: str, cla: int) -> ApduResponse:
        candidates = [self._df + (fid,), ("3F00", fid)] if len(self._df) >= 2 else [("3F00", fid)]
        for path in candidates:
            if path in self._state.files:
                self._ef = path
                hdr = _encode_fcp_size(len(self._state.files[path])) if cla == 0x00 else _encode_gsm_header(len(self._state.files[path]))
                return self._finish(hdr, cla)
            if path in self._state.records:
                self._ef = path
                recs = self._state.records[path]
                rec_len = len(recs[0]) if recs else 0
                hdr = (
                    _encode_fcp_linear_fixed(rec_len, len(recs))
                    if cla == 0x00
                    else _encode_gsm_header(rec_len * len(recs), rec_len=rec_len)
                )
                return self._finish(hdr, cla)
        return ApduResponse(b"", 0x6A, 0x82)

    def _handle_read_binary(self, p1: int, p2: int, apdu: bytes) -> ApduResponse:
        if self._ef is None or self._ef not in self._state.files:
            return ApduResponse(b"", 0x69, 0x86)
        data = self._state.files[self._ef]
        offset = ((p1 & 0x7F) << 8) | p2
        le = apdu[4] if len(apdu) >= 5 else 0
        if self._state.use_wrong_le and le == 0:
            return ApduResponse(b"", 0x6C, min(len(data) - offset, 0xFF))
        end = len(data) if le == 0 else offset + le
        return ApduResponse(data[offset:end], 0x90, 0x00)

    def _handle_read_record(self, p1: int, p2: int, apdu: bytes) -> ApduResponse:
        del p2
        if self._ef is None or self._ef not in self._state.records:
            return ApduResponse(b"", 0x69, 0x86)
        recs = self._state.records[self._ef]
        idx = p1 - 1
        if idx < 0 or idx >= len(recs):
            return ApduResponse(b"", 0x6A, 0x83)
        rec = recs[idx]
        le = apdu[4] if len(apdu) >= 5 else 0
        if self._state.use_wrong_le and le == 0:
            return ApduResponse(b"", 0x6C, len(rec) & 0xFF)
        return ApduResponse(rec if le == 0 else rec[:le], 0x90, 0x00)

    def _handle_authenticate(self, cla: int, p2: int, apdu: bytes) -> ApduResponse:
        if self._auth_calls >= self._state.max_auth_calls:
            return ApduResponse(b"", 0x69, 0x83)
        self._auth_calls += 1
        if self._state.ki is None or self._state.auth_mode == "none":
            return ApduResponse(b"", 0x69, 0x82)
        if cla == 0xA0:
            return self._auth_gsm(apdu, cla)
        if p2 == 0x81:
            return self._auth_usim_3g(apdu, cla)
        if p2 == 0x80:
            return self._auth_usim_gsm(apdu, cla)
        return ApduResponse(b"", 0x6A, 0x86)

    def _auth_gsm(self, apdu: bytes, cla: int) -> ApduResponse:
        lc = apdu[4] if len(apdu) >= 5 else 0
        rand = apdu[5 : 5 + lc]
        if len(rand) != 16 or self._state.ki is None:
            return ApduResponse(b"", 0x67, 0x00)
        if self._state.auth_mode == "comp128v1":
            sres, kc = comp128v1(self._state.ki, rand)
        elif self._state.auth_mode == "comp128v2":
            sres, kc = comp128v2(self._state.ki, rand)
        elif self._state.auth_mode == "comp128v3":
            sres, kc = comp128v3(self._state.ki, rand)
        elif self._state.auth_mode == "milenage" and self._state.opc is not None:
            res, ck, ik, _ = milenage_f2345(self._state.ki, self._state.opc, rand)
            sres, kc = milenage_gsm_c2_c3(res, ck, ik)
        else:
            return ApduResponse(b"", 0x69, 0x82)
        return self._finish(sres + kc, cla)

    def _auth_usim_gsm(self, apdu: bytes, cla: int) -> ApduResponse:
        lc = apdu[4] if len(apdu) >= 5 else 0
        body = apdu[5 : 5 + lc]
        if len(body) != 17 or body[0] != 16 or self._state.ki is None or self._state.opc is None:
            return ApduResponse(b"", 0x67, 0x00)
        res, ck, ik, _ = milenage_f2345(self._state.ki, self._state.opc, body[1:17])
        sres, kc = milenage_gsm_c2_c3(res, ck, ik)
        return self._finish(bytes([4]) + sres + bytes([8]) + kc, cla)

    def _auth_usim_3g(self, apdu: bytes, cla: int) -> ApduResponse:
        lc = apdu[4] if len(apdu) >= 5 else 0
        body = apdu[5 : 5 + lc]
        if len(body) != 34 or body[0] != 16 or body[17] != 16:
            return ApduResponse(b"", 0x67, 0x00)
        if self._state.auth_mode != "milenage" or self._state.ki is None or self._state.opc is None:
            return ApduResponse(b"", 0x69, 0x82)
        rand = body[1:17]
        autn = body[18:34]
        res, ck, ik, ak = milenage_f2345(self._state.ki, self._state.opc, rand)
        sqn_bytes = bytes(autn[i] ^ ak[i] for i in range(6))
        amf = autn[6:8]
        mac_a, _ = milenage_f1_f1star(self._state.ki, self._state.opc, rand, sqn_bytes, amf)
        if mac_a != autn[8:16]:
            return ApduResponse(b"", 0x98, 0x62)
        sqn_val = int.from_bytes(sqn_bytes, "big")
        if sqn_val <= self._state.sqn:
            ak_star = milenage_f5star(self._state.ki, self._state.opc, rand)
            sqn_ms = self._state.sqn.to_bytes(6, "big")
            _, mac_s = milenage_f1_f1star(self._state.ki, self._state.opc, rand, sqn_ms, b"\x00\x00")
            auts = bytes(sqn_ms[i] ^ ak_star[i] for i in range(6)) + mac_s
            return self._finish(bytes([0xDC, len(auts)]) + auts, cla)
        self._state.sqn = sqn_val
        payload = bytes([0xDB, len(res)]) + res + bytes([len(ck)]) + ck + bytes([len(ik)]) + ik
        return self._finish(payload, cla)
