# SPDX-License-Identifier: GPL-3.0-or-later
"""Zero-dependency macOS PCSC.framework smartcard transport via ctypes."""

from __future__ import annotations

import ctypes
import ctypes.util
import sys

SCARD_S_SUCCESS = 0
SCARD_SCOPE_SYSTEM = 0x0002
SCARD_SHARE_SHARED = 0x0002
SCARD_PROTOCOL_T0 = 0x0001
SCARD_PROTOCOL_T1 = 0x0002
SCARD_PROTOCOL_ANY = SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1
SCARD_LEAVE_CARD = 0x0000
SCARD_E_NO_READERS_AVAILABLE = 0x8010002E
MAX_ATR_SIZE = 33
MAX_RECV_LEN = 264


class _ScardIoRequest(ctypes.Structure):
    _fields_ = [
        ("dwProtocol", ctypes.c_uint32),
        ("cbPciLength", ctypes.c_uint32),
    ]


assert ctypes.sizeof(_ScardIoRequest) == 8, "SCARD_IO_REQUEST must be 8 bytes"


class PcscNativeError(RuntimeError):
    """Raised on native macOS PCSC.framework errors."""


def _load_pcsc_lib() -> ctypes.CDLL:
    if sys.platform != "darwin":
        raise PcscNativeError("native PCSC.framework backend is macOS-only")
    lib_path = ctypes.util.find_library("PCSC")
    if not lib_path:
        raise PcscNativeError("macOS PCSC.framework not found")
    lib = ctypes.CDLL(lib_path)
    lib.SCardEstablishContext.argtypes = [
        ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int32),
    ]
    lib.SCardEstablishContext.restype = ctypes.c_int32
    lib.SCardReleaseContext.argtypes = [ctypes.c_int32]
    lib.SCardReleaseContext.restype = ctypes.c_int32
    lib.SCardListReaders.argtypes = [
        ctypes.c_int32, ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.SCardListReaders.restype = ctypes.c_int32
    lib.SCardConnect.argtypes = [
        ctypes.c_int32, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_int32), ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.SCardConnect.restype = ctypes.c_int32
    lib.SCardDisconnect.argtypes = [ctypes.c_int32, ctypes.c_uint32]
    lib.SCardDisconnect.restype = ctypes.c_int32
    lib.SCardStatus.argtypes = [
        ctypes.c_int32, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.SCardStatus.restype = ctypes.c_int32
    lib.SCardTransmit.argtypes = [
        ctypes.c_int32, ctypes.POINTER(_ScardIoRequest),
        ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint32,
        ctypes.POINTER(_ScardIoRequest),
        ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.SCardTransmit.restype = ctypes.c_int32
    return lib


def _establish_context(lib: ctypes.CDLL) -> int:
    ctx = ctypes.c_int32(0)
    rc = lib.SCardEstablishContext(SCARD_SCOPE_SYSTEM, None, None, ctypes.byref(ctx))
    if rc != SCARD_S_SUCCESS:
        raise PcscNativeError(f"SCardEstablishContext failed: 0x{rc & 0xFFFFFFFF:08x}")
    return int(ctx.value)


def _list_readers_with_ctx(lib: ctypes.CDLL, ctx: int) -> list[str]:
    buf_len = ctypes.c_uint32(0)
    rc = lib.SCardListReaders(ctx, None, None, ctypes.byref(buf_len))
    if (rc & 0xFFFFFFFF) == SCARD_E_NO_READERS_AVAILABLE:
        return []
    if rc != SCARD_S_SUCCESS:
        raise PcscNativeError(f"SCardListReaders(size) failed: 0x{rc & 0xFFFFFFFF:08x}")
    if buf_len.value <= 1:
        return []
    raw_buf = ctypes.create_string_buffer(buf_len.value)
    rc = lib.SCardListReaders(ctx, None, raw_buf, ctypes.byref(buf_len))
    if rc != SCARD_S_SUCCESS:
        raise PcscNativeError(f"SCardListReaders failed: 0x{rc & 0xFFFFFFFF:08x}")
    return [part.decode("utf-8", errors="replace") for part in raw_buf.raw.split(b"\x00") if part]


def list_darwin_readers() -> list[str]:
    """Return available PC/SC reader names via native macOS PCSC.framework."""
    lib = _load_pcsc_lib()
    ctx = _establish_context(lib)
    try:
        return _list_readers_with_ctx(lib, ctx)
    finally:
        lib.SCardReleaseContext(ctx)


def _pick_reader(names: list[str], reader_index: int, reader_match: str | None) -> str:
    if not names:
        raise PcscNativeError("no PC/SC smartcard readers detected")
    if reader_match:
        needle = reader_match.lower()
        for name in names:
            if needle in name.lower():
                return name
        raise PcscNativeError(f"no PC/SC reader matching {reader_match!r} in {names}")
    if reader_index < 0 or reader_index >= len(names):
        raise PcscNativeError(f"reader index {reader_index} out of range (0..{len(names) - 1})")
    return names[reader_index]


class DarwinPcscTransport:
    """Native macOS PCSC.framework card transport matching CardTransport protocol."""

    def __init__(self, reader_index: int = 0, reader_match: str | None = None) -> None:
        self._lib = _load_pcsc_lib()
        self._ctx = _establish_context(self._lib)
        self._card = 0
        self._protocol = 0
        self._atr = b""
        self.reader_name = ""
        try:
            names = _list_readers_with_ctx(self._lib, self._ctx)
            self.reader_name = _pick_reader(names, reader_index, reader_match)
            self._connect_and_read_atr()
        except Exception:
            self.close()
            raise

    def _connect_and_read_atr(self) -> None:
        card = ctypes.c_int32(0)
        proto = ctypes.c_uint32(0)
        rc = self._lib.SCardConnect(
            self._ctx, self.reader_name.encode("utf-8"),
            SCARD_SHARE_SHARED, SCARD_PROTOCOL_ANY,
            ctypes.byref(card), ctypes.byref(proto),
        )
        if rc != SCARD_S_SUCCESS:
            raise PcscNativeError(f"SCardConnect({self.reader_name}) failed: 0x{rc & 0xFFFFFFFF:08x}")
        self._card = int(card.value)
        self._protocol = int(proto.value)
        self._atr = self._query_atr()

    def _query_atr(self) -> bytes:
        name_len = ctypes.c_uint32(256)
        name_buf = ctypes.create_string_buffer(256)
        state = ctypes.c_uint32(0)
        proto = ctypes.c_uint32(0)
        atr_buf = (ctypes.c_ubyte * MAX_ATR_SIZE)()
        atr_len = ctypes.c_uint32(MAX_ATR_SIZE)
        rc = self._lib.SCardStatus(
            self._card, name_buf, ctypes.byref(name_len),
            ctypes.byref(state), ctypes.byref(proto),
            atr_buf, ctypes.byref(atr_len),
        )
        if rc != SCARD_S_SUCCESS:
            raise PcscNativeError(f"SCardStatus failed: 0x{rc & 0xFFFFFFFF:08x}")
        return bytes(atr_buf[: atr_len.value])

    def _send_pci(self) -> _ScardIoRequest:
        if self._protocol == SCARD_PROTOCOL_T1:
            return _ScardIoRequest(SCARD_PROTOCOL_T1, ctypes.sizeof(_ScardIoRequest))
        return _ScardIoRequest(SCARD_PROTOCOL_T0, ctypes.sizeof(_ScardIoRequest))

    def atr(self) -> bytes:
        return self._atr

    def transmit_raw(self, apdu: bytes) -> tuple[bytes, int, int]:
        """Transmit raw APDU bytes and return (payload, sw1, sw2)."""
        if not apdu or len(apdu) > 261:
            raise PcscNativeError(f"invalid APDU length: {len(apdu)}")
        if self._card == 0:
            raise PcscNativeError("card handle is closed")
        send_buf = (ctypes.c_ubyte * len(apdu))(*apdu)
        recv_buf = (ctypes.c_ubyte * MAX_RECV_LEN)()
        recv_len = ctypes.c_uint32(MAX_RECV_LEN)
        pci = self._send_pci()
        rc = self._lib.SCardTransmit(
            self._card, ctypes.byref(pci), send_buf, len(apdu),
            None, recv_buf, ctypes.byref(recv_len),
        )
        if rc != SCARD_S_SUCCESS:
            raise PcscNativeError(f"SCardTransmit failed: 0x{rc & 0xFFFFFFFF:08x}")
        if recv_len.value < 2:
            raise PcscNativeError(f"short PCSC response: {recv_len.value} bytes")
        raw = bytes(recv_buf[: recv_len.value])
        return raw[:-2], raw[-2], raw[-1]

    def close(self) -> None:
        if self._card != 0:
            self._lib.SCardDisconnect(self._card, SCARD_LEAVE_CARD)
            self._card = 0
        if self._ctx != 0:
            self._lib.SCardReleaseContext(self._ctx)
            self._ctx = 0
