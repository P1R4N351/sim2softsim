#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stream a 130-char Onomondo/NoModem SoftSIM TLV over UART from stdin/env (zero echo, zero disk)."""

import argparse
import os
import re
import sys

TLV_HEX_LEN = 130
TLV_RE = re.compile(r"^0112[0-9a-f]{18}0214[0-9a-f]{20}0320[0-9a-f]{32}0420[0-9a-f]{32}[0-9a-f]{12}$")


def validate_tlv(raw: str) -> str:
    """Validate and normalize a 130-char Onomondo/NoModem SoftSIM TLV without printing it."""
    if not isinstance(raw, str):
        raise ValueError("TLV must be a string")
    tlv = raw.strip().lower()
    if len(tlv) != TLV_HEX_LEN or not TLV_RE.match(tlv):
        raise ValueError("TLV must match 130-hex Onomondo/NoModem framing (tags 01/02/03/04)")
    return tlv


def redact_line(line: str, tlv: str) -> str:
    """Redact any accidental echo of the TLV or its sensitive substrings."""
    out = line
    needles = (tlv, tlv[4:22], tlv[26:46], tlv[50:82], tlv[86:118])
    for needle in needles:
        if len(needle) >= 8 and needle in out.lower():
            out = "<SOFTSIM_REDACTED>"
            break
    return out


def format_uart_command(tlv: str, prefix: str = "sim ") -> bytes:
    """Return the ASCII UART command bytes (never logged)."""
    norm = validate_tlv(tlv)
    return f"{prefix}{norm}\n".encode("ascii")


def read_tlv_from_source(env_var: str | None) -> str:
    """Read TLV strictly from an environment variable or stdin (never argv)."""
    if env_var:
        raw = os.environ.get(env_var, "")
    else:
        raw = sys.stdin.readline()
    return validate_tlv(raw)


def main() -> int:
    """CLI entry point: validate TLV from stdin/env and optionally emit to stdout pipe."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--env", default=None, help="Environment variable holding the 130-hex TLV")
    ap.add_argument("--prefix", default="", help="Optional UART command prefix (e.g. 'sim ')")
    ap.add_argument("--check-only", action="store_true", help="Validate without emitting the TLV")
    args = ap.parse_args()
    tlv = read_tlv_from_source(args.env)
    if args.check_only:
        print(f"SOFTSIM_TLV_OK len={len(tlv)}")
        return 0
    sys.stdout.buffer.write(format_uart_command(tlv, args.prefix))
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
