# sim2softsim

Read accessible physical SIM/USIM/ISIM elementary files (via `pyscard` or native
zero-dependency macOS `PCSC.framework`, plus offline JSON mock fixtures) and emit
**Onomondo / NoModem SoftSIM TLV** profiles and virtual UICC filesystem trees
compatible with `jonathanmuller/NoModem` (`components/modem/lte_ue/s3_softsim.c`
and `third_party/onomondo-uicc/utils/ss_profile.c`).

## Honest capability boundary

- Modern 3G/4G/5G USIM/ISIM cards (Milenage, TUAK, COMP128-2, COMP128-3) do **not**
  expose `Ki` or `OP`/`OPc` over APDU, and no practical cryptanalytic attack extracts
  them.
- This tool reads public EFs (`ICCID`, `EF_LI`, `EF_DIR` AIDs, `IMSI`, `AD`, `SPN`,
  `ACC`, `FPLMN`, `PLMNwAcT`, `OPLMNwAcT`, `HPLMNwAcT`, `HPPLMN`, `UST`, `EST`,
  `MSISDN`, `SMSP` with automatic `SMSC` extraction, `LOCI`, `EPSLOCI`, and
  `ADF_ISIM` `IMPI`/`DOMAIN`/`IMPU`/`IST`).
- To emit an authenticating SoftSIM profile, supply `Ki` and either `OPc` or `OP` via
  `--provision-file` (`.csv`/`.json`), `--ki-file`/`--opc-file`/`--op-file`, or
  `--ki`/`--opc`/`--op`. Without keys, `build`/`convert` exits with status `3`
  (`public_efs_only`) instead of emitting fake zeros.
- Active `Ki`-recovery / SIM-cloning attacks (including legacy 2G COMP128-1 chosen-
  challenge sweeps, which can also exhaust a card's auth counter) are intentionally
  **not** implemented.
- `--verify-card` performs at most **one** bounded `AUTHENTICATE` (or `RUN GSM
  ALGORITHM`) check per CLI invocation (`ChallengeBudget` hard max = 3 in library code).

## Dependencies

- Python 3.11+
- `cryptography` (AES-128 ECB for Milenage and `OPc` derivation)
- macOS: native `PCSC.framework` (zero extra packages). Other OSes: optional `pyscard`.
- Dev/test: `pytest`

## Usage

```bash
python3 -m sim2softsim readers
python3 -m sim2softsim self-test
python3 -m sim2softsim inspect --reader-index 0 --out snapshot.json
python3 -m sim2softsim convert --reader-index 0 --provision-file cards.csv --verify-card --out profile.tlv --fs-dir softsim_fs
python3 -m sim2softsim build --from-snapshot snapshot.json --ki-file ki.hex --op-file op.hex --out profile.tlv
python3 -m sim2softsim verify --tlv-file profile.tlv
```

`--out` writes files with mode `0600`; `--fs-dir` creates directories `0700` and
files `0600` (`3F00/2FE2`, `3F00/7FF0/6F07`, `3F00/A001`, optional `3F00/A003`,
`3F00/A004`, optional `3F00/7FF0/6F42`, `SMSC`, `profile.tlv`, `manifest.json`).

## Verification status

- Offline unit & CLI tests: 44/44 passing (`pytest`).
- C parity verified against `jonathanmuller/NoModem`'s `ss_profile.c`,
  `s3_softsim.c`, `milenage_usim.c`, and `milenage.c` (`RES`/`CK`/`IK` match,
  15-digit and 6-digit IMSIs, `A001`/`A003`/`A004` byte-for-byte, `CRC32` reject).
- **Physical ESP32-S3 SoftSIM load & TLV parity (verified 2026-12-30):**
  In-memory `encode_profile()` output (`130` hex chars) matched the vaulted
  Monogoto SoftSIM `nomodem_profile_hex` SHA-256 byte-for-byte
  (`match_vault=True`, `roundtrip_ok=True`) and was loaded live in memory over
  UART0 onto a physical ESP32-S3 (`SenseCAP Watcher`, `ota_2`) in both LTE
  (`WATCHER_TX_SOFTSIM_OK len=130`) and 5G NR (`WATCHER_NR_SOFTSIM_OK len=130`)
  runs with zero secrets written to flash or logs.
- **Runtime UART SoftSIM Loader (`sim2softsim/uart_load.py`):**
  Validates a 130-char Onomondo/NoModem TLV strictly from `stdin` or an
  environment variable (`--env`), never argv or disk, emits an optional
  command prefix (`--prefix "sim "`), and includes `redact_line()` to strip
  accidental echoes of `IMSI`/`ICCID`/`OPc`/`Ki` from serial logs.
- **Not yet tested on physical hardware:** live PC/SC smartcard APDU exchange.

## License

`GPL-3.0-or-later` (see [LICENSE](LICENSE)). COMP128v1/v2/v3 tables follow
Osmocom `libosmocore` `src/gsm/comp128.c` and `src/gsm/comp128v23.c`
(`GPL-2.0+`); SoftSIM TLV/FS layout matches Onomondo `ss_profile.c`
(`GPL-3.0-only`).
