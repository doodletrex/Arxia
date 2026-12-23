# arxia-esp32-witness

An experimental standalone post-quantum Arxia witness for the LilyGO LoRa32 v2.1 (ESP32-PICO-D4 + SX1276). The board holds its keys, its ledger (on flash) and its decisions. A bridge on a Reticulum node (`arxia_rns.mcu_bridge` in arxia-rns) answers for it on Reticulum. The two talk with plain Reticulum packets on the RNodes' LoRa channel (`crates/arxia-rns-link`).

**Status:** an experiment. On this board every witness behaviour worked on the air, but the board can't keep it up:
- the 98 KB heap runs out, or fragments, after a few post-quantum payments;
- a confirmation uses 158.6 of the 168 KiB stack.

See arxia-rns `docs/PHASE10.md` for the measurements and the runs.

## Build

```sh
espup install --targets esp32 --toolchain-version 1.97.0.0   # 1.100 hangs esp-hal 1.1.2 before main
. ~/export-esp.sh
cargo build --release                                          # key mode: prints the board's keys
ARXIA_COMMISSION=DIR cargo build --release                     # witness mode, DIR from `mcu_bridge commission`
```

Commissioning:
1. `espflash erase-flash` once.
2. Flash the key-mode build and boot it: it draws its seed from the TRNG and prints `KEY ed25519=… mldsa=…`.
3. Put those keys in a roster.
4. Build with `ARXIA_COMMISSION` and flash it. This writes the application only, so the seed on flash is kept.

The wallet owns `0x300000..0x400000`.
