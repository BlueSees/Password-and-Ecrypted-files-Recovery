#!/usr/bin/env python3
"""
pfc_reader.py — dependency-free dumper for AOL Personal Filing Cabinets.

AOL's PFC format (magic "AOLVM100") defeats many general email tools: it is
not DBX, not mbox, and record-oriented rather than message-oriented. This
reader validates the container, then walks it extracting every readable text
run with its exact file offset (decimal and hex), so an examiner can quote
artefacts with byte-level provenance and carve regions directly with dd.

What it does:
  * verifies the AOLVM100 signature
  * extracts ASCII and UTF-16LE text runs >= --min-len with offsets
  * groups runs into rough record windows for navigation
  * writes a locator map (TXT) and, optionally, a CSV register

What it deliberately does NOT do:
  * guess at passwords (short structural strings are record IDs/stationery)
  * modify the source file (read-only)

Usage:
  python3 pfc_reader.py mailbox.pfc --out locator_map.txt --csv runs.csv
  python3 pfc_reader.py idtheftdude --min-len 6

Developed for MSc DFIR casework; output cross-checked against Sysinternals
strings and manual hex inspection before reliance.
"""

import argparse
import csv
import re
import sys

PFC_MAGIC = b"AOLVM100"
ASCII_RUN = re.compile(rb"[\x20-\x7e\t]{4,}")
UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
WINDOW = 0x200  # grouping window for record navigation


def is_pfc(path: str) -> bool:
    with open(path, "rb") as fh:
        return fh.read(8) == PFC_MAGIC


def extract_runs(path: str, min_len: int):
    """Yield (offset, encoding, text) for each readable run in file order."""
    with open(path, "rb") as fh:
        data = fh.read()
    ascii_re = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_len)
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    runs = []
    for m in ascii_re.finditer(data):
        runs.append((m.start(), "ascii", m.group().decode("ascii", "replace")))
    for m in utf16_re.finditer(data):
        text = m.group().decode("utf-16-le", "replace")
        runs.append((m.start(), "utf16", text))
    runs.sort(key=lambda r: r[0])
    return runs, len(data)


def main() -> int:
    ap = argparse.ArgumentParser(description="Dump text runs from an AOL PFC with offsets")
    ap.add_argument("pfc", help="path to the PFC container")
    ap.add_argument("--min-len", type=int, default=4, help="minimum run length (default 4)")
    ap.add_argument("--out", default=None, help="locator map output (default <pfc>.locator.txt)")
    ap.add_argument("--csv", default=None, help="optional CSV register of runs")
    args = ap.parse_args()

    if not is_pfc(args.pfc):
        print(f"[!] {args.pfc} does not start with AOLVM100 — not a PFC, "
              f"or a damaged header. Inspect in a hex editor first.", file=sys.stderr)
        return 2

    runs, size = extract_runs(args.pfc, args.min_len)
    out_path = args.out or f"{args.pfc}.locator.txt"

    with open(out_path, "w") as fh:
        fh.write(f"PFC locator map: {args.pfc}\n")
        fh.write(f"Container size: {size} bytes | text runs: {len(runs)} | "
                 f"min run length: {args.min_len}\n")
        fh.write("Offsets are file-relative, decimal with hex twin. "
                 "Carve regions with: dd if=<pfc> of=<out> bs=1 skip=<dec>\n\n")
        last_window = -1
        for off, enc, text in runs:
            window = off // WINDOW
            if window != last_window:
                fh.write(f"\n--- record window 0x{window * WINDOW:08x} ---\n")
                last_window = window
            fh.write(f"{off:>10d}  0x{off:08x}  [{enc}]  {text.strip()}\n")

    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["offset_dec", "offset_hex", "encoding", "text"])
            for off, enc, text in runs:
                writer.writerow([off, f"0x{off:08x}", enc, text.strip()])

    print(f"[+] {args.pfc}: {size} bytes, AOLVM100 verified")
    print(f"[+] {len(runs)} text runs -> {out_path}")
    if args.csv:
        print(f"[+] CSV register -> {args.csv}")
    print("[i] Short structural strings are record IDs/stationery, not credentials — "
          "interpret runs in context.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
