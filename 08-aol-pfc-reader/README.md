# pfc-reader Sample file (AOL)

Standard-library parser/locator for AOL Personal Filing Cabinet (`.pfc`) files.
PFC containers hold the AOL mail store and address book of a legacy AOL
installation and turn up in historical casework; commercial suites parse them
opaque-box, so this tool exists to make the contents *locatable and carvable*
with an auditable register.

## What it does

- Verifies the container magic (`AOLVM100`).
- Extracts ASCII and UTF-16LE text runs with file-relative offsets
  (decimal and hex twins), grouped into 0x200-byte record windows that match
  the PFC's internal block layout.
- Writes a human-readable locator map (TXT) and an optional CSV register.
- The locator map header includes the exact `dd` carve syntax, so any run can
  be lifted out byte-precisely and the carve repeated by a second examiner.

## Usage

```bash
python3 pfc_reader.py <file.pfc> --out locator_map.txt --csv register.csv [--min-len 4]
```

## Interpretation cautions

- Short structural strings (record IDs, stationery names) are **not**
  credentials or messages — read runs in the context of their record window.
- Runs containing extended (non-ASCII) characters fragment at those
  characters; carve the surrounding window when a run looks truncated.
- This is a locator, not a full decoder: it recovers text content and its
  offsets, and deliberately does not reconstruct AOL's record schema.

## Requirements

Python 3.8+, standard library only.



